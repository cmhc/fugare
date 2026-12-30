// Command fugare-agent runs the fugare enforcement agent.
//
// Subcommands:
//
//	fugare-agent enroll --center-url URL --token TOKEN --token-file PATH
//	fugare-agent run --config PATH
//	fugare-agent version
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"syscall"
	"time"

	"github.com/fugare/fugare/internal/agent"
	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/discovery"
	"github.com/fugare/fugare/internal/enforcer"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/version"
)

const (
	defaultConfigPath      = "/etc/fugare/agent.json"
	defaultCredentialsPath = "/etc/fugare/agent-credentials.json"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, version.String())
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "enroll":
		return runEnrollCLI(args[1:], stdout, stderr)
	case "run":
		return runAgentCLI(args[1:], stdout, stderr)
	case "update":
		return runAgentUpdateCLI(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "fugare-agent: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `usage: fugare-agent <command> [flags]

commands:
  enroll  register this agent with fugare-center and save credentials
  run     run the agent using a JSON config file
  update  check for and apply an agent update from fugare-center
  version print the build version
`)
}

func runEnrollCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	centerDefault := os.Getenv("FUGARE_CENTER_URL")
	tokenFileDefault := os.Getenv("FUGARE_TOKEN_FILE")
	if tokenFileDefault == "" {
		tokenFileDefault = defaultCredentialsPath
	}
	opts := agent.EnrollOptions{}
	fs.StringVar(&opts.CenterURL, "center-url", centerDefault, "fugare-center base URL, e.g. https://fugare.example.com")
	fs.StringVar(&opts.Token, "token", "", "one-time enrollment token issued by fugare-center")
	fs.StringVar(&opts.TokenFile, "token-file", tokenFileDefault, "path to write the 0600 agent credentials file")
	fs.StringVar(&opts.Hostname, "hostname", "", "hostname reported to the center (defaults to os.Hostname)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if opts.Hostname == "" {
		if host, err := os.Hostname(); err == nil {
			opts.Hostname = host
		}
	}
	opts.Version = version.String()
	opts.OS = goruntime.GOOS
	opts.Arch = goruntime.GOARCH
	if opts.Hostname == "" {
		opts.Hostname = "fugare-agent"
	}
	if err := agent.Enroll(context.Background(), opts); err != nil {
		fmt.Fprintln(stderr, "fugare-agent enroll:", err)
		return 1
	}
	fmt.Fprintf(stdout, "enrolled with fugare-center; credentials saved to %s\n", opts.TokenFile)
	return 0
}

func runAgentCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDefault := os.Getenv("FUGARE_AGENT_CONFIG")
	if configDefault == "" {
		configDefault = defaultConfigPath
	}
	configPath := fs.String("config", configDefault, "path to the agent JSON config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(stdout, "fugare-agent %s\n", version.String())
	if err := runAgent(ctx, *configPath); err != nil {
		fmt.Fprintln(stderr, "fugare-agent run:", err)
		return 1
	}
	log.Printf("fugare-agent stopped")
	return 0
}

func runAgent(ctx context.Context, configPath string) error {
	cfg, err := agent.LoadConfig(configPath)
	if err != nil {
		return err
	}
	creds, err := state.ReadCredentials(cfg.TokenFile)
	if err != nil {
		return fmt.Errorf("read credentials %q: %w", cfg.TokenFile, err)
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Enforcer))
	if mode == "" {
		mode = enforcer.ModeAuto
	}
	if mode != enforcer.ModeMemory {
		if err := enforcer.CheckNetworkPrivileges(); err != nil {
			return err
		}
		log.Printf("privilege check passed: Linux network enforcement available")
	} else {
		log.Printf("enforcer=memory: skipping Linux root/CAP_NET_ADMIN check")
	}

	localSources, err := agent.BuildLocalSources(cfg.Sources)
	if err != nil {
		return err
	}

	if dir := filepath.Dir(cfg.DBPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create db directory: %w", err)
		}
	}
	st, err := state.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open local state: %w", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Printf("close local state: %v", err)
		}
	}()

	enf, err := enforcer.New(mode)
	if err != nil {
		return fmt.Errorf("create enforcer (%s): %w", mode, err)
	}
	defer func() {
		if err := enf.Close(); err != nil {
			log.Printf("close enforcer: %v", err)
		}
	}()

	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "fugare-agent"
	}
	var nginxDetector agent.NginxLogDetector
	nginxDetectInterval := time.Duration(0)
	if cfg.NginxDetect.IsEnabled() {
		nginxDetector = discovery.NewDefaultDetector(cfg.NginxDetect.ScanContainerLogs)
		nginxDetectInterval = cfg.NginxDetect.Interval()
	}
	rt, err := agent.New(ctx, agent.Config{
		ServerID:               creds.ServerID,
		CenterURL:              cfg.CenterURL,
		Token:                  creds.AgentToken,
		Hostname:               hostname,
		Version:                version.String(),
		OS:                     goruntime.GOOS,
		Arch:                   goruntime.GOARCH,
		State:                  st,
		Enforcer:               enf,
		NetInfo:                engine.NewSystemNetInfo(),
		LocalSources:           localSources,
		NginxLogDetector:       nginxDetector,
		NginxLogDetectInterval: nginxDetectInterval,
		LocalWhitelist:         cfg.LocalWhitelist,
	})
	if err != nil {
		return err
	}
	log.Printf("fugare-agent %s started: server_id=%s enforcer=%s sources=%d", version.String(), creds.ServerID, enf.Mode(), len(localSources))
	return rt.Run(ctx)
}
