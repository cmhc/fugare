package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/agent"
	"github.com/fugare/fugare/internal/selfupdate"
)

type agentUpdateOptions struct {
	ConfigPath string
	Restart    bool
	Check      bool
	HTTPClient *http.Client
	// BinaryPath and RestartFn are injectable for tests; production uses the
	// running executable and systemctl.
	BinaryPath string
	RestartFn  func() error
}

func runAgentUpdateCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDefault := os.Getenv("FUGARE_AGENT_CONFIG")
	if configDefault == "" {
		configDefault = defaultConfigPath
	}
	opts := agentUpdateOptions{}
	fs.StringVar(&opts.ConfigPath, "config", configDefault, "path to the agent JSON config file")
	fs.BoolVar(&opts.Restart, "restart", false, "restart fugare-agent.service after a successful update")
	fs.BoolVar(&opts.Check, "check", false, "only check whether an update is available")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: fugare-agent update [--config PATH] [--restart] [--check]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "fugare-agent update: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := runAgentUpdate(ctx, opts, stdout); err != nil {
		fmt.Fprintln(stderr, "fugare-agent update:", err)
		return 1
	}
	return 0
}

// runAgentUpdate delegates to internal/selfupdate, which compares the running
// binary with the SHA-256 published by the center, downloads and verifies the
// new binary when it differs, atomically replaces the executable, and
// optionally restarts the systemd service.
func runAgentUpdate(ctx context.Context, opts agentUpdateOptions, stdout io.Writer) error {
	cfg, err := agent.LoadConfig(opts.ConfigPath)
	if err != nil {
		return err
	}
	centerURL := strings.TrimRight(strings.TrimSpace(cfg.CenterURL), "/")
	if centerURL == "" {
		return errors.New("config center_url is required")
	}
	res, err := selfupdate.Run(ctx, selfupdate.Options{
		CenterURL:  centerURL,
		BinaryPath: opts.BinaryPath,
		HTTPClient: opts.HTTPClient,
		CheckOnly:  opts.Check,
		Restart:    opts.Restart,
		RestartFn:  opts.RestartFn,
	})
	if err != nil {
		return err
	}
	if res.UpToDate {
		fmt.Fprintf(stdout, "fugare-agent is up to date (%s)\n", res.LocalSHA256[:12])
		return nil
	}
	if opts.Check {
		fmt.Fprintf(stdout, "update available: %s -> %s\n", res.LocalSHA256[:12], res.RemoteSHA256[:12])
		return nil
	}
	fmt.Fprintf(stdout, "fugare-agent updated: %s -> %s\n", res.LocalSHA256[:12], res.RemoteSHA256[:12])
	if opts.Restart {
		fmt.Fprintln(stdout, "fugare-agent service restarted")
	}
	return nil
}
