package update

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

// RunOptions configures the fugarectl update flow: loading the update config,
// applying flag overrides, and either checking for or applying a release.
type RunOptions struct {
	ConfigPath     string
	DownloadBase   string
	Channel        string
	HealthURL      string
	CenterPath     string
	CTLPath        string
	Arch           string
	Check          bool
	HTTPClient     *http.Client
	RunCommand     func(ctx context.Context, name string, args ...string) error
	HealthTimeout  time.Duration
	HealthInterval time.Duration
}

// Run loads the update configuration at opts.ConfigPath, applies the explicit
// flag overrides, and then checks for or applies the published release.
func Run(ctx context.Context, opts RunOptions, out io.Writer) error {
	cfg, err := LoadConfig(opts.ConfigPath)
	if err != nil {
		return err
	}
	centerPath := opts.CenterPath
	if centerPath == "" {
		centerPath = DefaultCenterBinaryPath
	}
	ctlPath := opts.CTLPath
	if ctlPath == "" {
		ctlPath = DefaultCTLBinaryPath
	}
	uopts := Options{
		DownloadBase:   cfg.DownloadBase,
		Channel:        cfg.Channel,
		HealthURL:      cfg.HealthURL,
		CenterPath:     centerPath,
		CTLPath:        ctlPath,
		Arch:           opts.Arch,
		HTTPClient:     opts.HTTPClient,
		RunCommand:     opts.RunCommand,
		HealthTimeout:  opts.HealthTimeout,
		HealthInterval: opts.HealthInterval,
	}
	if opts.DownloadBase != "" {
		uopts.DownloadBase = opts.DownloadBase
	}
	if opts.Channel != "" {
		uopts.Channel = opts.Channel
	}
	if opts.HealthURL != "" {
		uopts.HealthURL = opts.HealthURL
	}
	if !opts.Check {
		return Apply(ctx, uopts, out)
	}
	res, err := Check(ctx, uopts)
	if err != nil {
		return err
	}
	if !res.UpdateAvailable {
		if res.LatestVersion != "" {
			fmt.Fprintf(out, "fugare-center 已是最新版本（%s）\n", res.LatestVersion)
		} else {
			fmt.Fprintln(out, "fugare-center 已是最新版本")
		}
		return nil
	}
	if res.LatestVersion != "" {
		fmt.Fprintf(out, "发现新版本 %s（%s -> %s）\n", res.LatestVersion, ShortHash(res.CurrentCenterSHA256), ShortHash(res.LatestCenterSHA256))
	} else {
		fmt.Fprintf(out, "发现可用更新（%s -> %s）\n", ShortHash(res.CurrentCenterSHA256), ShortHash(res.LatestCenterSHA256))
	}
	return nil
}
