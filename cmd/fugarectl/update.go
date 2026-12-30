package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/fugare/fugare/internal/update"
)

func (c *cli) update(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	configDefault := os.Getenv("FUGARE_UPDATE_CONFIG")
	if configDefault == "" {
		configDefault = update.DefaultConfigPath
	}
	configPath := fs.String("config", configDefault, "update JSON config path")
	downloadBase := fs.String("download-base", "", "override release download base URL")
	channel := fs.String("channel", "", "override release channel (default latest)")
	healthURL := fs.String("health-url", "", "override center health URL")
	check := fs.Bool("check", false, "only check whether an update is available")
	centerBinary := fs.String("center-binary", update.DefaultCenterBinaryPath, "path to the fugare-center binary")
	ctlBinary := fs.String("ctl-binary", update.DefaultCTLBinaryPath, "path to the fugarectl binary")
	fs.Usage = func() {
		fmt.Fprintln(c.errOut, "用法: fugarectl update [--config 路径] [--check] [--download-base URL] [--channel 名称] [--health-url URL]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("update 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	return update.Run(ctx, update.RunOptions{
		ConfigPath:   *configPath,
		DownloadBase: *downloadBase,
		Channel:      *channel,
		HealthURL:    *healthURL,
		CenterPath:   *centerBinary,
		CTLPath:      *ctlBinary,
		Check:        *check,
	}, c.out)
}
