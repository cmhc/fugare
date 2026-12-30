// Package webui embeds the built web panel and downloadable artifacts from
// internal/webui/dist. The dist directory is populated by `make web` and
// `make agent` (and by `make center` for install.sh).
package webui

import (
	"embed"
	"io/fs"
)

// dist embeds everything under dist, including files whose names start with a
// dot or underscore (for example .gitkeep in a clean checkout).
//
//go:embed all:dist
var dist embed.FS

// Dist returns the embedded web panel and download artifacts rooted at the
// contents of internal/webui/dist (index.html, assets/..., install.sh,
// downloads/fugare-agent-linux-amd64, downloads/fugare-agent-linux-arm64).
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic("webui: embedded dist directory is missing: " + err.Error())
	}
	return sub
}
