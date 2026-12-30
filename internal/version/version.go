// Package version exposes the build version injected via -ldflags.
package version

// Version is overridden at build time with
// -ldflags "-X github.com/fugare/fugare/internal/version.Version=<version>".
var Version = "dev"

func String() string {
	return Version
}
