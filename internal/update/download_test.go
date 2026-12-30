package update

import (
	"net/http"
	"testing"
	"time"
)

func TestDefaultHTTPClientAllowsLongBinaryDownloads(t *testing.T) {
	resolved, err := Options{DownloadBase: "https://example.com/fugare"}.resolve()
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if resolved.client.Timeout != 0 {
		t.Fatalf("default client Timeout = %s, want 0 so streaming downloads are not cut at 30s", resolved.client.Timeout)
	}
	transport, ok := resolved.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default client transport = %T, want *http.Transport", resolved.client.Transport)
	}
	if transport.ResponseHeaderTimeout != DefaultHTTPTimeout {
		t.Fatalf("ResponseHeaderTimeout = %s, want %s", transport.ResponseHeaderTimeout, DefaultHTTPTimeout)
	}
	if resolved.downloadTimeout != DefaultDownloadTimeout {
		t.Fatalf("downloadTimeout = %s, want %s", resolved.downloadTimeout, DefaultDownloadTimeout)
	}
	if DefaultDownloadTimeout < 15*time.Minute {
		t.Fatalf("DefaultDownloadTimeout = %s, want a generous timeout for slow links", DefaultDownloadTimeout)
	}
	if resolved.downloadTimeout <= resolved.healthTimeout {
		t.Fatalf("downloadTimeout = %s should exceed health timeout %s", resolved.downloadTimeout, resolved.healthTimeout)
	}
}
