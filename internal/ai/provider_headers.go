package ai

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	openCodeSessionHeader    = "x-opencode-session"
	commandCodeSessionHeader = "CommandCode-Session-Id"
)

// newProviderSessionID returns a random opaque session identifier for the
// provider-specific session headers. It is stable for the lifetime of one
// Client so every request in a chat turn (tool rounds and final answer) uses
// the same value.
func newProviderSessionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("fugare-%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// applyProviderHeaders sets provider-required session headers on chat
// completion requests. OpenCode Go asks for x-opencode-session and identifies
// clients by user agent; Command Code requires CommandCode-Session-Id.
func (c *Client) applyProviderHeaders(req *http.Request) {
	if c == nil || req == nil || req.URL == nil || c.sessionID == "" {
		return
	}
	host := strings.ToLower(req.URL.Hostname())
	switch {
	case host == "opencode.ai" || strings.HasSuffix(host, ".opencode.ai"):
		req.Header.Set(openCodeSessionHeader, c.sessionID)
		if req.Header.Get("User-Agent") == "" {
			req.Header.Set("User-Agent", "fugare-center")
		}
	case host == "commandcode.ai" || host == "api.commandcode.ai" || strings.HasSuffix(host, ".commandcode.ai"):
		req.Header.Set(commandCodeSessionHeader, c.sessionID)
	}
}
