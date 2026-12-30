package decision

import (
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func TestSameDecisionIP(t *testing.T) {
	cases := []struct {
		name string
		a    string
		b    string
		want bool
	}{
		{name: "same ipv4", a: "203.0.113.7", b: "203.0.113.7", want: true},
		{name: "different ipv4", a: "203.0.113.7", b: "203.0.113.8", want: false},
		{name: "canonical and expanded ipv6", a: "2001:db8::1", b: "2001:0db8:0:0:0:0:0:1", want: true},
		{name: "different ipv6", a: "2001:db8::1", b: "2001:db8::2", want: false},
		{name: "ipv4 and mapped ipv6 match", a: "203.0.113.7", b: "::ffff:203.0.113.7", want: true},
		{name: "invalid strings equal", a: "not-an-ip", b: "not-an-ip", want: true},
		{name: "invalid strings differ", a: "not-an-ip", b: "still-not-an-ip", want: false},
		{name: "valid versus invalid", a: "203.0.113.7", b: "not-an-ip", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SameDecisionIP(tc.a, tc.b); got != tc.want {
				t.Fatalf("SameDecisionIP(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
			if got := SameDecisionIP(tc.b, tc.a); got != tc.want {
				t.Fatalf("SameDecisionIP(%q, %q) = %v, want %v", tc.b, tc.a, got, tc.want)
			}
		})
	}
}

func TestDecisionVisibleToServer(t *testing.T) {
	cases := []struct {
		name     string
		decision protocol.Decision
		serverID string
		want     bool
	}{
		{
			name:     "global visible to every server",
			decision: protocol.Decision{Scope: protocol.ScopeGlobal},
			serverID: "srv-a",
			want:     true,
		},
		{
			name:     "global visible without server id",
			decision: protocol.Decision{Scope: protocol.ScopeGlobal},
			serverID: "",
			want:     true,
		},
		{
			name:     "local visible to owning server",
			decision: protocol.Decision{Scope: protocol.ScopeLocal, ServerID: "srv-a"},
			serverID: "srv-a",
			want:     true,
		},
		{
			name:     "local hidden from other server",
			decision: protocol.Decision{Scope: protocol.ScopeLocal, ServerID: "srv-a"},
			serverID: "srv-b",
			want:     false,
		},
		{
			name:     "local without owner is hidden",
			decision: protocol.Decision{Scope: protocol.ScopeLocal},
			serverID: "srv-a",
			want:     false,
		},
		{
			name:     "local without owner hidden from empty server id",
			decision: protocol.Decision{Scope: protocol.ScopeLocal},
			serverID: "",
			want:     false,
		},
		{
			name:     "unknown scope is hidden",
			decision: protocol.Decision{Scope: "other", ServerID: "srv-a"},
			serverID: "srv-a",
			want:     false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DecisionVisibleToServer(tc.decision, tc.serverID); got != tc.want {
				t.Fatalf("DecisionVisibleToServer(%+v, %q) = %v, want %v", tc.decision, tc.serverID, got, tc.want)
			}
		})
	}
}
