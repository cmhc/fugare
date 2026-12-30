// Package decision holds pure decision domain rules shared by decision use
// cases. State transitions and persistence live in the application package.
package decision

import (
	"github.com/fugare/fugare/internal/protocol"
)

// SameDecisionIP compares two IP strings by their parsed address so canonical
// stored decisions match agent reports written in any accepted representation.
func SameDecisionIP(a, b string) bool {
	addrA, errA := protocol.ParseIP(a)
	addrB, errB := protocol.ParseIP(b)
	if errA != nil || errB != nil {
		return a == b
	}
	return addrA == addrB
}

// DecisionVisibleToServer reports whether d may be acted on by serverID:
// global decisions are visible to every server, local decisions only to their
// owning server.
func DecisionVisibleToServer(d protocol.Decision, serverID string) bool {
	if d.Scope == protocol.ScopeGlobal {
		return true
	}
	return d.Scope == protocol.ScopeLocal && d.ServerID != "" && d.ServerID == serverID
}
