package e2e

import (
	"net/http"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func TestMaintenanceExpiresOfflineDecisionAndPurgesRetention(t *testing.T) {
	c := newCenterHarness(t)
	// Enrolling without connecting a WebSocket leaves the server offline, so no
	// agent will ever report when its manual ban reaches expires_at.
	creds := c.enrollAgent(t, "agent-maintenance", "1.0.0")
	if creds.ServerID == "" {
		t.Fatal("enroll returned empty server id")
	}

	ip := "198.51.105.10"
	status, decision, body := c.manualBan(t, ip, protocol.ScopeLocal, creds.ServerID, 60, "offline manual ban")
	if status != http.StatusCreated {
		t.Fatalf("manual ban = %d %s", status, string(body))
	}
	if decision.Status != protocol.StatusActive {
		t.Fatalf("manual ban status = %q, want active", decision.Status)
	}

	// Advance past expiry without any agent report, then run maintenance.
	c.clock.Advance(61 * time.Second)
	now := c.clock.NowMS()
	if res, err := application.RunMaintenanceOnce(c.ctx, c.st, c.decisions, now); err != nil {
		t.Fatalf("application.RunMaintenanceOnce: %v", err)
	} else if res.DecisionsExpired < 1 {
		t.Fatalf("maintenance expired %d decisions, want >= 1", res.DecisionsExpired)
	}

	got, err := c.st.GetDecision(c.ctx, decision.ID)
	if err != nil {
		t.Fatalf("GetDecision: %v", err)
	}
	if got.Status != protocol.StatusExpired {
		t.Fatalf("decision status after maintenance = %q, want expired", got.Status)
	}
	active := c.listDecisionsAPI(t, "status=active&server_id="+creds.ServerID)
	for _, d := range active.Decisions {
		if d.ID == decision.ID {
			t.Fatalf("expired decision still returned by GET /api/decisions?status=active: %+v", d)
		}
	}
	expired := c.listDecisionsAPI(t, "status=expired&server_id="+creds.ServerID)
	foundExpired := false
	for _, d := range expired.Decisions {
		if d.ID == decision.ID {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatal("expired decision not returned by GET /api/decisions?status=expired")
	}

	// Lower retention_days and insert old event/audit rows; maintenance must
	// apply the setting to purge them while keeping recent rows.
	status, body = c.put(t, "/api/settings", map[string]any{"retention_days": 1})
	if status != http.StatusOK {
		t.Fatalf("PUT /api/settings retention_days = %d %s", status, string(body))
	}
	const dayMS = int64(24 * time.Hour / time.Millisecond)
	oldIP := "198.51.105.11"
	recentIP := "198.51.105.12"
	if _, err := c.st.InsertEvent(c.ctx, protocol.Event{
		ID: "ev-e2e-old", ServerID: creds.ServerID, TS: now - 2*dayMS,
		Kind: protocol.KindBanApplied, IP: oldIP, Scope: protocol.ScopeLocal,
		Action: protocol.ActionBan, Reason: "old event",
	}); err != nil {
		t.Fatalf("insert old event: %v", err)
	}
	if _, err := c.st.InsertEvent(c.ctx, protocol.Event{
		ID: "ev-e2e-recent", ServerID: creds.ServerID, TS: now - 1000,
		Kind: protocol.KindBanApplied, IP: recentIP, Scope: protocol.ScopeLocal,
		Action: protocol.ActionBan, Reason: "recent event",
	}); err != nil {
		t.Fatalf("insert recent event: %v", err)
	}
	if _, err := c.st.AppendAudit(c.ctx, store.AuditEntry{TS: now - 2*dayMS, Actor: "admin", Action: "e2e-old-audit"}); err != nil {
		t.Fatalf("append old audit: %v", err)
	}
	if res, err := application.RunMaintenanceOnce(c.ctx, c.st, c.decisions, c.clock.NowMS()); err != nil {
		t.Fatalf("second application.RunMaintenanceOnce: %v", err)
	} else if res.Purged.EventsDeleted < 1 || res.Purged.AuditDeleted < 1 {
		t.Fatalf("second maintenance purged %+v, want old event and audit deleted", res.Purged)
	}
	if eventsResp := c.listEventsAPI(t, "ip="+oldIP); eventsResp.Total != 0 {
		t.Fatalf("GET /api/events?ip=%s total = %d, want 0 after purge", oldIP, eventsResp.Total)
	}
	if eventsResp := c.listEventsAPI(t, "ip="+recentIP); eventsResp.Total != 1 {
		t.Fatalf("GET /api/events?ip=%s total = %d, want 1 (recent kept)", recentIP, eventsResp.Total)
	}
	if auditResp := c.listAuditAPI(t, "action=e2e-old-audit"); auditResp.Total != 0 {
		t.Fatalf("GET /api/audit action=e2e-old-audit total = %d, want 0 after purge", auditResp.Total)
	}
}
