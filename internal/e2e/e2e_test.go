package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func TestEnrollTwoAgents(t *testing.T) {
	c := newCenterHarness(t)

	token1ID, token1 := c.createEnrollmentToken(t)
	status, creds1, body := c.enrollWithToken(t, token1, "agent-one", "1.0.0-test")
	if status != http.StatusCreated {
		t.Fatalf("first enroll = %d %s, want 201", status, string(body))
	}
	// The one-time token cannot be reused.
	status, _, body = c.enrollWithToken(t, token1, "agent-dup", "1.0.0-test")
	if status != http.StatusConflict {
		t.Fatalf("reused enroll = %d %s, want 409", status, string(body))
	}
	var reusedErr protocol.ErrorResponse
	if err := json.Unmarshal(body, &reusedErr); err != nil {
		t.Fatalf("decode reused enroll error: %v", err)
	}
	if reusedErr.Error.Code != protocol.ErrCodeEnrollTokenUsed {
		t.Fatalf("reused enroll code = %q, want %q", reusedErr.Error.Code, protocol.ErrCodeEnrollTokenUsed)
	}
	// Unknown tokens are rejected with ENROLL_TOKEN_INVALID.
	status, _, body = c.enrollWithToken(t, "not-a-real-token", "agent-bad", "1.0.0-test")
	if status != http.StatusUnauthorized {
		t.Fatalf("invalid token enroll = %d %s, want 401", status, string(body))
	}
	var invalidErr protocol.ErrorResponse
	if err := json.Unmarshal(body, &invalidErr); err != nil {
		t.Fatalf("decode invalid enroll error: %v", err)
	}
	if invalidErr.Error.Code != protocol.ErrCodeEnrollTokenInvalid {
		t.Fatalf("invalid enroll code = %q, want %q", invalidErr.Error.Code, protocol.ErrCodeEnrollTokenInvalid)
	}

	_, token2 := c.createEnrollmentToken(t)
	status, creds2, body := c.enrollWithToken(t, token2, "agent-two", "2.0.0-test")
	if status != http.StatusCreated {
		t.Fatalf("second enroll = %d %s, want 201", status, string(body))
	}

	a1 := newAgentHarness(t, c, creds1, agentHarnessOptions{})
	a2 := newAgentHarness(t, c, creds2, agentHarnessOptions{})
	a1.waitInitialSync()
	a2.waitInitialSync()

	srv1 := c.server(t, creds1.ServerID)
	if !srv1.Online || srv1.Hostname != "agent-one" || srv1.Version != "1.0.0-test" || srv1.EnforcerMode != protocol.EnforcerMemory || srv1.LastSeenAt <= 0 {
		t.Fatalf("server 1 = %+v, want online with version, heartbeat and enforcer mode", srv1)
	}
	srv2 := c.server(t, creds2.ServerID)
	if !srv2.Online || srv2.Hostname != "agent-two" || srv2.Version != "2.0.0-test" || srv2.EnforcerMode != protocol.EnforcerMemory || srv2.LastSeenAt <= 0 {
		t.Fatalf("server 2 = %+v, want online with version, heartbeat and enforcer mode", srv2)
	}

	// report_state heartbeats keep refreshing last_seen_at.
	firstSeen := srv1.LastSeenAt
	waitFor(t, e2eWaitTimeout, "heartbeat refresh on server 1", func() bool {
		s, err := c.st.GetServer(c.ctx, creds1.ServerID)
		return err == nil && s.LastSeenAt > firstSeen
	})

	status, body = c.get(t, "/api/servers")
	if status != http.StatusOK {
		t.Fatalf("GET /api/servers = %d %s", status, string(body))
	}
	var list struct {
		Servers []store.Server `json:"servers"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode servers list: %v", err)
	}
	if len(list.Servers) != 2 {
		t.Fatalf("servers list has %d entries, want 2: %+v", len(list.Servers), list.Servers)
	}
	seen := map[string]bool{}
	for _, s := range list.Servers {
		seen[s.ID] = true
	}
	if !seen[creds1.ServerID] || !seen[creds2.ServerID] {
		t.Fatalf("servers list ids = %v, want both enrolled servers", seen)
	}

	status, body = c.get(t, "/api/enrollment-tokens/"+token1ID)
	if status != http.StatusOK {
		t.Fatalf("GET enrollment token = %d %s", status, string(body))
	}
	var tok store.EnrollmentToken
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatalf("decode enrollment token: %v", err)
	}
	if tok.Status != store.EnrollmentStatusUsed || tok.UsedByServerID != creds1.ServerID {
		t.Fatalf("enrollment token = %+v, want used by %s", tok, creds1.ServerID)
	}
}

func TestLocalBanExpiry(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("local-ssh", "Local SSH brute force", protocol.ScopeLocal, 3, 120, 10))
	creds := c.enrollAgent(t, "agent-local", "1.0.0")
	a := newAgentHarness(t, c, creds, agentHarnessOptions{})
	a.waitRule(rule.ID)

	ip := "198.51.100.50"
	for i := 0; i < 3; i++ {
		a.processLine(sshFailedLine(ip))
	}
	if !a.isBanned(ip) {
		t.Fatalf("agent did not ban %s after threshold", ip)
	}
	decisions, err := a.state().ListDecisions(context.Background())
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	var decision protocol.Decision
	for _, d := range decisions {
		if d.IP == ip && d.Scope == protocol.ScopeLocal && d.Status == protocol.StatusActive {
			decision = d
		}
	}
	if decision.ID == "" || decision.RuleID != rule.ID || decision.Source != protocol.SourceAgentRule {
		t.Fatalf("local decision = %+v, want active rule decision for %s", decision, ip)
	}

	ev := c.waitEvent(t, protocol.KindRuleMatch, ip, decision.ID)
	if ev.ServerID != creds.ServerID || ev.Scope != protocol.ScopeLocal {
		t.Fatalf("rule_match event = %+v, want server %s local scope", ev, creds.ServerID)
	}
	foundAPI := false
	for _, e := range c.listEventsAPI(t, "kind=rule_match&ip="+ip).Events {
		if e.ID == ev.ID {
			foundAPI = true
		}
	}
	if !foundAPI {
		t.Fatalf("rule_match event %s not visible through GET /api/events", ev.ID)
	}

	waitFor(t, e2eWaitTimeout, "server active_bans shows "+ip, func() bool {
		s, err := c.st.GetServer(c.ctx, creds.ServerID)
		if err != nil {
			return false
		}
		for _, banned := range s.ActiveBans {
			if banned == ip {
				return true
			}
		}
		return false
	})

	// Advance the fake clock past the ban duration; the sweeper must expire the
	// decision, unban the IP, and report the expiry.
	c.clock.Advance(121 * time.Second)
	waitFor(t, e2eWaitTimeout, "local decision expiry", func() bool {
		_, err := a.state().GetDecision(context.Background(), decision.ID)
		return errors.Is(err, state.ErrDecisionNotFound)
	})
	expiredEv := c.waitEvent(t, protocol.KindBanExpired, ip, decision.ID)
	if expiredEv.Action != protocol.ActionUnban || expiredEv.Reason != "expired" {
		t.Fatalf("ban_expired event = %+v, want unban expired", expiredEv)
	}
	c.waitAudit(t, "decision.report", decision.ID, "state=expired")
	if a.enforcer().unbanCount(ip) == 0 {
		t.Fatalf("enforcer.Unban was not called for expired IP %s", ip)
	}
	if a.isBanned(ip) {
		t.Fatalf("IP %s is still banned after expiry", ip)
	}
	waitFor(t, e2eWaitTimeout, "server active_bans cleared for "+ip, func() bool {
		s, err := c.st.GetServer(c.ctx, creds.ServerID)
		if err != nil {
			return false
		}
		for _, banned := range s.ActiveBans {
			if banned == ip {
				return false
			}
		}
		return true
	})
}

func TestGlobalFanout(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("global-ssh", "Global SSH brute force", protocol.ScopeGlobal, 2, 300, 10))
	credsA := c.enrollAgent(t, "agent-fan-a", "1.0.0")
	credsB := c.enrollAgent(t, "agent-fan-b", "1.0.0")
	a := newAgentHarness(t, c, credsA, agentHarnessOptions{})
	b := newAgentHarness(t, c, credsB, agentHarnessOptions{})
	a.waitRule(rule.ID)
	b.waitRule(rule.ID)

	ruleIP := "198.51.101.10"
	a.processLine(sshFailedLine(ruleIP))
	a.processLine(sshFailedLine(ruleIP))
	if !a.isBanned(ruleIP) {
		t.Fatalf("agent A did not ban %s from global rule", ruleIP)
	}
	ev := c.waitEvent(t, protocol.KindRuleMatch, ruleIP, "")
	if ev.Scope != protocol.ScopeGlobal || ev.DecisionID == "" {
		t.Fatalf("global rule event = %+v, want global decision id", ev)
	}
	waitFor(t, e2eWaitTimeout, "center global decision from rule event", func() bool {
		d, err := c.st.GetDecision(c.ctx, ev.DecisionID)
		return err == nil && d.Status == protocol.StatusActive && d.Scope == protocol.ScopeGlobal &&
			d.Source == protocol.SourceCenter && d.IP == ruleIP
	})
	waitFor(t, e2eWaitTimeout, "agent B bans "+ruleIP+" via global fanout", func() bool {
		if !b.isBanned(ruleIP) {
			return false
		}
		d, err := b.state().GetDecision(context.Background(), ev.DecisionID)
		return err == nil && d.Source == protocol.SourceCenter && d.Status == protocol.StatusActive
	})
	waitFor(t, e2eWaitTimeout, "agent A decision promoted to center source", func() bool {
		d, err := a.state().GetDecision(context.Background(), ev.DecisionID)
		return err == nil && d.Source == protocol.SourceCenter
	})
	if list := c.listDecisionsAPI(t, "ip="+ruleIP); list.Total == 0 || len(list.Decisions) == 0 {
		t.Fatalf("GET /api/decisions?ip=%s returned no decisions", ruleIP)
	}

	manualIP := "198.51.101.20"
	status, decision, body := c.manualBan(t, manualIP, protocol.ScopeGlobal, "", 180, "manual global ban")
	if status != http.StatusCreated {
		t.Fatalf("manual global ban = %d %s", status, string(body))
	}
	if decision.ID == "" || decision.Scope != protocol.ScopeGlobal {
		t.Fatalf("manual ban decision = %+v", decision)
	}
	waitFor(t, e2eWaitTimeout, "both agents ban manual global IP", func() bool {
		return a.isBanned(manualIP) && b.isBanned(manualIP)
	})
	for _, h := range []*agentHarness{a, b} {
		d, err := h.state().GetDecision(context.Background(), decision.ID)
		if err != nil {
			t.Fatalf("agent %s missing center decision %s: %v", h.creds.Hostname, decision.ID, err)
		}
		if d.Source != protocol.SourceCenter || d.Scope != protocol.ScopeGlobal {
			t.Fatalf("agent %s decision = %+v, want center global", h.creds.Hostname, d)
		}
	}

	unbanned := c.unbanDecision(t, decision.ID)
	if unbanned.Status != protocol.StatusRemoved {
		t.Fatalf("unban status = %q, want removed", unbanned.Status)
	}
	waitFor(t, e2eWaitTimeout, "both agents unban manual global IP", func() bool {
		return !a.isBanned(manualIP) && !b.isBanned(manualIP)
	})
	waitFor(t, e2eWaitTimeout, "ban_removed events from both agents", func() bool {
		events, err := c.st.ListEvents(c.ctx, store.EventFilter{Kind: protocol.KindBanRemoved, IP: manualIP, Limit: store.MaxEventLimit})
		if err != nil {
			return false
		}
		seen := map[string]bool{}
		for _, e := range events {
			if e.DecisionID == decision.ID {
				seen[e.ServerID] = true
			}
		}
		return seen[credsA.ServerID] && seen[credsB.ServerID]
	})
	if list := c.listEventsAPI(t, "kind=ban_removed&ip="+manualIP); list.Total < 2 {
		t.Fatalf("GET /api/events ban_removed total = %d, want >= 2", list.Total)
	}
	if list := c.listDecisionsAPI(t, "ip="+manualIP+"&status=removed"); list.Total != 1 {
		t.Fatalf("removed decisions for %s = %d, want 1", manualIP, list.Total)
	}
}

func TestWhitelistProtection(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("whitelist-ssh", "Whitelist SSH rule", protocol.ScopeGlobal, 1, 120, 10))
	credsA := c.enrollAgent(t, "agent-wl-a", "1.0.0")
	credsB := c.enrollAgent(t, "agent-wl-b", "1.0.0")
	localIP := "198.51.100.20"
	globalIP := "203.0.113.10"
	staleIP := "203.0.113.30"

	a := newAgentHarness(t, c, credsA, agentHarnessOptions{LocalWhitelist: []string{localIP}})
	b := newAgentHarness(t, c, credsB, agentHarnessOptions{})
	a.waitRule(rule.ID)
	b.waitRule(rule.ID)

	// A global whitelist update is persisted and automatically published as a
	// policy snapshot to both agents.
	c.setGlobalWhitelist(t, []string{globalIP})
	waitGlobal := func(h *agentHarness) {
		h.waitPolicy("global whitelist in snapshot", func(s protocol.PolicySnapshot) bool {
			for _, entry := range s.GlobalWhitelist {
				if entry == globalIP {
					return true
				}
			}
			return false
		})
	}
	waitGlobal(a)
	waitGlobal(b)

	// (1) A rule match on a globally whitelisted IP is rejected and reported.
	a.processLine(sshFailedLine(globalIP))
	evGlobal := c.waitEvent(t, protocol.KindBanRejectedWhitelist, globalIP, "")
	if !strings.Contains(evGlobal.Reason, "global_whitelist") || evGlobal.Scope != protocol.ScopeGlobal {
		t.Fatalf("global whitelist rejection event = %+v", evGlobal)
	}
	if a.isBanned(globalIP) {
		t.Fatalf("agent banned globally whitelisted IP %s", globalIP)
	}
	if _, err := c.st.GetDecision(c.ctx, evGlobal.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("whitelist rejection created a decision: %v", err)
	}
	c.waitAudit(t, "decision.report", evGlobal.DecisionID, "state=rejected_whitelist")

	// (2) A rule match on an agent-local whitelist IP is rejected and reported.
	a.processLine(sshFailedLine(localIP))
	evLocal := c.waitEvent(t, protocol.KindBanRejectedWhitelist, localIP, "")
	if !strings.Contains(evLocal.Reason, "local_whitelist") {
		t.Fatalf("local whitelist rejection event = %+v", evLocal)
	}
	if a.isBanned(localIP) {
		t.Fatalf("agent banned locally whitelisted IP %s", localIP)
	}
	if _, err := c.st.GetDecision(c.ctx, evLocal.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("local whitelist rejection created a decision: %v", err)
	}

	// (3) A manual center ban of a globally whitelisted IP returns 422.
	status, _, body := c.manualBan(t, globalIP, protocol.ScopeGlobal, "", 120, "manual global whitelist")
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("manual ban of global whitelist IP = %d %s, want 422", status, string(body))
	}
	var wlErr protocol.ErrorResponse
	if err := json.Unmarshal(body, &wlErr); err != nil {
		t.Fatalf("decode whitelist error: %v", err)
	}
	if wlErr.Error.Code != protocol.ErrCodeWhitelistProtected {
		t.Fatalf("whitelist error code = %q, want %q", wlErr.Error.Code, protocol.ErrCodeWhitelistProtected)
	}
	if list := c.listDecisionsAPI(t, "ip="+globalIP); list.Total != 0 {
		t.Fatalf("manual whitelist rejection stored %d decisions", list.Total)
	}

	// (4) A manual ban delivered to an agent with a local whitelist is rejected
	// there, never reaches the enforcer, and is reported back.
	status, manual, body := c.manualBan(t, localIP, protocol.ScopeLocal, credsA.ServerID, 180, "manual local whitelist")
	if status != http.StatusCreated {
		t.Fatalf("manual local ban = %d %s", status, string(body))
	}
	evManual := c.waitEvent(t, protocol.KindBanRejectedWhitelist, localIP, manual.ID)
	if !strings.Contains(evManual.Reason, "local_whitelist") {
		t.Fatalf("manual local whitelist rejection event = %+v", evManual)
	}
	if a.isBanned(localIP) {
		t.Fatalf("agent applied manual ban to locally whitelisted IP %s", localIP)
	}
	if b.isBanned(localIP) {
		t.Fatalf("unrelated agent B banned %s", localIP)
	}
	c.waitAudit(t, "decision.report", manual.ID, "state=rejected_whitelist")
	waitFor(t, e2eWaitTimeout, "rejected manual local ban marked removed", func() bool {
		d, err := c.st.GetDecision(c.ctx, manual.ID)
		return err == nil && d.Status == protocol.StatusRemoved
	})
	if list := c.listDecisionsAPI(t, "ip="+localIP+"&status=active"); list.Total != 0 {
		t.Fatalf("active decisions for %s = %d, want 0", localIP, list.Total)
	}
	rejectionCount := func() int {
		events, err := c.st.ListEvents(c.ctx, store.EventFilter{Kind: protocol.KindBanRejectedWhitelist, IP: localIP, Limit: store.MaxEventLimit})
		if err != nil {
			return -1
		}
		n := 0
		for _, ev := range events {
			if ev.DecisionID == manual.ID {
				n++
			}
		}
		return n
	}
	if got := rejectionCount(); got != 1 {
		t.Fatalf("ban_rejected_whitelist events for manual decision = %d, want 1", got)
	}
	// Reconnecting A must not receive the rejected decision again or produce
	// another rejection event because the center decision is now removed.
	a.stop()
	c.waitServerOffline(t, credsA.ServerID)
	a.start()
	a.waitInitialSync()
	time.Sleep(150 * time.Millisecond)
	if got := rejectionCount(); got != 1 {
		t.Fatalf("ban_rejected_whitelist events after reconnect = %d, want 1", got)
	}
	if a.isBanned(localIP) {
		t.Fatalf("agent A banned locally whitelisted IP %s after reconnect", localIP)
	}

	// (4b) A global manual ban rejected by A because of its local whitelist is
	// marked removed and broadcasts an unban so B (which may have applied it)
	// withdraws the ban as well.
	status, globalManual, body := c.manualBan(t, localIP, protocol.ScopeGlobal, "", 180, "manual global local whitelist")
	if status != http.StatusCreated {
		t.Fatalf("manual global ban = %d %s", status, string(body))
	}
	evGlobalManual := c.waitEvent(t, protocol.KindBanRejectedWhitelist, localIP, globalManual.ID)
	if !strings.Contains(evGlobalManual.Reason, "local_whitelist") {
		t.Fatalf("manual global whitelist rejection event = %+v", evGlobalManual)
	}
	waitFor(t, e2eWaitTimeout, "rejected global manual ban marked removed", func() bool {
		d, err := c.st.GetDecision(c.ctx, globalManual.ID)
		return err == nil && d.Status == protocol.StatusRemoved
	})
	c.waitAudit(t, "decision.report", globalManual.ID, "status=removed")
	waitFor(t, e2eWaitTimeout, "both agents withdraw rejected global manual ban", func() bool {
		if a.isBanned(localIP) || b.isBanned(localIP) {
			return false
		}
		_, errA := a.state().GetDecision(context.Background(), globalManual.ID)
		_, errB := b.state().GetDecision(context.Background(), globalManual.ID)
		return errors.Is(errA, state.ErrDecisionNotFound) && errors.Is(errB, state.ErrDecisionNotFound)
	})
	if list := c.listDecisionsAPI(t, "ip="+localIP+"&status=active"); list.Total != 0 {
		t.Fatalf("active decisions for %s after global rejection = %d, want 0", localIP, list.Total)
	}

	// (5) A global rule_match event for a newly whitelisted IP that the agent
	// does not know yet (snapshot not yet delivered) is rejected by the center:
	// only the event and audit are stored, no center decision is created, and
	// no ban is broadcast.
	c.setStoredGlobalWhitelistNoPublish(t, []string{globalIP, staleIP})
	a.processLine(sshFailedLine(staleIP))
	evStale := c.waitEvent(t, protocol.KindRuleMatch, staleIP, "")
	c.waitAudit(t, "rule_match.rejected_whitelist", evStale.ID, "whitelist_protected")
	if _, err := c.st.GetDecision(c.ctx, evStale.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("center created decision for globally whitelisted event: %v", err)
	}
	if list := c.listDecisionsAPI(t, "ip="+staleIP); list.Total != 0 {
		t.Fatalf("center stored %d decisions for stale-whitelist IP", list.Total)
	}
	if b.isBanned(staleIP) {
		t.Fatalf("center broadcast ban for globally whitelisted IP %s", staleIP)
	}
	// Pushing the updated global whitelist reconciles the agent's local
	// global-scope decision away and unbans the IP.
	c.publishPolicy(t)
	waitFor(t, e2eWaitTimeout, "agent reconciles stale whitelist ban", func() bool {
		if a.isBanned(staleIP) {
			return false
		}
		_, err := a.state().GetDecision(context.Background(), evStale.DecisionID)
		return errors.Is(err, state.ErrDecisionNotFound)
	})
}

func TestWhitelistExpansionRevokesExistingBans(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("wl-expand-ssh", "Whitelist expansion local rule", protocol.ScopeLocal, 1, 300, 10))
	credsA := c.enrollAgent(t, "agent-wl-exp-a", "1.0.0")
	credsB := c.enrollAgent(t, "agent-wl-exp-b", "1.0.0")
	a := newAgentHarness(t, c, credsA, agentHarnessOptions{})
	b := newAgentHarness(t, c, credsB, agentHarnessOptions{})
	a.waitRule(rule.ID)
	b.waitRule(rule.ID)

	manualIP := "198.51.100.5"
	status, manual, body := c.manualBan(t, manualIP, protocol.ScopeGlobal, "", 600, "manual ban before whitelist")
	if status != http.StatusCreated {
		t.Fatalf("manual global ban = %d %s", status, string(body))
	}
	waitFor(t, e2eWaitTimeout, "both agents apply manual ban "+manualIP, func() bool {
		return a.isBanned(manualIP) && b.isBanned(manualIP)
	})

	localIP := "198.51.100.6"
	a.processLine(sshFailedLine(localIP))
	if !a.isBanned(localIP) {
		t.Fatalf("agent A did not locally ban %s", localIP)
	}
	localEv := c.waitEvent(t, protocol.KindRuleMatch, localIP, "")
	if localEv.Scope != protocol.ScopeLocal || localEv.DecisionID == "" {
		t.Fatalf("local rule_match event = %+v, want local decision id", localEv)
	}
	localDecisionID := localEv.DecisionID
	waitFor(t, e2eWaitTimeout, "agent A persisted local rule decision", func() bool {
		d, err := a.state().GetDecision(context.Background(), localDecisionID)
		return err == nil && d.Source == protocol.SourceAgentRule && d.Scope == protocol.ScopeLocal && d.Status == protocol.StatusActive
	})

	// Expanding the global whitelist must revoke already-active center and
	// local rule bans for the newly protected IPs.
	c.setGlobalWhitelist(t, []string{manualIP, localIP})

	waitFor(t, e2eWaitTimeout, "center revokes manual decision on whitelist expansion", func() bool {
		d, err := c.st.GetDecision(c.ctx, manual.ID)
		return err == nil && d.Status == protocol.StatusRemoved
	})
	waitFor(t, e2eWaitTimeout, "agents drop newly whitelisted bans", func() bool {
		if a.isBanned(manualIP) || b.isBanned(manualIP) || a.isBanned(localIP) {
			return false
		}
		if _, err := a.state().GetDecision(context.Background(), manual.ID); !errors.Is(err, state.ErrDecisionNotFound) {
			return false
		}
		if _, err := b.state().GetDecision(context.Background(), manual.ID); !errors.Is(err, state.ErrDecisionNotFound) {
			return false
		}
		_, err := a.state().GetDecision(context.Background(), localDecisionID)
		return errors.Is(err, state.ErrDecisionNotFound)
	})
	if a.enforcer().unbanCount(manualIP) == 0 || a.enforcer().unbanCount(localIP) == 0 {
		t.Fatalf("enforcer.Unban not called for whitelisted IPs: manual=%d local=%d",
			a.enforcer().unbanCount(manualIP), a.enforcer().unbanCount(localIP))
	}

	// The published snapshot must no longer advertise the revoked center
	// decision as active and must carry the expanded whitelist.
	a.waitPolicy("expanded whitelist snapshot without revoked decision", func(s protocol.PolicySnapshot) bool {
		hasManual, hasLocal := false, false
		for _, entry := range s.GlobalWhitelist {
			if entry == manualIP {
				hasManual = true
			}
			if entry == localIP {
				hasLocal = true
			}
		}
		if !hasManual || !hasLocal {
			return false
		}
		for _, id := range s.ActiveCenterDecisionIDs {
			if id == manual.ID {
				return false
			}
		}
		return true
	})

	// ban_removed events are queued by each agent after its local state has
	// already dropped the ban, so they may still be in flight to the center.
	var seenManual map[string]bool
	waitFor(t, e2eWaitTimeout, "both agents report manual ban_removed", func() bool {
		events, err := c.st.ListEvents(c.ctx, store.EventFilter{Kind: protocol.KindBanRemoved, IP: manualIP, Limit: store.MaxEventLimit})
		if err != nil {
			return false
		}
		seenManual = map[string]bool{}
		for _, ev := range events {
			if ev.DecisionID == manual.ID {
				seenManual[ev.ServerID] = true
			}
		}
		return seenManual[credsA.ServerID] && seenManual[credsB.ServerID]
	})
	evLocal := c.waitEvent(t, protocol.KindBanRemoved, localIP, localDecisionID)
	if evLocal.ServerID != credsA.ServerID {
		t.Fatalf("local whitelist ban_removed event = %+v, want server %s", evLocal, credsA.ServerID)
	}
	c.waitAudit(t, "decision.report", manual.ID, "state=removed")
	c.waitAudit(t, "decision.report", localDecisionID, "state=removed")

	if list := c.listDecisionsAPI(t, "ip="+manualIP); len(list.Decisions) != 1 || list.Decisions[0].Status != protocol.StatusRemoved {
		t.Fatalf("center decisions for %s = %+v, want one removed decision", manualIP, list.Decisions)
	}
	if list := c.listDecisionsAPI(t, "ip="+localIP); len(list.Decisions) != 1 ||
		list.Decisions[0].ID != localDecisionID || list.Decisions[0].Status != protocol.StatusRemoved {
		t.Fatalf("center decisions for local-rule whitelisted IP %s = %+v, want one removed decision", localIP, list.Decisions)
	}
}

func TestLocalRuleDecisionListedAndUnbannable(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("local-manage-ssh", "Local manageable rule", protocol.ScopeLocal, 1, 300, 10))
	creds := c.enrollAgent(t, "agent-local-manage", "1.0.0")
	a := newAgentHarness(t, c, creds, agentHarnessOptions{})
	a.waitRule(rule.ID)

	ip := "198.51.100.70"
	a.processLine(sshFailedLine(ip))
	if !a.isBanned(ip) {
		t.Fatalf("agent did not apply local rule ban for %s", ip)
	}
	ev := c.waitEvent(t, protocol.KindRuleMatch, ip, "")
	if ev.Scope != protocol.ScopeLocal || ev.DecisionID == "" {
		t.Fatalf("local rule_match event = %+v, want local decision id", ev)
	}
	decision, err := c.st.GetDecision(c.ctx, ev.DecisionID)
	if err != nil {
		t.Fatalf("center decision for local rule_match %s: %v", ev.DecisionID, err)
	}
	if decision.Scope != protocol.ScopeLocal || decision.ServerID != creds.ServerID ||
		decision.IP != ip || decision.RuleID != rule.ID || decision.Source != protocol.SourceAgentRule ||
		decision.Status != protocol.StatusActive || decision.ExpiresAt != ev.ExpiresAt {
		t.Fatalf("local rule decision = %+v, want active agent_rule decision for server %s", decision, creds.ServerID)
	}
	c.waitAudit(t, "rule_match.ban", ev.DecisionID, "event_id="+ev.ID)
	list := c.listDecisionsAPI(t, "ip="+ip+"&scope=local&status=active")
	if list.Total != 1 || len(list.Decisions) != 1 || list.Decisions[0].ID != ev.DecisionID {
		t.Fatalf("GET /api/decisions for local rule ban = %+v, want decision %s", list, ev.DecisionID)
	}

	unbanned := c.unbanDecision(t, ev.DecisionID)
	if unbanned.Status != protocol.StatusRemoved {
		t.Fatalf("unban local rule decision status = %q, want removed", unbanned.Status)
	}
	waitFor(t, e2eWaitTimeout, "agent withdraws manually unbanned local rule ban", func() bool {
		if a.isBanned(ip) {
			return false
		}
		_, err := a.state().GetDecision(context.Background(), ev.DecisionID)
		return errors.Is(err, state.ErrDecisionNotFound)
	})
	if a.enforcer().unbanCount(ip) == 0 {
		t.Fatalf("enforcer.Unban was not called for manually unbanned local rule IP %s", ip)
	}
	removedEv := c.waitEvent(t, protocol.KindBanRemoved, ip, ev.DecisionID)
	if !strings.Contains(removedEv.Reason, "unbanned") {
		t.Fatalf("ban_removed event reason = %q, want unban reason", removedEv.Reason)
	}
	c.waitAudit(t, "decision.report", ev.DecisionID, "state=removed")
	removed := c.listDecisionsAPI(t, "ip="+ip+"&status=removed")
	if removed.Total != 1 || len(removed.Decisions) != 1 || removed.Decisions[0].ID != ev.DecisionID {
		t.Fatalf("GET /api/decisions?status=removed = %+v, want removed decision %s", removed, ev.DecisionID)
	}
}

func TestWhitelistPendingLocalRuleMatchRejected(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("wl-pending-local-ssh", "Whitelist pending local rule", protocol.ScopeLocal, 1, 300, 10))
	credsA := c.enrollAgent(t, "agent-wl-pending-a", "1.0.0")
	credsB := c.enrollAgent(t, "agent-wl-pending-b", "1.0.0")
	a := newAgentHarness(t, c, credsA, agentHarnessOptions{})
	b := newAgentHarness(t, c, credsB, agentHarnessOptions{})
	a.waitRule(rule.ID)
	b.waitRule(rule.ID)

	ip := "203.0.113.40"
	// The center already has the expanded whitelist, but no snapshot has been
	// delivered to the agents yet.
	c.setStoredGlobalWhitelistNoPublish(t, []string{ip})

	a.processLine(sshFailedLine(ip))
	if !a.isBanned(ip) {
		t.Fatalf("agent A did not apply local rule before whitelist snapshot arrived")
	}
	ev := c.waitEvent(t, protocol.KindRuleMatch, ip, "")
	if ev.Scope != protocol.ScopeLocal || ev.DecisionID == "" {
		t.Fatalf("local rule_match event = %+v, want local decision id", ev)
	}
	// The center must validate the global whitelist for local rule_match bans
	// as well and audit the rejection without creating a center decision.
	c.waitAudit(t, "rule_match.rejected_whitelist", ev.ID, "whitelist_protected")
	if _, err := c.st.GetDecision(c.ctx, ev.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("center created decision for whitelisted local rule event: %v", err)
	}
	if b.isBanned(ip) {
		t.Fatalf("unrelated agent B banned %s from a local rule event", ip)
	}

	// Once the snapshot with the new whitelist arrives, the agent removes the
	// stale local decision and unbans the newly whitelisted IP.
	c.publishPolicy(t)
	waitFor(t, e2eWaitTimeout, "agent reconciles local ban after whitelist snapshot", func() bool {
		if a.isBanned(ip) {
			return false
		}
		_, err := a.state().GetDecision(context.Background(), ev.DecisionID)
		return errors.Is(err, state.ErrDecisionNotFound)
	})
	if a.enforcer().unbanCount(ip) == 0 {
		t.Fatalf("enforcer.Unban not called for locally whitelisted IP %s", ip)
	}
	removedEv := c.waitEvent(t, protocol.KindBanRemoved, ip, ev.DecisionID)
	if !strings.Contains(removedEv.Reason, "whitelist") {
		t.Fatalf("ban_removed event reason = %q, want whitelist reason", removedEv.Reason)
	}
	c.waitAudit(t, "decision.report", ev.DecisionID, "state=removed")
}

func TestOfflineCatchUp(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("global-offline", "Global offline rule", protocol.ScopeGlobal, 1, 300, 10))
	creds := c.enrollAgent(t, "agent-offline", "1.0.0")
	a := newAgentHarness(t, c, creds, agentHarnessOptions{})
	a.waitRule(rule.ID)

	ip1 := "198.51.102.10"
	ip2 := "198.51.102.11"

	c.stop()
	c.waitServerOffline(t, creds.ServerID)

	// While the center is down the agent keeps enforcing locally and queues
	// events in its durable offline queue.
	a.processLine(sshFailedLine(ip1))
	a.processLine(sshFailedLine(ip2))
	if !a.isBanned(ip1) || !a.isBanned(ip2) {
		t.Fatalf("agent must keep local bans while center is offline")
	}
	waitFor(t, e2eWaitTimeout, "offline event queue depth >= 2", func() bool {
		return a.queueDepth() >= 2
	})
	if events, err := c.st.ListEvents(c.ctx, store.EventFilter{Kind: protocol.KindRuleMatch, Limit: store.MaxEventLimit}); err == nil && len(events) != 0 {
		t.Fatalf("center stored events while offline: %+v", events)
	}

	// Restart the center; the agent reconnects, replays queued events, waits
	// for acks, then reconciles from the policy snapshot.
	c.start()
	ev1 := c.waitEvent(t, protocol.KindRuleMatch, ip1, "")
	ev2 := c.waitEvent(t, protocol.KindRuleMatch, ip2, "")
	waitFor(t, e2eWaitTimeout, "offline queue drained after reconnect", func() bool {
		return a.queueDepth() == 0
	})
	for _, ev := range []protocol.Event{ev1, ev2} {
		ev := ev
		if ev.ServerID != creds.ServerID || ev.Scope != protocol.ScopeGlobal || ev.DecisionID == "" {
			t.Fatalf("replayed event = %+v", ev)
		}
		waitFor(t, e2eWaitTimeout, "center decision for replayed event "+ev.ID, func() bool {
			d, err := c.st.GetDecision(c.ctx, ev.DecisionID)
			return err == nil && d.Status == protocol.StatusActive && d.Scope == protocol.ScopeGlobal && d.Source == protocol.SourceCenter
		})
		c.waitAudit(t, "rule_match.ban", ev.DecisionID, "event_id="+ev.ID)
	}
	eventsResp := c.listEventsAPI(t, "kind=rule_match")
	if eventsResp.Total < 2 {
		t.Fatalf("GET /api/events rule_match total = %d, want >= 2", eventsResp.Total)
	}
	auditResp := c.listAuditAPI(t, "action=rule_match.ban&limit=200")
	if auditResp.Total < 2 {
		t.Fatalf("GET /api/audit rule_match.ban total = %d, want >= 2", auditResp.Total)
	}
	if !a.isBanned(ip1) || !a.isBanned(ip2) {
		t.Fatalf("agent lost local bans after reconnect")
	}
}

func TestOfflineUnbanReconcile(t *testing.T) {
	c := newCenterHarness(t)
	creds := c.enrollAgent(t, "agent-reconcile", "1.0.0")
	a := newAgentHarness(t, c, creds, agentHarnessOptions{})
	a.waitInitialSync()

	ip := "198.51.103.10"
	status, decision, body := c.manualBan(t, ip, protocol.ScopeGlobal, "", 600, "ban before offline")
	if status != http.StatusCreated {
		t.Fatalf("manual ban = %d %s", status, string(body))
	}
	waitFor(t, e2eWaitTimeout, "agent applies center ban "+ip, func() bool {
		if !a.isBanned(ip) {
			return false
		}
		d, err := a.state().GetDecision(context.Background(), decision.ID)
		return err == nil && d.Source == protocol.SourceCenter && d.Status == protocol.StatusActive
	})

	// Take the agent offline while the center stays up.
	a.stop()
	c.waitServerOffline(t, creds.ServerID)
	unbanned := c.unbanDecision(t, decision.ID)
	if unbanned.Status != protocol.StatusRemoved {
		t.Fatalf("unban status = %q, want removed", unbanned.Status)
	}

	// Restarting the agent recreates the enforcer from persisted active
	// decisions, reconnects, then reconciles from the snapshot: the removed
	// center decision is deleted, the IP unbanned, and ban_removed reported.
	a.start()
	waitFor(t, e2eWaitTimeout, "agent unbans reconciled IP "+ip, func() bool {
		if a.isBanned(ip) {
			return false
		}
		_, err := a.state().GetDecision(context.Background(), decision.ID)
		return errors.Is(err, state.ErrDecisionNotFound)
	})
	enf := a.enforcer()
	if enf.unbanCount(ip) == 0 {
		t.Fatalf("enforcer.Unban was not called during snapshot reconciliation")
	}
	if enf.banCount(ip) == 0 {
		t.Fatalf("restarted agent did not restore the persisted center ban before reconciling")
	}
	ev := c.waitEvent(t, protocol.KindBanRemoved, ip, decision.ID)
	if ev.Reason != "reconcile_removed" {
		t.Fatalf("ban_removed event = %+v, want reason reconcile_removed", ev)
	}
	c.waitAudit(t, "decision.removed", decision.ID, "event_id="+ev.ID)
	c.waitAudit(t, "decision.report", decision.ID, "state=removed")
	if list := c.listDecisionsAPI(t, "ip="+ip); len(list.Decisions) != 1 || list.Decisions[0].Status != protocol.StatusRemoved {
		t.Fatalf("center decisions for %s = %+v, want one removed decision", ip, list.Decisions)
	}
}

func TestOfflineExpiredEventNoResurrect(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("global-expired", "Global expired event rule", protocol.ScopeGlobal, 1, 30, 10))
	credsA := c.enrollAgent(t, "agent-exp-a", "1.0.0")
	credsB := c.enrollAgent(t, "agent-exp-b", "1.0.0")
	a := newAgentHarness(t, c, credsA, agentHarnessOptions{})
	b := newAgentHarness(t, c, credsB, agentHarnessOptions{})
	a.waitRule(rule.ID)
	b.waitRule(rule.ID)

	ip := "198.51.104.10"
	c.stop()
	c.waitServerOffline(t, credsA.ServerID)
	c.waitServerOffline(t, credsB.ServerID)

	// The rule_match event is produced while offline and the ban then expires
	// before the agent can reconnect.
	a.processLine(sshFailedLine(ip))
	if !a.isBanned(ip) {
		t.Fatalf("agent did not ban %s while offline", ip)
	}
	c.clock.Advance(31 * time.Second)
	waitFor(t, e2eWaitTimeout, "offline decision expires locally", func() bool {
		decisions, err := a.state().ListDecisions(context.Background())
		if err != nil {
			return false
		}
		for _, d := range decisions {
			if d.IP == ip && d.Status == protocol.StatusActive && d.ExpiresAt > c.clock.NowMS() {
				return false
			}
		}
		return true
	})
	// Keep A offline while B reconnects and becomes synced, so any erroneous
	// ban broadcast for the expired event would be observable on B.
	a.stop()

	c.start()
	c.waitServerOnline(t, credsB.ServerID)
	c.publishPolicy(t)
	settings, err := c.st.GetSettings(c.ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	rev := settings.PolicyRevision
	b.waitPolicy("policy revision after restart", func(s protocol.PolicySnapshot) bool {
		return s.Revision >= rev
	})

	a.start()
	ev := c.waitEvent(t, protocol.KindRuleMatch, ip, "")
	if ev.Scope != protocol.ScopeGlobal || ev.DecisionID == "" {
		t.Fatalf("expired rule_match event = %+v", ev)
	}
	c.waitAudit(t, "rule_match.expired", ev.ID, "decision_id="+ev.DecisionID)
	if _, err := c.st.GetDecision(c.ctx, ev.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("expired event resurrected center decision: %v", err)
	}
	if list := c.listDecisionsAPI(t, "ip="+ip); list.Total != 0 {
		t.Fatalf("center stored %d decisions for expired event IP", list.Total)
	}
	if b.isBanned(ip) {
		t.Fatalf("agent B was banned by an expired global rule_match event")
	}
	waitFor(t, e2eWaitTimeout, "offline queue drained after expired event replay", func() bool {
		return a.queueDepth() == 0
	})
	if a.isBanned(ip) {
		t.Fatalf("agent A still has the expired ban applied")
	}
}

func TestCircuitBreaker(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("cb-rule", "Circuit breaker rule", protocol.ScopeLocal, 1, 300, 2))
	creds := c.enrollAgent(t, "agent-cb", "1.0.0")
	a := newAgentHarness(t, c, creds, agentHarnessOptions{})
	a.waitRule(rule.ID)

	ips := []string{"198.51.105.1", "198.51.105.2", "198.51.105.3"}
	for _, ip := range ips {
		a.processLine(sshFailedLine(ip))
	}
	for _, ip := range ips {
		if !a.isBanned(ip) {
			t.Fatalf("agent did not ban %s before circuit breaker tripped", ip)
		}
	}
	ev := c.waitEvent(t, protocol.KindCircuitBreaker, "", "")
	if ev.RuleID != rule.ID || ev.Action != protocol.ActionPause || ev.ServerID != creds.ServerID || ev.Reason == "" {
		t.Fatalf("circuit_breaker event = %+v, want pause for rule %s", ev, rule.ID)
	}

	paused, err := a.state().PausedRules(context.Background())
	if err != nil {
		t.Fatalf("PausedRules: %v", err)
	}
	if len(paused) != 1 || paused[0].RuleID != rule.ID {
		t.Fatalf("persisted paused rules = %+v, want %s", paused, rule.ID)
	}
	enginePaused := a.runtime().Engine().PausedRules()
	if len(enginePaused) != 1 || enginePaused[0] != rule.ID {
		t.Fatalf("engine paused rules = %v, want [%s]", enginePaused, rule.ID)
	}
	waitFor(t, e2eWaitTimeout, "server paused_rules reports "+rule.ID, func() bool {
		s, err := c.st.GetServer(c.ctx, creds.ServerID)
		if err != nil {
			return false
		}
		for _, id := range s.PausedRules {
			if id == rule.ID {
				return true
			}
		}
		return false
	})
	server := c.server(t, creds.ServerID)
	hasPaused := false
	for _, id := range server.PausedRules {
		if id == rule.ID {
			hasPaused = true
		}
	}
	if !hasPaused {
		t.Fatalf("GET /api/servers/%s paused_rules = %v, want %s", creds.ServerID, server.PausedRules, rule.ID)
	}

	// While paused the rule no longer bans new offenders.
	ip4 := "198.51.105.4"
	a.processLine(sshFailedLine(ip4))
	if a.isBanned(ip4) {
		t.Fatalf("paused rule still banned %s", ip4)
	}
	if list := c.listEventsAPI(t, "ip="+ip4); list.Total != 0 {
		t.Fatalf("paused rule emitted %d events for %s", list.Total, ip4)
	}

	// A new rule version clears the pause and the rule resumes enforcing.
	updated := c.updateRule(t, rule.ID, map[string]any{"ban_seconds": 301})
	if updated.Version != 2 {
		t.Fatalf("updated rule version = %d, want 2", updated.Version)
	}
	a.waitPolicy("rule version 2", func(s protocol.PolicySnapshot) bool {
		for _, r := range s.Rules {
			if r.ID == rule.ID && r.Version == updated.Version {
				return true
			}
		}
		return false
	})
	waitFor(t, e2eWaitTimeout, "pause cleared after rule version change", func() bool {
		if len(a.runtime().Engine().PausedRules()) != 0 {
			return false
		}
		paused, err := a.state().PausedRules(context.Background())
		return err == nil && len(paused) == 0
	})
	a.processLine(sshFailedLine(ip4))
	if !a.isBanned(ip4) {
		t.Fatalf("rule did not resume banning after version change")
	}
}

func TestRulePersistenceAfterRestart(t *testing.T) {
	c := newCenterHarness(t)
	creds := c.enrollAgent(t, "agent-persist", "1.0.0")
	a := newAgentHarness(t, c, creds, agentHarnessOptions{})
	a.waitInitialSync()

	draftRule := sshRule("ai-draft-ssh", "AI draft SSH rule", protocol.ScopeLocal, 2, 240, 10)
	draftRule.Enabled = false
	draft, err := c.st.CreateAIDraft(c.ctx, store.AIDraft{
		Rule:      draftRule,
		Summary:   "AI proposed SSH brute force rule",
		CreatedBy: "ai",
	})
	if err != nil {
		t.Fatalf("CreateAIDraft: %v", err)
	}
	status, body := c.post(t, "/api/ai/drafts/"+draft.ID+"/approve", nil)
	if status != http.StatusOK {
		t.Fatalf("POST approve draft = %d %s", status, string(body))
	}
	var approved store.AIDraft
	if err := json.Unmarshal(body, &approved); err != nil {
		t.Fatalf("decode approved draft: %v", err)
	}
	if approved.Status != store.DraftStatusApproved || approved.RuleID != draftRule.ID || approved.ReviewedBy != e2eAdminUser {
		t.Fatalf("approved draft = %+v", approved)
	}

	status, body = c.get(t, "/api/rules")
	if status != http.StatusOK {
		t.Fatalf("GET /api/rules = %d %s", status, string(body))
	}
	var rulesList struct {
		Rules []protocol.Rule `json:"rules"`
	}
	if err := json.Unmarshal(body, &rulesList); err != nil {
		t.Fatalf("decode rules: %v", err)
	}
	foundRule := false
	for _, r := range rulesList.Rules {
		if r.ID == draftRule.ID && r.Enabled && r.Version == 1 {
			foundRule = true
		}
	}
	if !foundRule {
		t.Fatalf("approved rule not found enabled at version 1: %+v", rulesList.Rules)
	}

	snap := a.waitRule(draftRule.ID)
	snapRule := findRule(snap, draftRule.ID)
	if snapRule == nil || !snapRule.Enabled || snapRule.Version != 1 {
		t.Fatalf("agent snapshot rule = %+v, want approved rule enabled", snapRule)
	}

	// Stop the center, restart the agent from its persisted local state, and
	// verify the rule keeps enforcing from the local snapshot alone.
	c.stop()
	c.waitServerOffline(t, creds.ServerID)
	a.stop()
	a.start()

	loaded, err := a.loadPolicy()
	if err != nil {
		t.Fatalf("load persisted policy after restart: %v", err)
	}
	if r := findRule(loaded, draftRule.ID); r == nil || !r.Enabled {
		t.Fatalf("persisted policy after restart = %+v, want rule %s", loaded.Rules, draftRule.ID)
	}

	ip := "198.51.106.10"
	a.processLine(sshFailedLine(ip))
	a.processLine(sshFailedLine(ip))
	if !a.isBanned(ip) {
		t.Fatalf("restarted agent did not enforce persisted rule against %s", ip)
	}
	decisions, err := a.state().ListDecisions(context.Background())
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	foundDecision := false
	for _, d := range decisions {
		if d.IP == ip && d.RuleID == draftRule.ID && d.Scope == protocol.ScopeLocal &&
			d.Source == protocol.SourceAgentRule && d.Status == protocol.StatusActive {
			foundDecision = true
		}
	}
	if !foundDecision {
		t.Fatalf("restarted agent decisions = %+v, want active local decision for %s", decisions, ip)
	}
	if a.queueDepth() == 0 {
		t.Fatalf("expected offline rule_match event to be queued")
	}

	// Once the center returns, the queued event is uploaded normally.
	c.start()
	c.waitEvent(t, protocol.KindRuleMatch, ip, "")
	waitFor(t, e2eWaitTimeout, "event queue drained after center returns", func() bool {
		return a.queueDepth() == 0
	})
}

func findRule(snap protocol.PolicySnapshot, id string) *protocol.Rule {
	for i := range snap.Rules {
		if snap.Rules[i].ID == id {
			return &snap.Rules[i]
		}
	}
	return nil
}

func TestOfflineUnbanLocalRuleDecisionReconcile(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("local-offline-unban-ssh", "Local offline unban rule", protocol.ScopeLocal, 1, 300, 10))
	creds := c.enrollAgent(t, "agent-local-offline-unban", "1.0.0")
	a := newAgentHarness(t, c, creds, agentHarnessOptions{})
	a.waitRule(rule.ID)

	ip := "198.51.100.81"
	a.processLine(sshFailedLine(ip))
	if !a.isBanned(ip) {
		t.Fatalf("agent did not locally ban %s", ip)
	}
	ev := c.waitEvent(t, protocol.KindRuleMatch, ip, "")
	if ev.Scope != protocol.ScopeLocal || ev.DecisionID == "" {
		t.Fatalf("local rule_match event = %+v, want local decision id", ev)
	}
	waitFor(t, e2eWaitTimeout, "center stores active local rule decision", func() bool {
		d, err := c.st.GetDecision(c.ctx, ev.DecisionID)
		return err == nil && d.Status == protocol.StatusActive && d.Scope == protocol.ScopeLocal &&
			d.ServerID == creds.ServerID && d.Source == protocol.SourceAgentRule && d.IP == ip
	})
	if d, err := a.state().GetDecision(context.Background(), ev.DecisionID); err != nil ||
		d.Status != protocol.StatusActive || d.Source != protocol.SourceAgentRule {
		t.Fatalf("agent local decision before offline = %+v, err=%v", d, err)
	}

	// Take the agent offline while its local rule ban is active, then unban it
	// through the center API.
	a.stop()
	c.waitServerOffline(t, creds.ServerID)
	if unbanned := c.unbanDecision(t, ev.DecisionID); unbanned.Status != protocol.StatusRemoved {
		t.Fatalf("offline unban status = %q, want removed", unbanned.Status)
	}

	// Restarting the agent restores the persisted local decision to a fresh
	// Enforcer, reconnects, then reconciles it away from the snapshot because
	// its ID is no longer in active_center_decision_ids.
	a.start()
	waitFor(t, e2eWaitTimeout, "restarted agent unbans locally rule-banned IP "+ip, func() bool {
		if a.isBanned(ip) {
			return false
		}
		_, err := a.state().GetDecision(context.Background(), ev.DecisionID)
		return errors.Is(err, state.ErrDecisionNotFound)
	})
	enf := a.enforcer()
	if enf.unbanCount(ip) == 0 {
		t.Fatalf("enforcer.Unban was not called while reconciling offline-unbanned local rule ban for %s", ip)
	}
	if enf.banCount(ip) == 0 {
		t.Fatalf("restarted agent did not restore the persisted local rule ban before reconciling %s", ip)
	}
	removedEv := c.waitEvent(t, protocol.KindBanRemoved, ip, ev.DecisionID)
	if removedEv.Reason != "reconcile_removed" || removedEv.Scope != protocol.ScopeLocal ||
		removedEv.Action != protocol.ActionUnban || removedEv.ServerID != creds.ServerID {
		t.Fatalf("reconcile ban_removed event = %+v", removedEv)
	}
	c.waitAudit(t, "decision.removed", ev.DecisionID, "event_id="+removedEv.ID)
	c.waitAudit(t, "decision.report", ev.DecisionID, "state=removed")
	if list := c.listDecisionsAPI(t, "ip="+ip+"&status=removed"); list.Total != 1 ||
		len(list.Decisions) != 1 || list.Decisions[0].ID != ev.DecisionID {
		t.Fatalf("center removed local rule decisions = %+v, want %s", list, ev.DecisionID)
	}
}

func TestLocalRuleDecisionReconnectPreservesSource(t *testing.T) {
	c := newCenterHarness(t)
	rule := c.createRule(t, sshRule("local-reconnect-source-ssh", "Local reconnect source rule", protocol.ScopeLocal, 1, 300, 10))
	creds := c.enrollAgent(t, "agent-local-reconnect-source", "1.0.0")
	a := newAgentHarness(t, c, creds, agentHarnessOptions{})
	a.waitRule(rule.ID)

	ip := "198.51.100.82"
	a.processLine(sshFailedLine(ip))
	ev := c.waitEvent(t, protocol.KindRuleMatch, ip, "")
	waitFor(t, e2eWaitTimeout, "center stores local rule decision before reconnect", func() bool {
		d, err := c.st.GetDecision(c.ctx, ev.DecisionID)
		return err == nil && d.Status == protocol.StatusActive && d.Source == protocol.SourceAgentRule
	})

	// Reconnecting while the center decision is still active must not resend a
	// center ban for the local agent_rule decision or overwrite its source.
	a.stop()
	c.waitServerOffline(t, creds.ServerID)
	a.start()
	a.waitInitialSync()
	time.Sleep(100 * time.Millisecond)
	d, err := a.state().GetDecision(context.Background(), ev.DecisionID)
	if err != nil {
		t.Fatalf("agent local rule decision after reconnect: %v", err)
	}
	if d.Status != protocol.StatusActive || d.Scope != protocol.ScopeLocal || d.Source != protocol.SourceAgentRule {
		t.Fatalf("agent local rule decision after reconnect = %+v, want active agent_rule local decision", d)
	}
	if !a.isBanned(ip) {
		t.Fatalf("agent did not keep local rule ban %s after reconnect", ip)
	}
	if center := c.listDecisionsAPI(t, "ip="+ip+"&status=active"); center.Total != 1 ||
		len(center.Decisions) != 1 || center.Decisions[0].ID != ev.DecisionID ||
		center.Decisions[0].Source != protocol.SourceAgentRule {
		t.Fatalf("center active local rule decisions after reconnect = %+v, want active agent_rule decision", center)
	}
}
