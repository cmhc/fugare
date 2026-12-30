package engine

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/parser"
	"github.com/fugare/fugare/internal/protocol"
)

const testBaseMS = int64(1_800_000_000_000)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(ms int64) *fakeClock {
	return &fakeClock{now: time.UnixMilli(ms).UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) Set(ms int64) {
	c.mu.Lock()
	c.now = time.UnixMilli(ms).UTC()
	c.mu.Unlock()
}

type seqIDs struct {
	mu     sync.Mutex
	prefix string
	n      int
}

func (s *seqIDs) next() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	prefix := s.prefix
	if prefix == "" {
		prefix = "id"
	}
	return fmt.Sprintf("%s-%d", prefix, s.n)
}

func newTestRule() protocol.Rule {
	return protocol.Rule{
		ID:               "rule-ssh",
		Name:             "SSH brute force",
		Enabled:          true,
		Version:          1,
		Parser:           protocol.ParserSSHD,
		Conditions:       []protocol.Condition{{Field: parser.FieldResult, Operator: protocol.OperatorEq, Value: parser.ResultFailed}},
		Threshold:        3,
		WindowSeconds:    60,
		BanSeconds:       300,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 10,
	}
}

func failedFields(ip string) map[string]string {
	return map[string]string{
		parser.FieldSrcIP:  ip,
		parser.FieldUser:   "root",
		parser.FieldPort:   "22",
		parser.FieldResult: parser.ResultFailed,
	}
}

func sshdLine(user, ip string) string {
	return fmt.Sprintf("Failed password for %s from %s port 22 ssh2", user, ip)
}

func TestRuleMatchThresholdAndWindow(t *testing.T) {
	t.Run("threshold boundary and single trigger per crossing", func(t *testing.T) {
		rule := newTestRule()
		rule.Threshold = 3
		clock := newFakeClock(testBaseMS)
		ids := &seqIDs{prefix: "t"}
		e := New(Options{ServerID: "srv-1", Clock: clock, NewID: ids.next, Rules: []protocol.Rule{rule}})
		ip := "203.0.113.10"
		line := sshdLine("root", ip)

		for i := 0; i < 2; i++ {
			res := e.Process(Input{
				TS:     testBaseMS + int64(i*1000),
				Parser: protocol.ParserSSHD,
				Fields: failedFields(ip),
				Line:   line,
			})
			if len(res.Bans) != 0 || len(res.Events) != 0 || len(res.Rejections) != 0 {
				t.Fatalf("attempt %d unexpectedly produced result: %+v", i+1, res)
			}
		}

		triggerTS := testBaseMS + 2500
		res := e.Process(Input{
			TS:     triggerTS,
			Parser: protocol.ParserSSHD,
			Fields: failedFields(ip),
			Line:   line,
		})
		if len(res.Bans) != 1 || len(res.Events) != 1 || len(res.Rejections) != 0 {
			t.Fatalf("threshold crossing result = bans:%d events:%d rejections:%d, want 1/1/0",
				len(res.Bans), len(res.Events), len(res.Rejections))
		}
		ban := res.Bans[0]
		if ban.RuleID != rule.ID || ban.RuleVersion != rule.Version || ban.IP != ip ||
			ban.Scope != protocol.ScopeLocal || ban.BanSeconds != rule.BanSeconds {
			t.Fatalf("ban = %+v", ban)
		}
		if ban.DecisionID == "" {
			t.Fatal("ban decision id is empty")
		}
		if ban.TS != triggerTS || ban.ExpiresAt != triggerTS+int64(rule.BanSeconds)*1000 {
			t.Fatalf("ban timing = ts:%d expires:%d, want %d/%d", ban.TS, ban.ExpiresAt, triggerTS, triggerTS+int64(rule.BanSeconds)*1000)
		}
		if ban.Reason != "rule:"+rule.ID {
			t.Fatalf("ban reason = %q", ban.Reason)
		}

		ev := res.Events[0]
		if ev.ID == "" || ev.ServerID != "srv-1" || ev.TS != triggerTS ||
			ev.Kind != protocol.KindRuleMatch || ev.RuleID != rule.ID || ev.IP != ip ||
			ev.Scope != protocol.ScopeLocal || ev.Action != protocol.ActionBan ||
			ev.DecisionID != ban.DecisionID || ev.BanSeconds != rule.BanSeconds ||
			ev.ExpiresAt != triggerTS+int64(rule.BanSeconds)*1000 || ev.Reason != ban.Reason {
			t.Fatalf("event = %+v", ev)
		}
		if err := ev.Validate(); err != nil {
			t.Fatalf("event Validate: %v", err)
		}
		if len(ev.Evidence) != 1 || ev.Evidence[0].Line != line ||
			ev.Evidence[0].Fields[parser.FieldUser] != "root" || ev.Evidence[0].TS != triggerTS {
			t.Fatalf("evidence = %+v", ev.Evidence)
		}

		// A fourth event in the same window raises the count above the
		// threshold but must not produce a duplicate candidate.
		res = e.Process(Input{
			TS:     triggerTS + 500,
			Parser: protocol.ParserSSHD,
			Fields: failedFields(ip),
			Line:   line,
		})
		if len(res.Bans) != 0 || len(res.Events) != 0 || len(res.Rejections) != 0 {
			t.Fatalf("above-threshold event produced duplicate result: %+v", res)
		}
	})

	t.Run("window expiry boundary", func(t *testing.T) {
		rule := newTestRule()
		rule.Threshold = 2
		clock := newFakeClock(testBaseMS)
		e := New(Options{ServerID: "srv-1", Clock: clock, NewID: (&seqIDs{prefix: "w"}).next, Rules: []protocol.Rule{rule}})
		ip := "203.0.113.11"

		res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: failedFields(ip)})
		if len(res.Bans) != 0 {
			t.Fatalf("first event banned: %+v", res)
		}
		// Exactly window_seconds later the first event is expired.
		res = e.Process(Input{TS: testBaseMS + 60_000, Parser: protocol.ParserSSHD, Fields: failedFields(ip)})
		if len(res.Bans) != 0 {
			t.Fatalf("event at exact window boundary should expire, got %+v", res)
		}
		// A second event at the same time brings the window count to 2.
		res = e.Process(Input{TS: testBaseMS + 60_000, Parser: protocol.ParserSSHD, Fields: failedFields(ip)})
		if len(res.Bans) != 1 {
			t.Fatalf("second event within window = %d bans, want 1", len(res.Bans))
		}
	})

	t.Run("just inside window triggers", func(t *testing.T) {
		rule := newTestRule()
		rule.Threshold = 2
		e := New(Options{ServerID: "srv-1", Clock: newFakeClock(testBaseMS), NewID: (&seqIDs{prefix: "j"}).next, Rules: []protocol.Rule{rule}})
		ip := "203.0.113.12"
		if res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: failedFields(ip)}); len(res.Bans) != 0 {
			t.Fatalf("first event banned: %+v", res)
		}
		res := e.Process(Input{TS: testBaseMS + 59_999, Parser: protocol.ParserSSHD, Fields: failedFields(ip)})
		if len(res.Bans) != 1 {
			t.Fatalf("event just inside window = %d bans, want 1", len(res.Bans))
		}
	})

	t.Run("threshold one retriggers after window expires", func(t *testing.T) {
		rule := newTestRule()
		rule.Threshold = 1
		e := New(Options{ServerID: "srv-1", Clock: newFakeClock(testBaseMS), NewID: (&seqIDs{prefix: "o"}).next, Rules: []protocol.Rule{rule}})
		ip := "203.0.113.13"

		res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: failedFields(ip)})
		if len(res.Bans) != 1 {
			t.Fatalf("first event = %d bans, want 1", len(res.Bans))
		}
		res = e.Process(Input{TS: testBaseMS + 1000, Parser: protocol.ParserSSHD, Fields: failedFields(ip)})
		if len(res.Bans) != 0 {
			t.Fatalf("second event within window = %d bans, want 0", len(res.Bans))
		}
		res = e.Process(Input{TS: testBaseMS + 61_000, Parser: protocol.ParserSSHD, Fields: failedFields(ip)})
		if len(res.Bans) != 1 {
			t.Fatalf("event after window expiry = %d bans, want 1", len(res.Bans))
		}
	})

	t.Run("disabled rule, parser mismatch, invalid src_ip and condition mismatch", func(t *testing.T) {
		disabled := newTestRule()
		disabled.Enabled = false
		disabled.Threshold = 1
		e := New(Options{ServerID: "srv-1", Clock: newFakeClock(testBaseMS), NewID: (&seqIDs{prefix: "d"}).next, Rules: []protocol.Rule{disabled}})
		if res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: failedFields("203.0.113.14")}); len(res.Bans) != 0 || len(res.Events) != 0 {
			t.Fatalf("disabled rule fired: %+v", res)
		}

		enabled := newTestRule()
		enabled.Threshold = 1
		e = New(Options{ServerID: "srv-1", Clock: newFakeClock(testBaseMS), NewID: (&seqIDs{prefix: "m"}).next, Rules: []protocol.Rule{enabled}})
		if res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserNginx, Fields: failedFields("203.0.113.15")}); len(res.Bans) != 0 || len(res.Events) != 0 {
			t.Fatalf("parser mismatch fired: %+v", res)
		}
		if res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: failedFields("not-an-ip")}); len(res.Bans) != 0 || len(res.Events) != 0 {
			t.Fatalf("invalid src_ip fired: %+v", res)
		}
		if res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: map[string]string{parser.FieldResult: parser.ResultFailed}}); len(res.Bans) != 0 || len(res.Events) != 0 {
			t.Fatalf("missing src_ip fired: %+v", res)
		}
		if res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: map[string]string{
			parser.FieldSrcIP:  "203.0.113.16",
			parser.FieldResult: parser.ResultSuccess,
		}}); len(res.Bans) != 0 || len(res.Events) != 0 {
			t.Fatalf("condition mismatch fired: %+v", res)
		}
		if res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: map[string]string{}}); len(res.Bans) != 0 || len(res.Events) != 0 {
			t.Fatalf("empty fields fired: %+v", res)
		}
	})
}

func TestRuleMatchConditionsAndScopes(t *testing.T) {
	fields := map[string]string{
		parser.FieldSrcIP:  "203.0.113.5",
		parser.FieldUser:   "root",
		parser.FieldPort:   "2222",
		parser.FieldResult: "failed",
		"status":           "401",
	}
	cases := []struct {
		name string
		cond protocol.Condition
		want bool
	}{
		{"eq match", protocol.Condition{Field: "result", Operator: protocol.OperatorEq, Value: "failed"}, true},
		{"eq mismatch", protocol.Condition{Field: "result", Operator: protocol.OperatorEq, Value: "success"}, false},
		{"ne match", protocol.Condition{Field: "result", Operator: protocol.OperatorNe, Value: "success"}, true},
		{"ne mismatch", protocol.Condition{Field: "result", Operator: protocol.OperatorNe, Value: "failed"}, false},
		{"in match trimmed", protocol.Condition{Field: "user", Operator: protocol.OperatorIn, Value: "alice, root ,bob"}, true},
		{"in no match", protocol.Condition{Field: "user", Operator: protocol.OperatorIn, Value: "alice,bob"}, false},
		{"gte equal", protocol.Condition{Field: "port", Operator: protocol.OperatorGte, Value: "2222"}, true},
		{"gte greater", protocol.Condition{Field: "port", Operator: protocol.OperatorGte, Value: "2223"}, false},
		{"lte equal", protocol.Condition{Field: "port", Operator: protocol.OperatorLte, Value: "2222"}, true},
		{"lte lower", protocol.Condition{Field: "port", Operator: protocol.OperatorLte, Value: "2221"}, false},
		{"gte invalid field value", protocol.Condition{Field: "user", Operator: protocol.OperatorGte, Value: "1"}, false},
		{"gte invalid condition value", protocol.Condition{Field: "port", Operator: protocol.OperatorGte, Value: "abc"}, false},
		{"missing field eq", protocol.Condition{Field: "missing", Operator: protocol.OperatorEq, Value: "x"}, false},
		{"missing field ne", protocol.Condition{Field: "missing", Operator: protocol.OperatorNe, Value: "x"}, false},
		{"unknown operator", protocol.Condition{Field: "result", Operator: "contains", Value: "fail"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ConditionMatches(tc.cond, fields); got != tc.want {
				t.Fatalf("ConditionMatches(%+v) = %v, want %v", tc.cond, got, tc.want)
			}
		})
	}

	rule := protocol.Rule{
		Parser: protocol.ParserSSHD,
		Conditions: []protocol.Condition{
			{Field: parser.FieldResult, Operator: protocol.OperatorEq, Value: parser.ResultFailed},
			{Field: parser.FieldUser, Operator: protocol.OperatorEq, Value: "root"},
		},
	}
	if !MatchRule(rule, protocol.ParserSSHD, fields) {
		t.Fatal("MatchRule should match when all conditions match")
	}
	if MatchRule(rule, protocol.ParserNginx, fields) {
		t.Fatal("MatchRule must not match a different parser")
	}
	noConditions := protocol.Rule{Parser: protocol.ParserSSHD}
	if MatchRule(noConditions, protocol.ParserSSHD, fields) {
		t.Fatal("MatchRule with empty conditions must not match")
	}
	// MatchRule ignores Enabled so draft rules can be replayed.
	rule.Enabled = false
	if !MatchRule(rule, protocol.ParserSSHD, fields) {
		t.Fatal("MatchRule must ignore Enabled")
	}

	local := newTestRule()
	local.ID = "rule-local"
	local.Scope = protocol.ScopeLocal
	local.Threshold = 1
	local.MaxBansPerMinute = 10

	global := newTestRule()
	global.ID = "rule-global"
	global.Scope = protocol.ScopeGlobal
	global.Threshold = 1
	global.MaxBansPerMinute = 10

	e := New(Options{
		ServerID: "srv-1",
		Clock:    newFakeClock(testBaseMS),
		NewID:    (&seqIDs{prefix: "s"}).next,
		Rules:    []protocol.Rule{local, global},
	})
	res := e.Process(Input{
		TS:     testBaseMS,
		Parser: protocol.ParserSSHD,
		Fields: failedFields("203.0.113.20"),
		Line:   sshdLine("root", "203.0.113.20"),
	})
	if len(res.Bans) != 2 || len(res.Events) != 2 {
		t.Fatalf("two matching rules = bans:%d events:%d, want 2/2", len(res.Bans), len(res.Events))
	}
	gotScopes := map[string]string{}
	for _, ban := range res.Bans {
		gotScopes[ban.RuleID] = ban.Scope
		if ban.DecisionID == "" || ban.ExpiresAt != ban.TS+int64(ban.BanSeconds)*1000 {
			t.Fatalf("ban = %+v", ban)
		}
	}
	if gotScopes["rule-local"] != protocol.ScopeLocal || gotScopes["rule-global"] != protocol.ScopeGlobal {
		t.Fatalf("ban scopes = %+v", gotScopes)
	}
	if gotScopes["rule-local"] == gotScopes["rule-global"] {
		t.Fatal("local and global rules must report distinct scopes")
	}
	eventScopes := map[string]string{}
	for _, ev := range res.Events {
		if err := ev.Validate(); err != nil {
			t.Fatalf("event Validate: %v", err)
		}
		eventScopes[ev.RuleID] = ev.Scope
	}
	if eventScopes["rule-local"] != protocol.ScopeLocal || eventScopes["rule-global"] != protocol.ScopeGlobal {
		t.Fatalf("event scopes = %+v", eventScopes)
	}
}

func TestRuleMatchClockInjection(t *testing.T) {
	nowMS := testBaseMS
	clock := ClockFunc(func() time.Time { return time.UnixMilli(nowMS).UTC() })
	rule := newTestRule()
	rule.Threshold = 1
	rule.BanSeconds = 120
	e := New(Options{
		ServerID: "srv-1",
		Clock:    clock,
		NewID:    (&seqIDs{prefix: "c"}).next,
		Rules:    []protocol.Rule{rule},
	})
	if got := e.NowMS(); got != testBaseMS {
		t.Fatalf("NowMS = %d, want %d", got, testBaseMS)
	}

	// Zero Input.TS uses the injected clock.
	res := e.Process(Input{Parser: protocol.ParserSSHD, Fields: failedFields("203.0.113.30")})
	if len(res.Bans) != 1 {
		t.Fatalf("bans = %d, want 1", len(res.Bans))
	}
	if res.Bans[0].TS != testBaseMS || res.Bans[0].ExpiresAt != testBaseMS+120_000 {
		t.Fatalf("clock-derived timing = %+v", res.Bans[0])
	}
	if len(res.Events) != 1 || res.Events[0].TS != testBaseMS || res.Events[0].ExpiresAt != testBaseMS+120_000 {
		t.Fatalf("clock-derived event = %+v", res.Events)
	}

	nowMS += 500
	res = e.Process(Input{Parser: protocol.ParserSSHD, Fields: failedFields("203.0.113.31")})
	if len(res.Bans) != 1 || res.Bans[0].TS != testBaseMS+500 || res.Bans[0].ExpiresAt != testBaseMS+120_500 {
		t.Fatalf("advanced clock ban = %+v", res.Bans)
	}

	// Explicit Input.TS overrides the clock.
	res = e.Process(Input{TS: testBaseMS + 9000, Parser: protocol.ParserSSHD, Fields: failedFields("203.0.113.32")})
	if len(res.Bans) != 1 || res.Bans[0].TS != testBaseMS+9000 || res.Bans[0].ExpiresAt != testBaseMS+129_000 {
		t.Fatalf("explicit ts ban = %+v", res.Bans)
	}

	// The circuit breaker inside the engine shares the injected clock.
	cbClock := ClockFunc(func() time.Time { return time.UnixMilli(nowMS).UTC() })
	cb := NewCircuitBreaker(cbClock)
	cbRule := protocol.Rule{ID: "rule-cb", Version: 1, MaxBansPerMinute: 1}
	if cb.RecordBan(cbRule) {
		t.Fatal("first ban must not trip")
	}
	if !cb.RecordBan(cbRule) {
		t.Fatal("second ban should trip")
	}
	saved := cb.Paused()
	if len(saved) != 1 || saved[0].PausedAt != nowMS {
		t.Fatalf("paused at = %+v, want %d", saved, nowMS)
	}
}

func TestRuleMatchReplay(t *testing.T) {
	rule := newTestRule()
	lines := []string{
		sshdLine("root", "203.0.113.1"),
		"Accepted publickey for root from 203.0.113.2 port 22 ssh2: RSA SHA256:abc",
		sshdLine("bob", "203.0.113.1"),
		"this line is not an sshd message",
		sshdLine("root", "203.0.113.3"),
	}
	res := ReplayRule(rule, lines, ReplayOptions{TS: testBaseMS})
	if res.ScannedLines != 5 || res.MatchCount != 3 {
		t.Fatalf("scanned/match = %d/%d, want 5/3", res.ScannedLines, res.MatchCount)
	}
	wantIPs := []string{"203.0.113.1", "203.0.113.3"}
	if !reflect.DeepEqual(res.SampleIPs, wantIPs) {
		t.Fatalf("sample IPs = %v, want %v", res.SampleIPs, wantIPs)
	}
	if len(res.Samples) != 3 {
		t.Fatalf("samples = %d, want 3", len(res.Samples))
	}
	for _, sample := range res.Samples {
		if sample.TS != testBaseMS || sample.Line == "" || sample.Fields[parser.FieldSrcIP] == "" {
			t.Fatalf("sample = %+v", sample)
		}
		if err := sample.Validate(); err != nil {
			t.Fatalf("sample Validate: %v", err)
		}
	}

	rootOnly := rule
	rootOnly.Conditions = append([]protocol.Condition(nil), rule.Conditions...)
	rootOnly.Conditions = append(rootOnly.Conditions, protocol.Condition{
		Field: parser.FieldUser, Operator: protocol.OperatorEq, Value: "root",
	})
	rootRes := ReplayRule(rootOnly, lines, ReplayOptions{MaxLines: 4, MaxSamples: 1})
	if rootRes.ScannedLines != 4 || rootRes.MatchCount != 1 {
		t.Fatalf("max lines scanned/match = %d/%d, want 4/1", rootRes.ScannedLines, rootRes.MatchCount)
	}
	if len(rootRes.Samples) != 1 {
		t.Fatalf("max samples = %d, want 1", len(rootRes.Samples))
	}
	if !reflect.DeepEqual(rootRes.SampleIPs, []string{"203.0.113.1"}) {
		t.Fatalf("root sample IPs = %v", rootRes.SampleIPs)
	}
	fullRoot := ReplayRule(rootOnly, lines, ReplayOptions{MaxSamples: 1})
	if fullRoot.ScannedLines != 5 || fullRoot.MatchCount != 2 || len(fullRoot.Samples) != 1 {
		t.Fatalf("full root replay = %+v", fullRoot)
	}
	if !reflect.DeepEqual(fullRoot.SampleIPs, []string{"203.0.113.1", "203.0.113.3"}) {
		t.Fatalf("full root sample IPs = %v", fullRoot.SampleIPs)
	}
}

func TestWhitelistMatchReasons(t *testing.T) {
	netinfo := StaticNetInfo{
		Prefixes: []netip.Prefix{
			netip.MustParsePrefix("10.1.2.3/32"),
			netip.MustParsePrefix("2001:db8:3::/64"),
		},
		Gateways: []netip.Addr{
			netip.MustParseAddr("172.16.0.1"),
			netip.MustParseAddr("fe80::1"),
		},
		DNS: []netip.Addr{
			netip.MustParseAddr("8.8.8.8"),
			netip.MustParseAddr("2001:4860:4860::8888"),
		},
	}
	wl := NewWhitelistSet(WhitelistConfig{
		GlobalWhitelist: []string{"203.0.113.0/24", "2001:db8:1::/48", "198.51.100.7", "127.0.0.1", "not-a-cidr", ""},
		LocalWhitelist:  []string{"192.0.2.0/24", "2001:db8:2::5", "999.1.1.1"},
		NetInfo:         netinfo,
	})

	cases := []struct {
		ip     string
		reason string
		entry  string
	}{
		{"127.0.0.1", WhitelistReasonLoopback, "127.0.0.0/8"},
		{"127.255.255.254", WhitelistReasonLoopback, "127.0.0.0/8"},
		{"::1", WhitelistReasonLoopback, "::1/128"},
		{"10.1.2.3", WhitelistReasonInterfaceIP, "10.1.2.3/32"},
		{"2001:db8:3::abcd", WhitelistReasonInterfaceIP, "2001:db8:3::/64"},
		{"172.16.0.1", WhitelistReasonDefaultGateway, "172.16.0.1"},
		{"fe80::1", WhitelistReasonDefaultGateway, "fe80::1"},
		{"8.8.8.8", WhitelistReasonDNSServer, "8.8.8.8"},
		{"2001:4860:4860::8888", WhitelistReasonDNSServer, "2001:4860:4860::8888"},
		{"203.0.113.55", WhitelistReasonGlobal, "203.0.113.0/24"},
		{"::ffff:203.0.113.9", WhitelistReasonGlobal, "203.0.113.0/24"},
		{"2001:db8:1::42", WhitelistReasonGlobal, "2001:db8:1::/48"},
		{"198.51.100.7", WhitelistReasonGlobal, "198.51.100.7"},
		{"192.0.2.9", WhitelistReasonLocal, "192.0.2.0/24"},
		{"2001:db8:2::5", WhitelistReasonLocal, "2001:db8:2::5"},
	}
	for _, tc := range cases {
		hit, ok := wl.Match(tc.ip)
		if !ok {
			t.Fatalf("Match(%q) = false, want protected (%s)", tc.ip, tc.reason)
		}
		if hit.Reason != tc.reason || hit.Entry != tc.entry {
			t.Fatalf("Match(%q) = %+v, want reason=%q entry=%q", tc.ip, hit, tc.reason, tc.entry)
		}
	}

	for _, ip := range []string{"198.51.100.8", "2001:db8:9::1", "10.1.2.4", "192.0.3.1", "not-an-ip", ""} {
		if hit, ok := wl.Match(ip); ok {
			t.Fatalf("Match(%q) = %+v, want not matched", ip, hit)
		}
	}

	// Loopback is protected even on a nil set.
	var nilSet *WhitelistSet
	if hit, ok := nilSet.Match("127.0.0.1"); !ok || hit.Reason != WhitelistReasonLoopback {
		t.Fatalf("nil set loopback = %+v, %v", hit, ok)
	}
	if _, ok := nilSet.Match("8.8.8.8"); ok {
		t.Fatal("nil set must not match non-loopback")
	}

	// Malformed NetInfo values are ignored safely.
	badNet := StaticNetInfo{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.Prefix{}},
		Gateways: []netip.Addr{netip.Addr{}, netip.MustParseAddr("0.0.0.0")},
		DNS:      []netip.Addr{netip.Addr{}},
	}
	badSet := NewWhitelistSet(WhitelistConfig{NetInfo: badNet})
	if _, ok := badSet.Match("10.0.0.1"); !ok {
		t.Fatal("valid interface prefix should still match")
	}
	if _, ok := badSet.Match("10.0.0.2"); ok {
		t.Fatal("malformed prefixes must not match")
	}
}

func TestWhitelistBlockingInEngine(t *testing.T) {
	fakeNet := StaticNetInfo{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.10.0.5/32")},
		Gateways: []netip.Addr{netip.MustParseAddr("10.10.0.1")},
		DNS:      []netip.Addr{netip.MustParseAddr("10.10.0.53")},
	}
	wl := NewWhitelistSet(WhitelistConfig{
		GlobalWhitelist: []string{"203.0.113.0/24"},
		LocalWhitelist:  []string{"198.51.100.5"},
		NetInfo:         fakeNet,
	})
	rule := newTestRule()
	rule.Threshold = 1
	rule.MaxBansPerMinute = 1
	clock := newFakeClock(testBaseMS)
	ids := &seqIDs{prefix: "r"}
	e := New(Options{ServerID: "srv-1", Clock: clock, NewID: ids.next, Whitelist: wl, Rules: []protocol.Rule{rule}})

	protected := []struct {
		ip     string
		reason string
	}{
		{"127.0.0.1", WhitelistReasonLoopback},
		{"10.10.0.5", WhitelistReasonInterfaceIP},
		{"10.10.0.1", WhitelistReasonDefaultGateway},
		{"10.10.0.53", WhitelistReasonDNSServer},
		{"203.0.113.77", WhitelistReasonGlobal},
		{"198.51.100.5", WhitelistReasonLocal},
	}
	for _, tc := range protected {
		res := e.Process(Input{
			TS:     testBaseMS,
			Parser: protocol.ParserSSHD,
			Fields: failedFields(tc.ip),
			Line:   sshdLine("root", tc.ip),
		})
		if len(res.Bans) != 0 {
			t.Fatalf("protected %s produced ban candidate: %+v", tc.ip, res.Bans)
		}
		if len(res.Rejections) != 1 || len(res.Events) != 1 {
			t.Fatalf("protected %s = rejections:%d events:%d, want 1/1", tc.ip, len(res.Rejections), len(res.Events))
		}
		rej := res.Rejections[0]
		if rej.IP != tc.ip || rej.RuleID != rule.ID || rej.Scope != protocol.ScopeLocal ||
			rej.DecisionID == "" || rej.TS != testBaseMS {
			t.Fatalf("rejection = %+v", rej)
		}
		if rej.Whitelist.Reason != tc.reason || rej.Whitelist.Entry == "" {
			t.Fatalf("rejection %s whitelist = %+v, want reason %s", tc.ip, rej.Whitelist, tc.reason)
		}
		if rej.Reason != "whitelist:"+tc.reason {
			t.Fatalf("rejection reason = %q", rej.Reason)
		}

		rep := rej.Report
		if rep.DecisionID != rej.DecisionID || rep.IP != tc.ip || rep.Action != protocol.ActionBan ||
			rep.State != protocol.StateRejectedWhitelist || rep.Reason != rej.Reason || rep.TS != testBaseMS {
			t.Fatalf("rejection report = %+v", rep)
		}
		if err := rep.Validate(); err != nil {
			t.Fatalf("report Validate: %v", err)
		}

		ev := res.Events[0]
		if ev.Kind != protocol.KindBanRejectedWhitelist || ev.Action != protocol.ActionBan ||
			ev.RuleID != rule.ID || ev.IP != tc.ip || ev.Scope != protocol.ScopeLocal ||
			ev.DecisionID != rej.DecisionID || ev.Reason != rej.Reason || ev.TS != testBaseMS ||
			ev.ServerID != "srv-1" {
			t.Fatalf("rejection event = %+v", ev)
		}
		if err := ev.Validate(); err != nil {
			t.Fatalf("rejection event Validate: %v", err)
		}
	}
	// Rejections must not count as bans toward the circuit breaker.
	if paused := e.PausedRules(); len(paused) != 0 {
		t.Fatalf("whitelist rejections paused rules: %v", paused)
	}

	// A non-whitelisted IP still gets banned and counted by the breaker.
	res := e.Process(Input{
		TS:     testBaseMS,
		Parser: protocol.ParserSSHD,
		Fields: failedFields("203.0.114.10"),
		Line:   sshdLine("root", "203.0.114.10"),
	})
	if len(res.Bans) != 1 || len(res.Rejections) != 0 || len(res.Events) != 1 ||
		res.Events[0].Kind != protocol.KindRuleMatch {
		t.Fatalf("non-whitelisted result = %+v", res)
	}
	if paused := e.PausedRules(); len(paused) != 0 {
		t.Fatalf("single ban at the limit paused rules: %v", paused)
	}

	t.Run("SetWhitelist refreshes protection", func(t *testing.T) {
		refreshRule := newTestRule()
		refreshRule.Threshold = 1
		refreshRule.MaxBansPerMinute = 10
		e := New(Options{
			ServerID: "srv-1",
			Clock:    newFakeClock(testBaseMS),
			NewID:    (&seqIDs{prefix: "f"}).next,
			Rules:    []protocol.Rule{refreshRule},
		})
		res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: failedFields("203.0.113.8")})
		if len(res.Bans) != 1 {
			t.Fatalf("initial non-whitelisted = %+v", res)
		}
		e.SetWhitelist(NewWhitelistSet(WhitelistConfig{LocalWhitelist: []string{"203.0.113.0/24"}}))
		res = e.Process(Input{TS: testBaseMS + 1000, Parser: protocol.ParserSSHD, Fields: failedFields("203.0.113.9")})
		if len(res.Bans) != 0 || len(res.Rejections) != 1 || res.Rejections[0].Whitelist.Reason != WhitelistReasonLocal {
			t.Fatalf("after refresh = %+v", res)
		}
		// A nil whitelist still protects loopback.
		e.SetWhitelist(nil)
		res = e.Process(Input{TS: testBaseMS + 2000, Parser: protocol.ParserSSHD, Fields: failedFields("127.0.0.1")})
		if len(res.Bans) != 0 || len(res.Rejections) != 1 || res.Rejections[0].Whitelist.Reason != WhitelistReasonLoopback {
			t.Fatalf("after nil whitelist = %+v", res)
		}
	})
}

func TestNetInfoParseFakeFiles(t *testing.T) {
	dir := t.TempDir()
	routePath := filepath.Join(dir, "route")
	ipv6Path := filepath.Join(dir, "ipv6_route")
	resolvPath := filepath.Join(dir, "resolv.conf")

	routeData := strings.Join([]string{
		"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0",
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
		"eth1\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0",
		"bad\t00000000\tZZZZZZZZ\t0003\t0\t0\t0\t00000000\t0\t0\t0",
		"down\t00000000\t0201A8C0\t0000\t0\t0\t0\t00000000\t0\t0\t0",
		"short line",
	}, "\n") + "\n"
	ipv6Data := strings.Join([]string{
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000100 00000000 00000000 00000003 eth0",
		"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000000 00000001 eth0",
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000000 00000001 lo",
		"bad line",
	}, "\n") + "\n"
	resolvData := strings.Join([]string{
		"# generated",
		"nameserver 1.1.1.1",
		"options ndots:2",
		"nameserver 2001:4860:4860::8888 # v6",
		"nameserver not-an-ip",
		"nameserver 1.1.1.1",
	}, "\n") + "\n"

	for path, data := range map[string]string{
		routePath:  routeData,
		ipv6Path:   ipv6Data,
		resolvPath: resolvData,
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	ifaces := []net.Interface{{Index: 1, Name: "eth0"}, {Index: 2, Name: "lo"}}
	addrs := map[string][]net.Addr{
		"eth0": {
			&net.IPNet{IP: net.ParseIP("192.168.1.10"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8::10"), Mask: net.CIDRMask(64, 128)},
		},
		"lo": {
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPAddr{IP: net.ParseIP("fe80::1")},
		},
	}
	var warnings []string
	var warnMu sync.Mutex
	ni := &SystemNetInfo{
		RoutePath:      routePath,
		IPv6RoutePath:  ipv6Path,
		ResolvConfPath: resolvPath,
		Interfaces:     func() ([]net.Interface, error) { return ifaces, nil },
		InterfaceAddrs: func(iface net.Interface) ([]net.Addr, error) { return addrs[iface.Name], nil },
		Warnf: func(format string, args ...any) {
			warnMu.Lock()
			warnings = append(warnings, fmt.Sprintf(format, args...))
			warnMu.Unlock()
		},
	}

	wantPrefixes := []netip.Prefix{
		netip.MustParsePrefix("192.168.1.10/32"),
		netip.MustParsePrefix("2001:db8::10/128"),
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("fe80::1/128"),
	}
	if got := ni.InterfaceIPs(); !reflect.DeepEqual(got, wantPrefixes) {
		t.Fatalf("InterfaceIPs = %v, want %v", got, wantPrefixes)
	}

	wantGateways := []netip.Addr{
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("172.17.0.1"),
		netip.MustParseAddr("fe80::1"),
	}
	if got := ni.DefaultGateways(); !reflect.DeepEqual(got, wantGateways) {
		t.Fatalf("DefaultGateways = %v, want %v", got, wantGateways)
	}

	wantDNS := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2001:4860:4860::8888"),
	}
	if got := ni.DNSServers(); !reflect.DeepEqual(got, wantDNS) {
		t.Fatalf("DNSServers = %v, want %v", got, wantDNS)
	}

	warnMu.Lock()
	warnCopy := append([]string(nil), warnings...)
	warnMu.Unlock()
	if len(warnCopy) == 0 {
		t.Fatal("expected parse warnings for malformed entries")
	}
	if len(ni.Warnings()) < len(warnCopy) {
		t.Fatalf("recorded warnings = %v, want at least %d", ni.Warnings(), len(warnCopy))
	}
	allWarnings := strings.Join(warnCopy, "\n")
	if !strings.Contains(allWarnings, "invalid nameserver") ||
		!strings.Contains(allWarnings, "invalid gateway") ||
		!strings.Contains(allWarnings, "malformed route") ||
		!strings.Contains(allWarnings, "malformed IPv6 route") {
		t.Fatalf("warnings = %q", allWarnings)
	}

	t.Run("read failures return empty sets with warnings", func(t *testing.T) {
		var failedWarnings []string
		missing := &SystemNetInfo{
			RoutePath:      filepath.Join(dir, "missing-route"),
			IPv6RoutePath:  filepath.Join(dir, "missing-ipv6"),
			ResolvConfPath: filepath.Join(dir, "missing-resolv"),
			Interfaces:     func() ([]net.Interface, error) { return nil, errors.New("enum failed") },
			Warnf: func(format string, args ...any) {
				failedWarnings = append(failedWarnings, fmt.Sprintf(format, args...))
			},
		}
		if got := missing.InterfaceIPs(); len(got) != 0 {
			t.Fatalf("InterfaceIPs = %v, want empty", got)
		}
		if got := missing.DefaultGateways(); len(got) != 0 {
			t.Fatalf("DefaultGateways = %v, want empty", got)
		}
		if got := missing.DNSServers(); len(got) != 0 {
			t.Fatalf("DNSServers = %v, want empty", got)
		}
		if len(failedWarnings) < 4 {
			t.Fatalf("warnings = %v, want at least 4", failedWarnings)
		}
	})

	t.Run("interface address failure keeps other interfaces", func(t *testing.T) {
		var addrWarnings []string
		partial := &SystemNetInfo{
			RoutePath:      routePath,
			IPv6RoutePath:  ipv6Path,
			ResolvConfPath: resolvPath,
			Interfaces:     func() ([]net.Interface, error) { return ifaces, nil },
			InterfaceAddrs: func(iface net.Interface) ([]net.Addr, error) {
				if iface.Name == "eth0" {
					return nil, errors.New("addr failed")
				}
				return addrs[iface.Name], nil
			},
			Warnf: func(format string, args ...any) {
				addrWarnings = append(addrWarnings, fmt.Sprintf(format, args...))
			},
		}
		want := []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("fe80::1/128"),
		}
		if got := partial.InterfaceIPs(); !reflect.DeepEqual(got, want) {
			t.Fatalf("partial InterfaceIPs = %v, want %v", got, want)
		}
		if len(addrWarnings) != 1 || !strings.Contains(addrWarnings[0], "eth0") {
			t.Fatalf("addr warnings = %v", addrWarnings)
		}
	})
}

func TestNetInfoFakeDataIntoWhitelist(t *testing.T) {
	fake := StaticNetInfo{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.10.0.5/32")},
		Gateways: []netip.Addr{netip.MustParseAddr("10.10.0.1")},
		DNS:      []netip.Addr{netip.MustParseAddr("10.10.0.53")},
	}
	wl := NewWhitelistSet(WhitelistConfig{
		GlobalWhitelist: []string{"203.0.113.0/24"},
		LocalWhitelist:  []string{"198.51.100.5"},
		NetInfo:         fake,
	})

	direct := []struct {
		ip     string
		reason string
	}{
		{"10.10.0.5", WhitelistReasonInterfaceIP},
		{"10.10.0.1", WhitelistReasonDefaultGateway},
		{"10.10.0.53", WhitelistReasonDNSServer},
		{"203.0.113.9", WhitelistReasonGlobal},
		{"198.51.100.5", WhitelistReasonLocal},
		{"127.0.0.1", WhitelistReasonLoopback},
	}
	for _, tc := range direct {
		hit, ok := wl.Match(tc.ip)
		if !ok || hit.Reason != tc.reason {
			t.Fatalf("Match(%q) = %+v, %v; want %s", tc.ip, hit, ok, tc.reason)
		}
	}
	if _, ok := wl.Match("192.0.2.1"); ok {
		t.Fatal("unlisted IP matched whitelist")
	}

	rule := newTestRule()
	rule.Threshold = 1
	rule.MaxBansPerMinute = 10
	e := New(Options{
		ServerID:  "srv-1",
		Clock:     newFakeClock(testBaseMS),
		NewID:     (&seqIDs{prefix: "n"}).next,
		Whitelist: wl,
		Rules:     []protocol.Rule{rule},
	})
	for _, tc := range direct {
		res := e.Process(Input{
			TS:     testBaseMS,
			Parser: protocol.ParserSSHD,
			Fields: failedFields(tc.ip),
			Line:   sshdLine("root", tc.ip),
		})
		if len(res.Bans) != 0 || len(res.Rejections) != 1 || res.Rejections[0].Whitelist.Reason != tc.reason {
			t.Fatalf("%s: result = %+v, want rejection reason %s", tc.ip, res, tc.reason)
		}
		if len(res.Events) != 1 || res.Events[0].Kind != protocol.KindBanRejectedWhitelist {
			t.Fatalf("%s: events = %+v", tc.ip, res.Events)
		}
	}
}

func TestCircuitBreakerTriggerPauseReset(t *testing.T) {
	clock := newFakeClock(testBaseMS)
	cb := NewCircuitBreaker(clock)
	rule := protocol.Rule{ID: "rule-1", Version: 1, MaxBansPerMinute: 2, Scope: protocol.ScopeLocal}

	if cb.RecordBan(rule) {
		t.Fatal("first ban must not trip")
	}
	clock.Advance(time.Second)
	if cb.RecordBan(rule) {
		t.Fatal("second ban at the limit must not trip")
	}
	if cb.IsPaused(rule.ID) {
		t.Fatal("rule paused before exceeding max_bans_per_minute")
	}
	clock.Advance(time.Second)
	if !cb.RecordBan(rule) {
		t.Fatal("third ban exceeding max_bans_per_minute should trip")
	}
	if !cb.IsPaused(rule.ID) {
		t.Fatal("rule not paused after trip")
	}
	if got := cb.PausedRules(); !reflect.DeepEqual(got, []string{rule.ID}) {
		t.Fatalf("PausedRules = %v", got)
	}
	paused := cb.Paused()
	if len(paused) != 1 || paused[0].RuleID != rule.ID || paused[0].Version != 1 || paused[0].PausedAt != testBaseMS+2000 {
		t.Fatalf("Paused = %+v", paused)
	}
	if cb.RecordBan(rule) {
		t.Fatal("already paused rule must not trip again")
	}

	// Same rule version keeps the pause.
	if cleared := cb.SyncRules([]protocol.Rule{rule}); len(cleared) != 0 {
		t.Fatalf("same version cleared = %v, want none", cleared)
	}
	if !cb.IsPaused(rule.ID) {
		t.Fatal("same version must not reset pause")
	}

	// A new rule version clears the pause and the ban history.
	ruleV2 := rule
	ruleV2.Version = 2
	if cleared := cb.SyncRules([]protocol.Rule{ruleV2}); !reflect.DeepEqual(cleared, []string{rule.ID}) {
		t.Fatalf("version change cleared = %v, want [%s]", cleared, rule.ID)
	}
	if cb.IsPaused(rule.ID) {
		t.Fatal("version change must reset pause")
	}
	if cb.RecordBan(ruleV2) {
		t.Fatal("first ban after reset must not trip")
	}
	clock.Advance(time.Second)
	if cb.RecordBan(ruleV2) {
		t.Fatal("second ban after reset must not trip")
	}
	clock.Advance(time.Second)
	if !cb.RecordBan(ruleV2) {
		t.Fatal("third ban after reset should trip again")
	}

	// Removing the rule from the policy clears the pause.
	if cleared := cb.SyncRules(nil); !reflect.DeepEqual(cleared, []string{rule.ID}) {
		t.Fatalf("rule removal cleared = %v, want [%s]", cleared, rule.ID)
	}
	if cb.IsPaused(rule.ID) {
		t.Fatal("removed rule must not remain paused")
	}

	// Sliding window expiry: bans at or before now-60s no longer count.
	cb2 := NewCircuitBreaker(clock)
	windowRule := protocol.Rule{ID: "rule-window", Version: 3, MaxBansPerMinute: 2}
	clock.Set(testBaseMS)
	if cb2.RecordBan(windowRule) {
		t.Fatal("ban 1 tripped")
	}
	clock.Set(testBaseMS + 1000)
	if cb2.RecordBan(windowRule) {
		t.Fatal("ban 2 tripped")
	}
	clock.Set(testBaseMS + 61_000) // cutoff = base+1000, both earlier bans expire
	if cb2.RecordBan(windowRule) {
		t.Fatal("expired bans must not count toward the breaker window")
	}
	clock.Set(testBaseMS + 61_001) // cutoff = base+1001, first new ban kept; count = 2
	if cb2.RecordBan(windowRule) {
		t.Fatal("two bans within window must not trip max=2")
	}
	clock.Set(testBaseMS + 61_002)
	if !cb2.RecordBan(windowRule) {
		t.Fatal("third ban within window should trip")
	}

	// Restore persisted pause state; version change still resets it.
	saved := cb2.Paused()
	cb3 := NewCircuitBreaker(clock)
	cb3.Restore(saved)
	if !cb3.IsPaused(windowRule.ID) {
		t.Fatal("restored pause missing")
	}
	if cleared := cb3.SyncRules([]protocol.Rule{windowRule}); len(cleared) != 0 || !cb3.IsPaused(windowRule.ID) {
		t.Fatalf("same version after restore cleared=%v paused=%v", cleared, cb3.IsPaused(windowRule.ID))
	}
	windowV4 := windowRule
	windowV4.Version = 4
	if cleared := cb3.SyncRules([]protocol.Rule{windowV4}); !reflect.DeepEqual(cleared, []string{windowRule.ID}) {
		t.Fatalf("restored version change cleared = %v", cleared)
	}
	if cb3.IsPaused(windowRule.ID) {
		t.Fatal("restored pause not cleared on version change")
	}

	// Manual reset.
	clock.Set(testBaseMS + 62_000)
	cb3.RecordBan(windowV4)
	clock.Set(testBaseMS + 62_001)
	cb3.RecordBan(windowV4)
	clock.Set(testBaseMS + 62_002)
	if !cb3.RecordBan(windowV4) {
		t.Fatal("expected trip before manual reset")
	}
	cb3.Reset(windowRule.ID)
	if cb3.IsPaused(windowRule.ID) {
		t.Fatal("Reset did not clear pause")
	}
}

func TestCircuitBreakerEnginePauseAndReset(t *testing.T) {
	rule := newTestRule()
	rule.ID = "rule-cb"
	rule.Threshold = 1
	rule.MaxBansPerMinute = 2
	rule.BanSeconds = 300
	rule.Scope = protocol.ScopeLocal

	clock := newFakeClock(testBaseMS)
	ids := &seqIDs{prefix: "b"}
	e := New(Options{
		ServerID: "srv-1",
		Clock:    clock,
		NewID:    ids.next,
		Rules:    []protocol.Rule{rule},
	})

	processIP := func(ip string, ts int64) Result {
		return e.Process(Input{
			TS:     ts,
			Parser: protocol.ParserSSHD,
			Fields: failedFields(ip),
			Line:   sshdLine("root", ip),
		})
	}

	for i, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		res := processIP(ip, testBaseMS+int64(i*1000))
		if len(res.Bans) != 1 || len(res.Events) != 1 || res.Events[0].Kind != protocol.KindRuleMatch {
			t.Fatalf("ban %d result = %+v", i+1, res)
		}
	}
	// Third ban exceeds max_bans_per_minute: the ban still applies and the
	// rule is paused with exactly one circuit_breaker event.
	res := processIP("203.0.113.3", testBaseMS+2000)
	if len(res.Bans) != 1 || len(res.Events) != 2 {
		t.Fatalf("tripping result = bans:%d events:%d, want 1/2", len(res.Bans), len(res.Events))
	}
	if res.Events[0].Kind != protocol.KindRuleMatch || res.Events[1].Kind != protocol.KindCircuitBreaker {
		t.Fatalf("tripping event order = %+v", res.Events)
	}
	circuit := res.Events[1]
	if circuit.ID == "" || circuit.ServerID != "srv-1" || circuit.TS != testBaseMS+2000 ||
		circuit.RuleID != rule.ID || circuit.IP != "203.0.113.3" || circuit.Scope != protocol.ScopeLocal ||
		circuit.Action != protocol.ActionPause || circuit.Reason != ReasonCircuitBreaker {
		t.Fatalf("circuit event = %+v", circuit)
	}
	if err := circuit.Validate(); err != nil {
		t.Fatalf("circuit event Validate: %v", err)
	}
	if got := e.PausedRules(); !reflect.DeepEqual(got, []string{rule.ID}) {
		t.Fatalf("PausedRules = %v", got)
	}
	if !e.CircuitBreaker().IsPaused(rule.ID) {
		t.Fatal("breaker not paused")
	}

	// Subsequent hits produce no bans while paused, even after the ban
	// window has passed.
	if res := processIP("203.0.113.4", testBaseMS+3000); len(res.Bans) != 0 || len(res.Events) != 0 {
		t.Fatalf("paused rule produced result: %+v", res)
	}
	clock.Set(testBaseMS + 120_000)
	if res := processIP("203.0.113.5", testBaseMS+120_000); len(res.Bans) != 0 || len(res.Events) != 0 {
		t.Fatalf("paused rule after one minute produced result: %+v", res)
	}

	// Same version snapshot keeps the pause.
	if cleared := e.SetRules([]protocol.Rule{rule}); len(cleared) != 0 {
		t.Fatalf("same version SetRules cleared = %v", cleared)
	}
	if res := processIP("203.0.113.6", testBaseMS+121_000); len(res.Bans) != 0 {
		t.Fatalf("still-paused rule banned: %+v", res)
	}

	// A new rule version clears the pause and resets the breaker history.
	ruleV2 := rule
	ruleV2.Version = 2
	if cleared := e.SetRules([]protocol.Rule{ruleV2}); !reflect.DeepEqual(cleared, []string{rule.ID}) {
		t.Fatalf("SetRules version change cleared = %v, want [%s]", cleared, rule.ID)
	}
	if len(e.PausedRules()) != 0 {
		t.Fatalf("paused after version change: %v", e.PausedRules())
	}
	res = processIP("203.0.113.7", testBaseMS+122_000)
	if len(res.Bans) != 1 || len(res.Events) != 1 || res.Events[0].Kind != protocol.KindRuleMatch {
		t.Fatalf("after reset first ban = %+v", res)
	}
	res = processIP("203.0.113.8", testBaseMS+123_000)
	if len(res.Bans) != 1 || len(res.Events) != 1 {
		t.Fatalf("after reset second ban = %+v", res)
	}
	res = processIP("203.0.113.9", testBaseMS+124_000)
	if len(res.Bans) != 1 || len(res.Events) != 2 || res.Events[1].Kind != protocol.KindCircuitBreaker {
		t.Fatalf("after reset third ban should trip again: %+v", res)
	}

	t.Run("whitelist rejections do not count toward breaker", func(t *testing.T) {
		wl := NewWhitelistSet(WhitelistConfig{GlobalWhitelist: []string{"203.0.113.0/24"}})
		r := newTestRule()
		r.ID = "rule-cb-wl"
		r.Threshold = 1
		r.MaxBansPerMinute = 1
		e := New(Options{
			ServerID:  "srv-1",
			Clock:     newFakeClock(testBaseMS),
			NewID:     (&seqIDs{prefix: "wl"}).next,
			Whitelist: wl,
			Rules:     []protocol.Rule{r},
		})
		for _, ip := range []string{"203.0.113.10", "203.0.113.11"} {
			res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: failedFields(ip)})
			if len(res.Rejections) != 1 || len(res.Bans) != 0 {
				t.Fatalf("rejection %s = %+v", ip, res)
			}
		}
		if paused := e.PausedRules(); len(paused) != 0 {
			t.Fatalf("rejections paused rule: %v", paused)
		}
		res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: failedFields("198.51.100.1")})
		if len(res.Bans) != 1 || len(res.Events) != 1 {
			t.Fatalf("first accepted ban = %+v", res)
		}
		res = e.Process(Input{TS: testBaseMS + 1000, Parser: protocol.ParserSSHD, Fields: failedFields("198.51.100.2")})
		if len(res.Bans) != 1 || len(res.Events) != 2 || res.Events[1].Kind != protocol.KindCircuitBreaker {
			t.Fatalf("second accepted ban should trip: %+v", res)
		}
	})

	t.Run("rule version change clears threshold window", func(t *testing.T) {
		r := newTestRule()
		r.ID = "rule-window-reset"
		r.Threshold = 2
		r.MaxBansPerMinute = 10
		e := New(Options{
			ServerID: "srv-1",
			Clock:    newFakeClock(testBaseMS),
			NewID:    (&seqIDs{prefix: "wr"}).next,
			Rules:    []protocol.Rule{r},
		})
		ip := "203.0.113.40"
		if res := e.Process(Input{TS: testBaseMS, Parser: protocol.ParserSSHD, Fields: failedFields(ip)}); len(res.Bans) != 0 {
			t.Fatalf("first event banned: %+v", res)
		}
		rV2 := r
		rV2.Version = 2
		e.SetRules([]protocol.Rule{rV2})
		if res := e.Process(Input{TS: testBaseMS + 1000, Parser: protocol.ParserSSHD, Fields: failedFields(ip)}); len(res.Bans) != 0 {
			t.Fatalf("window survived version change: %+v", res)
		}
		res := e.Process(Input{TS: testBaseMS + 2000, Parser: protocol.ParserSSHD, Fields: failedFields(ip)})
		if len(res.Bans) != 1 {
			t.Fatalf("second event after version change = %d bans, want 1", len(res.Bans))
		}
	})
}

func windowKeys(e *Engine) map[windowKey]bool {
	keys := make(map[windowKey]bool, len(e.windows))
	for key := range e.windows {
		keys[key] = true
	}
	return keys
}

func processSSHD(e *Engine, ip string, user string, ts int64) Result {
	fields := failedFields(ip)
	fields[parser.FieldUser] = user
	return e.Process(Input{
		TS:     ts,
		Parser: protocol.ParserSSHD,
		Fields: fields,
		Line:   sshdLine(user, ip),
	})
}

func TestWindowSweep(t *testing.T) {
	newSweepRule := func() protocol.Rule {
		rule := newTestRule()
		rule.Threshold = 2
		rule.WindowSeconds = 60
		rule.MaxBansPerMinute = 1000
		return rule
	}
	const sweepInterval = 30 * time.Second

	t.Run("out-of-order event after future event keeps history under cap", func(t *testing.T) {
		clock := newFakeClock(testBaseMS)
		rule := newSweepRule()
		e := New(Options{
			ServerID:            "srv-1",
			Clock:               clock,
			NewID:               (&seqIDs{prefix: "sw"}).next,
			Rules:               []protocol.Rule{rule},
			WindowSweepInterval: sweepInterval,
		})
		const ipA = "203.0.113.1"
		const ipB = "203.0.113.2"
		if res := processSSHD(e, ipA, "root", testBaseMS); len(res.Bans) != 0 {
			t.Fatalf("first event unexpectedly banned: %+v", res)
		}
		// A future event on another key used to trigger a sweep that dropped A.
		if res := processSSHD(e, ipB, "root", testBaseMS+100_000); len(res.Bans) != 0 {
			t.Fatalf("future event unexpectedly banned: %+v", res)
		}
		keys := windowKeys(e)
		if !keys[windowKey{ruleID: rule.ID, ip: ipA}] {
			t.Fatal("under-cap sweep dropped key A despite out-of-order history")
		}
		if !keys[windowKey{ruleID: rule.ID, ip: ipB}] {
			t.Fatal("key B missing after future event")
		}
		// A's old TS event must combine with A@base and cross threshold 2.
		res := processSSHD(e, ipA, "root", testBaseMS+1_000)
		if len(res.Bans) != 1 {
			t.Fatalf("late event lost A's history: bans=%d, want 1", len(res.Bans))
		}
	})

	t.Run("clock advance and rollback do not delete live history under cap", func(t *testing.T) {
		clock := newFakeClock(testBaseMS)
		rule := newSweepRule()
		e := New(Options{
			ServerID:            "srv-1",
			Clock:               clock,
			NewID:               (&seqIDs{prefix: "swc"}).next,
			Rules:               []protocol.Rule{rule},
			WindowSweepInterval: sweepInterval,
		})
		const ipA = "203.0.113.1"
		const ipB = "203.0.113.2"
		if res := processSSHD(e, ipA, "root", 0); len(res.Bans) != 0 {
			t.Fatalf("first event unexpectedly banned: %+v", res)
		}
		clock.Advance(100 * time.Second)
		processSSHD(e, ipB, "root", 0)
		keys := windowKeys(e)
		if !keys[windowKey{ruleID: rule.ID, ip: ipA}] {
			t.Fatal("clock advance swept a key under MaxWindows")
		}
		clock.Set(testBaseMS)
		res := processSSHD(e, ipA, "root", testBaseMS+1_000)
		if len(res.Bans) != 1 {
			t.Fatalf("clock rollback lost A's history: bans=%d, want 1", len(res.Bans))
		}
	})

	t.Run("expired windows are reclaimed on capacity overflow", func(t *testing.T) {
		clock := newFakeClock(testBaseMS)
		rule := newSweepRule()
		rule.Threshold = 100
		e := New(Options{
			ServerID:            "srv-1",
			Clock:               clock,
			NewID:               (&seqIDs{prefix: "swf"}).next,
			Rules:               []protocol.Rule{rule},
			MaxWindows:          2,
			WindowSweepInterval: sweepInterval,
		})
		processSSHD(e, "198.51.100.1", "root", testBaseMS)
		processSSHD(e, "198.51.100.2", "root", testBaseMS+100_000)
		processSSHD(e, "198.51.100.3", "root", testBaseMS+101_000)
		keys := windowKeys(e)
		if keys[windowKey{ruleID: rule.ID, ip: "198.51.100.1"}] {
			t.Fatal("expired key was not removed when capacity overflow was checked")
		}
		if !keys[windowKey{ruleID: rule.ID, ip: "198.51.100.2"}] || !keys[windowKey{ruleID: rule.ID, ip: "198.51.100.3"}] {
			t.Fatal("live keys were evicted instead of the expired key")
		}
		if len(keys) != 2 {
			t.Fatalf("windows = %d, want 2", len(keys))
		}
	})
}

func TestWindowTimesBounded(t *testing.T) {
	rule := newTestRule()
	rule.Threshold = 3
	rule.WindowSeconds = 60
	rule.MaxBansPerMinute = 1000
	clock := newFakeClock(testBaseMS)
	e := New(Options{
		ServerID: "srv-1",
		Clock:    clock,
		NewID:    (&seqIDs{prefix: "bounded"}).next,
		Rules:    []protocol.Rule{rule},
	})

	const ip = "203.0.113.50"
	var bans int
	for i := 0; i <= 99; i++ {
		res := processSSHD(e, ip, "root", testBaseMS+int64(i*100))
		if i == 2 {
			if len(res.Bans) != 1 {
				t.Fatalf("third event bans=%d, want 1", len(res.Bans))
			}
			bans++
		} else if len(res.Bans) != 0 {
			t.Fatalf("event %d unexpectedly banned: %+v", i, res)
		}
		entry := e.windows[windowKey{ruleID: rule.ID, ip: ip}]
		if entry == nil {
			t.Fatalf("window missing after event %d", i)
		}
		if len(entry.times) > rule.Threshold {
			t.Fatalf("event %d stored %d timestamps, want <= Threshold %d", i, len(entry.times), rule.Threshold)
		}
	}
	// Once all retained timestamps expire, the count must still climb back to
	// Threshold and trigger again at exactly the same event as the unbounded
	// implementation.
	for i, ts := range []int64{testBaseMS + 160_000, testBaseMS + 161_000, testBaseMS + 162_000} {
		res := processSSHD(e, ip, "root", ts)
		if i < 2 && len(res.Bans) != 0 {
			t.Fatalf("rearm event %d unexpectedly banned: %+v", i, res)
		}
		if i == 2 {
			if len(res.Bans) != 1 {
				t.Fatalf("rearm third event bans=%d, want 1", len(res.Bans))
			}
			bans++
		}
	}
	if bans != 2 {
		t.Fatalf("total bans=%d, want 2", bans)
	}
}

func TestWindowCap(t *testing.T) {
	newCapRule := func() protocol.Rule {
		rule := newTestRule()
		rule.Threshold = 3
		rule.WindowSeconds = 60
		rule.MaxBansPerMinute = 1000
		return rule
	}
	ipAt := func(i int) string { return fmt.Sprintf("203.0.113.%d", i) }

	t.Run("cap, eviction order, restart count and surviving threshold", func(t *testing.T) {
		clock := newFakeClock(testBaseMS)
		rule := newCapRule()
		e := New(Options{
			ServerID:            "srv-1",
			Clock:               clock,
			NewID:               (&seqIDs{prefix: "cap"}).next,
			Rules:               []protocol.Rule{rule},
			MaxWindows:          10,
			WindowSweepInterval: time.Hour,
		})
		// Keys 1 and 2 accumulate two events each; keys 3..10 one event.
		for i := 1; i <= 10; i++ {
			ts := testBaseMS + int64(i*1000)
			count := 1
			if i <= 2 {
				count = 2
			}
			for j := 0; j < count; j++ {
				res := processSSHD(e, ipAt(i), "root", ts)
				if len(res.Bans) != 0 {
					t.Fatalf("key %d unexpectedly banned: %+v", i, res)
				}
			}
		}
		// The 11th key exceeds MaxWindows: keys 1 and 2 have the oldest
		// lastEventTS and are evicted to the low watermark (9).
		processSSHD(e, ipAt(11), "root", testBaseMS+11_000)
		if len(e.windows) != 9 || len(e.windowHeap) != 9 {
			t.Fatalf("windows=%d heap=%d, want 9/9", len(e.windows), len(e.windowHeap))
		}
		if e.windowEvictionRounds != 1 {
			t.Fatalf("eviction rounds = %d, want 1", e.windowEvictionRounds)
		}
		keys := windowKeys(e)
		for _, i := range []int{1, 2} {
			if keys[windowKey{ruleID: rule.ID, ip: ipAt(i)}] {
				t.Fatalf("key %d should have been evicted", i)
			}
		}
		for i := 3; i <= 11; i++ {
			if !keys[windowKey{ruleID: rule.ID, ip: ipAt(i)}] {
				t.Fatalf("key %d should have been retained", i)
			}
		}

		// The evicted key restarts from count 1: stale timestamps must not
		// count toward the threshold of 3.
		res := processSSHD(e, ipAt(1), "root", testBaseMS+12_000)
		if len(res.Bans) != 0 {
			t.Fatalf("evicted key used stale timestamps to trigger: %+v", res)
		}
		entry := e.windows[windowKey{ruleID: rule.ID, ip: ipAt(1)}]
		if entry == nil || len(entry.times) != 1 || entry.lastEventTS != testBaseMS+12_000 {
			t.Fatalf("evicted key restarted entry = %+v", entry)
		}
		processSSHD(e, ipAt(1), "root", testBaseMS+13_000)
		res = processSSHD(e, ipAt(1), "root", testBaseMS+14_000)
		if len(res.Bans) != 1 {
			t.Fatalf("restarted key third event bans = %d, want 1", len(res.Bans))
		}

		// A surviving key retains its prior count and still triggers at
		// Threshold using the original semantics.
		res = processSSHD(e, ipAt(3), "root", testBaseMS+15_000)
		if len(res.Bans) != 0 {
			t.Fatalf("surviving key triggered below threshold: %+v", res)
		}
		res = processSSHD(e, ipAt(3), "root", testBaseMS+16_000)
		if len(res.Bans) != 1 {
			t.Fatalf("surviving key third event bans = %d, want 1", len(res.Bans))
		}
		if len(e.windows) > 10 {
			t.Fatalf("windows = %d, exceeds MaxWindows", len(e.windows))
		}
	})

	t.Run("expired keys are removed before live eviction", func(t *testing.T) {
		clock := newFakeClock(testBaseMS)
		rule := newCapRule()
		rule.Threshold = 100
		e := New(Options{
			ServerID:            "srv-1",
			Clock:               clock,
			NewID:               (&seqIDs{prefix: "cape"}).next,
			Rules:               []protocol.Rule{rule},
			MaxWindows:          10,
			WindowSweepInterval: time.Hour,
		})
		processSSHD(e, "198.51.100.1", "root", testBaseMS)
		for i := 1; i <= 10; i++ {
			processSSHD(e, ipAt(i), "root", testBaseMS+100_000+int64(i*1000))
		}
		if len(e.windows) != 10 || len(e.windowHeap) != 10 {
			t.Fatalf("windows=%d heap=%d, want 10/10", len(e.windows), len(e.windowHeap))
		}
		if e.windowEvictionRounds != 0 {
			t.Fatalf("eviction rounds = %d, want 0 (expired key should cover overflow)", e.windowEvictionRounds)
		}
		keys := windowKeys(e)
		if keys[windowKey{ruleID: rule.ID, ip: "198.51.100.1"}] {
			t.Fatal("expired key was not removed on capacity check")
		}
		for i := 1; i <= 10; i++ {
			if !keys[windowKey{ruleID: rule.ID, ip: ipAt(i)}] {
				t.Fatalf("live key %d should not have been evicted", i)
			}
		}
	})

	t.Run("tied lastEventTS orders by ruleID then ip", func(t *testing.T) {
		clock := newFakeClock(testBaseMS)
		ruleA := newCapRule()
		ruleA.ID = "rule-a"
		ruleA.Threshold = 100
		ruleA.Conditions = []protocol.Condition{
			{Field: parser.FieldResult, Operator: protocol.OperatorEq, Value: parser.ResultFailed},
			{Field: parser.FieldUser, Operator: protocol.OperatorEq, Value: "root"},
		}
		ruleB := newCapRule()
		ruleB.ID = "rule-b"
		ruleB.Threshold = 100
		ruleB.Conditions = []protocol.Condition{
			{Field: parser.FieldResult, Operator: protocol.OperatorEq, Value: parser.ResultFailed},
			{Field: parser.FieldUser, Operator: protocol.OperatorEq, Value: "alice"},
		}
		e := New(Options{
			ServerID:            "srv-1",
			Clock:               clock,
			NewID:               (&seqIDs{prefix: "capt"}).next,
			Rules:               []protocol.Rule{ruleA, ruleB},
			MaxWindows:          10,
			WindowSweepInterval: time.Hour,
		})
		for i := 1; i <= 5; i++ {
			processSSHD(e, ipAt(i), "root", testBaseMS)
		}
		for i := 1; i <= 5; i++ {
			processSSHD(e, ipAt(i), "alice", testBaseMS)
		}
		// 11th key; all lastEventTS are equal, so eviction is decided by
		// ruleID then ip ascending.
		processSSHD(e, ipAt(6), "alice", testBaseMS)
		if len(e.windows) != 9 {
			t.Fatalf("windows = %d, want 9", len(e.windows))
		}
		keys := windowKeys(e)
		for _, evicted := range []windowKey{
			{ruleID: "rule-a", ip: ipAt(1)},
			{ruleID: "rule-a", ip: ipAt(2)},
		} {
			if keys[evicted] {
				t.Fatalf("key %+v should have been evicted by deterministic tie order", evicted)
			}
		}
		if !keys[windowKey{ruleID: "rule-a", ip: ipAt(3)}] || !keys[windowKey{ruleID: "rule-b", ip: ipAt(5)}] {
			t.Fatal("tie eviction removed the wrong keys")
		}
	})

	t.Run("SetRules clears removed and version-changed windows", func(t *testing.T) {
		clock := newFakeClock(testBaseMS)
		rule1 := newCapRule()
		rule1.ID = "rule-1"
		rule1.Threshold = 100
		rule1.Conditions = []protocol.Condition{
			{Field: parser.FieldResult, Operator: protocol.OperatorEq, Value: parser.ResultFailed},
			{Field: parser.FieldUser, Operator: protocol.OperatorEq, Value: "root"},
		}
		rule2 := newCapRule()
		rule2.ID = "rule-2"
		rule2.Threshold = 100
		rule2.Conditions = []protocol.Condition{
			{Field: parser.FieldResult, Operator: protocol.OperatorEq, Value: parser.ResultFailed},
			{Field: parser.FieldUser, Operator: protocol.OperatorEq, Value: "alice"},
		}
		e := New(Options{
			ServerID:            "srv-1",
			Clock:               clock,
			NewID:               (&seqIDs{prefix: "capr"}).next,
			Rules:               []protocol.Rule{rule1, rule2},
			MaxWindows:          10,
			WindowSweepInterval: time.Hour,
		})
		processSSHD(e, ipAt(1), "root", testBaseMS)
		processSSHD(e, ipAt(1), "alice", testBaseMS)
		if len(e.windows) != 2 {
			t.Fatalf("windows = %d, want 2 before SetRules", len(e.windows))
		}
		rule1V2 := rule1
		rule1V2.Version = 2
		e.SetRules([]protocol.Rule{rule1V2}) // rule-1 version changed, rule-2 removed
		if len(e.windows) != 0 || len(e.windowHeap) != 0 {
			t.Fatalf("windows=%d heap=%d, want 0/0 after SetRules", len(e.windows), len(e.windowHeap))
		}
	})
}

func TestWindowEvictionBatch(t *testing.T) {
	rule := newTestRule()
	rule.Threshold = 1000
	rule.WindowSeconds = 3600
	rule.MaxBansPerMinute = 1000
	clock := newFakeClock(testBaseMS)
	const maxWindows = 20
	e := New(Options{
		ServerID:            "srv-1",
		Clock:               clock,
		NewID:               (&seqIDs{prefix: "batch"}).next,
		Rules:               []protocol.Rule{rule},
		MaxWindows:          maxWindows,
		WindowSweepInterval: time.Hour,
	})

	for i := 1; i <= maxWindows; i++ {
		processSSHD(e, fmt.Sprintf("203.0.113.%d", i), "root", testBaseMS+int64(i*1000))
	}
	if len(e.windows) != maxWindows || e.windowEvictionRounds != 0 {
		t.Fatalf("windows=%d rounds=%d, want %d/0", len(e.windows), e.windowEvictionRounds, maxWindows)
	}

	// One key over the cap triggers a batch eviction down to the low
	// watermark (maxWindows - max(1, maxWindows/10) = 18).
	processSSHD(e, "203.0.113.21", "root", testBaseMS+21_000)
	if len(e.windows) != 18 || e.windowEvictionRounds != 1 {
		t.Fatalf("after overflow windows=%d rounds=%d, want 18/1", len(e.windows), e.windowEvictionRounds)
	}

	// Fewer new keys than the eviction batch size must not trigger another
	// eviction round.
	processSSHD(e, "203.0.113.22", "root", testBaseMS+22_000)
	if len(e.windows) != 19 || e.windowEvictionRounds != 1 {
		t.Fatalf("after 1 new key windows=%d rounds=%d, want 19/1", len(e.windows), e.windowEvictionRounds)
	}
	processSSHD(e, "203.0.113.23", "root", testBaseMS+23_000)
	if len(e.windows) != 20 || e.windowEvictionRounds != 1 {
		t.Fatalf("after 2 new keys windows=%d rounds=%d, want 20/1", len(e.windows), e.windowEvictionRounds)
	}
	processSSHD(e, "203.0.113.24", "root", testBaseMS+24_000)
	if len(e.windows) != 18 || e.windowEvictionRounds != 2 {
		t.Fatalf("after next overflow windows=%d rounds=%d, want 18/2", len(e.windows), e.windowEvictionRounds)
	}

	// Rotate many keys: eviction rounds must grow per batch, not per event.
	const rotations = 200
	startRounds := e.windowEvictionRounds
	for j := 1; j <= rotations; j++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (j>>16)&255, (j>>8)&255, j&255)
		processSSHD(e, ip, "root", testBaseMS+int64(100+j)*1000)
		if len(e.windows) > maxWindows {
			t.Fatalf("windows = %d, exceeds MaxWindows after rotation %d", len(e.windows), j)
		}
		if len(e.windowHeap) != len(e.windows) {
			t.Fatalf("heap = %d, windows = %d after rotation %d", len(e.windowHeap), len(e.windows), j)
		}
	}
	addedRounds := e.windowEvictionRounds - startRounds
	if addedRounds < 1 {
		t.Fatalf("no eviction rounds during %d rotations", rotations)
	}
	if addedRounds > rotations/3+2 {
		t.Fatalf("eviction rounds = %d for %d rotations, want batch growth not per-event scanning", addedRounds, rotations)
	}
}
