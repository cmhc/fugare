package enforcer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

type runnerCall struct {
	argv  []string
	stdin []byte
}

type fakeRunner struct {
	mu    sync.Mutex
	calls []runnerCall
	fn    func(argv []string, stdin []byte) ([]byte, error)
}

func (f *fakeRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	f.calls = append(f.calls, runnerCall{
		argv:  append([]string(nil), argv...),
		stdin: append([]byte(nil), stdin...),
	})
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return nil, nil
	}
	return fn(argv, stdin)
}

func (f *fakeRunner) Calls() []runnerCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]runnerCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fakeRunner) CallStrings() []string {
	calls := f.Calls()
	out := make([]string, 0, len(calls))
	for _, call := range calls {
		out = append(out, strings.Join(call.argv, " "))
	}
	return out
}

func (f *fakeRunner) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

// fakeNft is a small stateful simulation of `nft` for the nft-json backend.
type fakeNft struct {
	mu              sync.Mutex
	table           bool
	otherTable      bool
	legacyIntervals bool
	sets            map[string]bool
	chains          map[string]bool
	rules           map[string]map[string]bool
	v4              map[string]bool
	v6              map[string]bool
}

func newFakeNft() *fakeNft {
	return &fakeNft{
		otherTable: true,
		sets:       make(map[string]bool),
		chains:     make(map[string]bool),
		rules:      make(map[string]map[string]bool),
		v4:         make(map[string]bool),
		v6:         make(map[string]bool),
	}
}

func (f *fakeNft) handle(argv []string, stdin []byte) ([]byte, error) {
	_ = stdin
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(argv) == 0 || argv[0] != "nft" {
		return nil, fmt.Errorf("unexpected executable %v", argv)
	}
	if len(argv) >= 3 && argv[1] == "-j" && argv[2] == "list" {
		if len(argv) != 6 || argv[3] != "table" || argv[4] != "inet" || argv[5] != TableName {
			return nil, fmt.Errorf("unexpected list command %v", argv)
		}
		if !f.table {
			return nil, errors.New("Error: Could not process rule: No such file or directory")
		}
		return f.stateJSONLocked()
	}
	if len(argv) < 3 {
		return nil, fmt.Errorf("unexpected command %v", argv)
	}
	switch argv[1] + " " + argv[2] {
	case "add table":
		if len(argv) != 5 || argv[3] != "inet" || argv[4] != TableName {
			return nil, fmt.Errorf("unexpected add table %v", argv)
		}
		if f.table {
			return nil, errors.New("Error: Could not process rule: File exists")
		}
		f.table = true
		return nil, nil
	case "delete table":
		if len(argv) != 5 || argv[3] != "inet" || argv[4] != TableName {
			return nil, fmt.Errorf("unexpected delete table %v", argv)
		}
		if !f.table {
			return nil, errors.New("Error: Could not process rule: No such file or directory")
		}
		f.table = false
		f.sets = make(map[string]bool)
		f.chains = make(map[string]bool)
		f.rules = make(map[string]map[string]bool)
		f.v4 = make(map[string]bool)
		f.v6 = make(map[string]bool)
		f.legacyIntervals = false
		return nil, nil
	case "add set":
		if len(argv) < 6 || argv[3] != "inet" || argv[4] != TableName {
			return nil, fmt.Errorf("unexpected add set %v", argv)
		}
		name := argv[5]
		joined := strings.Join(argv, " ")
		wantType := "type ipv4_addr;"
		if name == SetBlockedV6 {
			wantType = "type ipv6_addr;"
		}
		if !strings.Contains(joined, wantType) || !strings.Contains(joined, "flags timeout;") {
			return nil, fmt.Errorf("invalid set definition %q", joined)
		}
		f.sets[name] = true
		return nil, nil
	case "add chain":
		if len(argv) < 6 || argv[3] != "inet" || argv[4] != TableName {
			return nil, fmt.Errorf("unexpected add chain %v", argv)
		}
		name := argv[5]
		joined := strings.Join(argv, " ")
		if !strings.Contains(joined, "type filter") ||
			!strings.Contains(joined, "hook "+name) ||
			!strings.Contains(joined, "priority -10;") ||
			!strings.Contains(joined, "policy accept;") {
			return nil, fmt.Errorf("invalid chain definition %q", joined)
		}
		f.chains[name] = true
		return nil, nil
	case "add rule":
		if len(argv) != 10 || argv[3] != "inet" || argv[4] != TableName {
			return nil, fmt.Errorf("unexpected add rule %v", argv)
		}
		chain := argv[5]
		joined := strings.Join(argv, " ")
		var set string
		switch {
		case strings.Contains(joined, "ip saddr @"+SetBlockedV4+" drop"):
			set = SetBlockedV4
		case strings.Contains(joined, "ip6 saddr @"+SetBlockedV6+" drop"):
			set = SetBlockedV6
		default:
			return nil, fmt.Errorf("invalid rule %q", joined)
		}
		if f.rules[chain] == nil {
			f.rules[chain] = make(map[string]bool)
		}
		f.rules[chain][set] = true
		return nil, nil
	case "add element":
		return f.addElementLocked(argv)
	case "delete element":
		return f.deleteElementLocked(argv)
	default:
		return nil, fmt.Errorf("unexpected command %v", argv)
	}
}

func (f *fakeNft) addElementLocked(argv []string) ([]byte, error) {
	if len(argv) != 11 || argv[3] != "inet" || argv[4] != TableName || argv[6] != "{" ||
		argv[8] != "timeout" || argv[10] != "}" || !strings.HasSuffix(argv[9], "s") {
		return nil, fmt.Errorf("unexpected add element %v", argv)
	}
	setName, ip := argv[5], argv[7]
	if !f.sets[setName] {
		return nil, errors.New("Error: No such file or directory")
	}
	var target map[string]bool
	switch setName {
	case SetBlockedV4:
		if strings.Contains(ip, ":") {
			return nil, fmt.Errorf("IPv6 address %s in %s", ip, setName)
		}
		target = f.v4
	case SetBlockedV6:
		if !strings.Contains(ip, ":") {
			return nil, fmt.Errorf("IPv4 address %s in %s", ip, setName)
		}
		target = f.v6
	default:
		return nil, fmt.Errorf("unknown set %q", setName)
	}
	if target[ip] {
		return nil, errors.New("Error: Could not process rule: File exists")
	}
	target[ip] = true
	return nil, nil
}

func (f *fakeNft) deleteElementLocked(argv []string) ([]byte, error) {
	if len(argv) != 9 || argv[3] != "inet" || argv[4] != TableName || argv[6] != "{" ||
		argv[8] != "}" {
		return nil, fmt.Errorf("unexpected delete element %v", argv)
	}
	setName, ip := argv[5], argv[7]
	var target map[string]bool
	switch setName {
	case SetBlockedV4:
		target = f.v4
	case SetBlockedV6:
		target = f.v6
	default:
		return nil, fmt.Errorf("unknown set %q", setName)
	}
	if !target[ip] {
		return nil, errors.New("Error: Could not process rule: No such file or directory")
	}
	delete(target, ip)
	return nil, nil
}

func (f *fakeNft) stateJSONLocked() ([]byte, error) {
	entries := []any{
		map[string]any{"metainfo": map[string]any{"version": "1.0.9", "json_schema_version": 1}},
		map[string]any{"table": map[string]any{"family": "inet", "name": TableName, "handle": 1}},
	}
	for name := range f.sets {
		setType := "ipv4_addr"
		if name == SetBlockedV6 {
			setType = "ipv6_addr"
		}
		flags := []string{"timeout"}
		if f.legacyIntervals {
			flags = []string{"interval", "timeout"}
		}
		entries = append(entries, map[string]any{"set": map[string]any{
			"family": "inet", "table": TableName, "name": name,
			"type": setType, "flags": flags,
		}})
	}
	for name := range f.chains {
		entries = append(entries, map[string]any{"chain": map[string]any{
			"family": "inet", "table": TableName, "name": name,
			"type": "filter", "hook": name, "prio": ChainPriority, "policy": "accept",
		}})
	}
	for chain, sets := range f.rules {
		for setName := range sets {
			entries = append(entries, map[string]any{"rule": map[string]any{
				"family": "inet", "table": TableName, "chain": chain, "handle": 1,
				"expr": []any{
					map[string]any{"match": map[string]any{"op": "==", "right": "@" + setName}},
					map[string]any{"drop": nil},
				},
			}})
		}
	}
	for ip := range f.v4 {
		entries = append(entries, map[string]any{"element": map[string]any{
			"family": "inet", "table": TableName, "name": SetBlockedV4,
			"elem": map[string]any{"val": ip, "timeout": 60, "expires": 42},
		}})
	}
	for ip := range f.v6 {
		entries = append(entries, map[string]any{"element": map[string]any{
			"family": "inet", "table": TableName, "name": SetBlockedV6,
			"elem": map[string]any{"val": ip, "timeout": 60, "expires": 42},
		}})
	}
	return json.Marshal(map[string]any{"nftables": entries})
}

func newFakeNftEnforcer(t *testing.T) (Enforcer, *fakeRunner, *fakeNft) {
	t.Helper()
	state := newFakeNft()
	runner := &fakeRunner{fn: state.handle}
	enf, err := New(ModeNftJSON, WithRunner(runner))
	if err != nil {
		t.Fatalf("New(nft-json): %v", err)
	}
	if enf.Mode() != protocol.EnforcerNftJSON {
		t.Fatalf("Mode() = %q, want %q", enf.Mode(), protocol.EnforcerNftJSON)
	}
	t.Cleanup(func() { _ = enf.Close() })
	return enf, runner, state
}

func assertCallStrings(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("calls mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}

func mustContain(t *testing.T, got []string, want string) {
	t.Helper()
	for _, item := range got {
		if item == want {
			return
		}
	}
	t.Fatalf("%q not found in %#v", want, got)
}

func mustNotContain(t *testing.T, got []string, want string) {
	t.Helper()
	for _, item := range got {
		if item == want {
			t.Fatalf("%q unexpectedly found in %#v", want, got)
		}
	}
}

func TestProtectedIPRejected(t *testing.T) {
	ctx := context.Background()
	protected := []string{
		"127.0.0.1",
		"127.9.9.9",
		"::1",
		"0.0.0.0",
		"0.1.2.3",
		"10.1.2.3",
		"172.16.0.1",
		"192.168.1.20",
		"169.254.1.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"fc00::1",
		"fe80::1",
		"ff02::1",
	}
	allowed := []string{"192.0.2.1", "198.51.100.7", "203.0.113.5", "2001:db8::1"}

	m := NewMemory()
	for _, ip := range protected {
		if err := m.Ban(ctx, ip, time.Minute); !errors.Is(err, ErrProtectedIP) {
			t.Fatalf("memory Ban(%q) error = %v, want ErrProtectedIP", ip, err)
		}
	}
	for _, ip := range allowed {
		if err := m.Ban(ctx, ip, time.Minute); err != nil {
			t.Fatalf("memory Ban(%q): %v", ip, err)
		}
	}
	got, err := m.List(ctx)
	if err != nil {
		t.Fatalf("memory List: %v", err)
	}
	assertCallStrings(t, got, []string{"192.0.2.1", "198.51.100.7", "2001:db8::1", "203.0.113.5"})

	enf, runner, _ := newFakeNftEnforcer(t)
	for _, ip := range protected {
		if err := enf.Ban(ctx, ip, time.Minute); !errors.Is(err, ErrProtectedIP) {
			t.Fatalf("nft-json Ban(%q) error = %v, want ErrProtectedIP", ip, err)
		}
	}
	if calls := runner.CallStrings(); len(calls) != 0 {
		t.Fatalf("protected nft-json bans touched nft: %#v", calls)
	}
	// If a protected address is somehow present, Unban must still remove it.
	runner.Reset()
	if err := enf.Unban(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("Unban protected: %v", err)
	}
	mustContain(t, runner.CallStrings(), "nft delete element inet fugare blocked_v4 { 127.0.0.1 }")
}

func TestMemoryEnforcer(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 21, 1, 2, 3, 0, time.UTC)
	now := base
	clock := func() time.Time { return now }

	m := NewMemory(WithClock(clock))
	if m.Mode() != protocol.EnforcerMemory {
		t.Fatalf("Mode() = %q, want %q", m.Mode(), protocol.EnforcerMemory)
	}
	if err := m.Ensure(ctx); err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	if err := m.Ban(ctx, "not-an-ip", time.Minute); !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("Ban invalid IP error = %v, want ErrInvalidIP", err)
	}
	if err := m.Unban(ctx, "not-an-ip"); !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("Unban invalid IP error = %v, want ErrInvalidIP", err)
	}
	for _, timeout := range []time.Duration{0, -time.Second} {
		if err := m.Ban(ctx, "192.0.2.1", timeout); !errors.Is(err, ErrInvalidTimeout) {
			t.Fatalf("Ban timeout %v error = %v, want ErrInvalidTimeout", timeout, err)
		}
	}

	if err := m.Ban(ctx, "192.0.2.1", 60*time.Second); err != nil {
		t.Fatalf("Ban 192.0.2.1: %v", err)
	}
	if err := m.Ban(ctx, "2001:db8::1", 30*time.Second); err != nil {
		t.Fatalf("Ban 2001:db8::1: %v", err)
	}
	// IPv4-mapped IPv6 normalizes to the IPv4 address.
	if err := m.Ban(ctx, "::ffff:192.0.2.5", 10*time.Second); err != nil {
		t.Fatalf("Ban mapped IPv4: %v", err)
	}
	got, err := m.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	assertCallStrings(t, got, []string{"192.0.2.1", "192.0.2.5", "2001:db8::1"})

	// At the exact expiry boundary the ban is no longer active.
	now = base.Add(10 * time.Second)
	got, err = m.List(ctx)
	if err != nil {
		t.Fatalf("List at 10s: %v", err)
	}
	assertCallStrings(t, got, []string{"192.0.2.1", "2001:db8::1"})

	if err := m.Unban(ctx, "192.0.2.1"); err != nil {
		t.Fatalf("Unban 192.0.2.1: %v", err)
	}
	// Unban is idempotent for absent and expired addresses.
	if err := m.Unban(ctx, "192.0.2.1"); err != nil {
		t.Fatalf("Unban absent: %v", err)
	}
	if err := m.Unban(ctx, "192.0.2.5"); err != nil {
		t.Fatalf("Unban expired: %v", err)
	}
	got, err = m.List(ctx)
	if err != nil {
		t.Fatalf("List after unban: %v", err)
	}
	assertCallStrings(t, got, []string{"2001:db8::1"})

	// Re-banning refreshes the expiry instead of keeping the old deadline.
	if err := m.Ban(ctx, "2001:db8::1", 60*time.Second); err != nil {
		t.Fatalf("refresh Ban: %v", err)
	}
	now = base.Add(40 * time.Second)
	got, err = m.List(ctx)
	if err != nil {
		t.Fatalf("List after refresh: %v", err)
	}
	assertCallStrings(t, got, []string{"2001:db8::1"})
	now = base.Add(70 * time.Second)
	got, err = m.List(ctx)
	if err != nil {
		t.Fatalf("List after refresh expiry: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("List after expiry = %#v, want empty", got)
	}
	if err := m.Ensure(ctx); err != nil {
		t.Fatalf("Ensure after expiry: %v", err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.Ban(canceled, "198.51.100.1", time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("Ban with canceled context error = %v, want context.Canceled", err)
	}

	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := m.Ensure(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("Ensure after Close error = %v, want ErrClosed", err)
	}
	if err := m.Ban(ctx, "192.0.2.1", time.Minute); !errors.Is(err, ErrClosed) {
		t.Fatalf("Ban after Close error = %v, want ErrClosed", err)
	}
	if err := m.Unban(ctx, "192.0.2.1"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Unban after Close error = %v, want ErrClosed", err)
	}
	if _, err := m.List(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("List after Close error = %v, want ErrClosed", err)
	}
}

func TestNftJSONFallback(t *testing.T) {
	t.Run("ensure ban unban list and close", func(t *testing.T) {
		ctx := context.Background()
		enf, runner, state := newFakeNftEnforcer(t)

		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{
			"nft -j list table inet fugare",
			"nft add table inet fugare",
			"nft add set inet fugare blocked_v4 { type ipv4_addr; flags timeout; }",
			"nft add set inet fugare blocked_v6 { type ipv6_addr; flags timeout; }",
			"nft add chain inet fugare input { type filter hook input priority -10; policy accept; }",
			"nft add chain inet fugare forward { type filter hook forward priority -10; policy accept; }",
			"nft add rule inet fugare input ip saddr @blocked_v4 drop",
			"nft add rule inet fugare input ip6 saddr @blocked_v6 drop",
			"nft add rule inet fugare forward ip saddr @blocked_v4 drop",
			"nft add rule inet fugare forward ip6 saddr @blocked_v6 drop",
		})
		if !state.table || !state.sets[SetBlockedV4] || !state.sets[SetBlockedV6] ||
			!state.chains[ChainInput] || !state.chains[ChainForward] {
			t.Fatalf("Ensure did not create expected nft state: %+v", state)
		}
		for _, chain := range []string{ChainInput, ChainForward} {
			if !state.rules[chain][SetBlockedV4] || !state.rules[chain][SetBlockedV6] {
				t.Fatalf("chain %s rules = %#v", chain, state.rules[chain])
			}
		}

		// Second Ensure only lists and never rewrites existing objects.
		runner.Reset()
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("second Ensure: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{"nft -j list table inet fugare"})

		if err := enf.Ban(ctx, "not-an-ip", time.Minute); !errors.Is(err, ErrInvalidIP) {
			t.Fatalf("Ban invalid IP error = %v, want ErrInvalidIP", err)
		}
		if err := enf.Ban(ctx, "192.0.2.10", 0); !errors.Is(err, ErrInvalidTimeout) {
			t.Fatalf("Ban zero timeout error = %v, want ErrInvalidTimeout", err)
		}

		runner.Reset()
		if err := enf.Ban(ctx, "192.0.2.10", 90*time.Second); err != nil {
			t.Fatalf("Ban v4: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{
			"nft add element inet fugare blocked_v4 { 192.0.2.10 timeout 90s }",
		})
		if err := enf.Ban(ctx, "2001:0DB8:0:0::1", 1500*time.Millisecond); err != nil {
			t.Fatalf("Ban v6: %v", err)
		}
		last := runner.CallStrings()
		mustContain(t, last, "nft add element inet fugare blocked_v6 { 2001:db8::1 timeout 2s }")
		got, err := enf.List(ctx)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		assertCallStrings(t, got, []string{"192.0.2.10", "2001:db8::1"})

		// Duplicate ban gets File exists from add; the enforcer deletes and
		// re-adds to refresh the timeout.
		runner.Reset()
		if err := enf.Ban(ctx, "192.0.2.10", 120*time.Second); err != nil {
			t.Fatalf("refresh Ban: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{
			"nft add element inet fugare blocked_v4 { 192.0.2.10 timeout 120s }",
			"nft delete element inet fugare blocked_v4 { 192.0.2.10 }",
			"nft add element inet fugare blocked_v4 { 192.0.2.10 timeout 120s }",
		})

		runner.Reset()
		if err := enf.Unban(ctx, "192.0.2.10"); err != nil {
			t.Fatalf("Unban: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{
			"nft delete element inet fugare blocked_v4 { 192.0.2.10 }",
		})
		// Removing an absent element is a no-op.
		runner.Reset()
		if err := enf.Unban(ctx, "198.51.100.77"); err != nil {
			t.Fatalf("Unban absent: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{
			"nft delete element inet fugare blocked_v4 { 198.51.100.77 }",
		})
		got, err = enf.List(ctx)
		if err != nil {
			t.Fatalf("List after unban: %v", err)
		}
		assertCallStrings(t, got, []string{"2001:db8::1"})

		// Delete removes only table inet fugare; unrelated tables are untouched.
		deleter, ok := enf.(Deleter)
		if !ok {
			t.Fatal("nft-json enforcer does not implement Deleter")
		}
		runner.Reset()
		if err := deleter.Delete(ctx); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{"nft delete table inet fugare"})
		if state.table {
			t.Fatal("Delete left table fugare behind")
		}
		if !state.otherTable {
			t.Fatal("Delete touched an unrelated table")
		}

		if err := enf.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := enf.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		if err := enf.Ensure(ctx); !errors.Is(err, ErrClosed) {
			t.Fatalf("Ensure after Close = %v, want ErrClosed", err)
		}
		if _, err := enf.List(ctx); !errors.Is(err, ErrClosed) {
			t.Fatalf("List after Close = %v, want ErrClosed", err)
		}
		if err := enf.Ban(ctx, "192.0.2.1", time.Minute); !errors.Is(err, ErrClosed) {
			t.Fatalf("Ban after Close = %v, want ErrClosed", err)
		}
		if err := enf.Unban(ctx, "192.0.2.1"); !errors.Is(err, ErrClosed) {
			t.Fatalf("Unban after Close = %v, want ErrClosed", err)
		}
	})

	t.Run("ban lazily ensures table", func(t *testing.T) {
		ctx := context.Background()
		enf, runner, state := newFakeNftEnforcer(t)
		if err := enf.Ban(ctx, "203.0.113.5", time.Minute); err != nil {
			t.Fatalf("Ban without explicit Ensure: %v", err)
		}
		if !state.table || !state.v4["203.0.113.5"] {
			t.Fatalf("lazy Ensure state = %+v", state)
		}
		mustContain(t, runner.CallStrings(), "nft add element inet fugare blocked_v4 { 203.0.113.5 timeout 60s }")
	})

	t.Run("list parses nft json output", func(t *testing.T) {
		const output = `{
  "nftables": [
    {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
    {"table": {"family": "inet", "name": "fugare", "handle": 1}},
    {"set": {"family": "inet", "table": "fugare", "name": "blocked_v4", "type": "ipv4_addr", "flags": ["interval", "timeout"]}},
    {"set": {"family": "inet", "table": "fugare", "name": "blocked_v6", "type": "ipv6_addr", "flags": ["interval", "timeout"]}},
    {"element": {"family": "inet", "table": "fugare", "name": "blocked_v4", "elem": {"val": "203.0.113.5", "timeout": 60, "expires": 42}}},
    {"element": {"family": "inet", "table": "fugare", "name": "blocked_v4", "elem": [
      {"val": "198.51.100.9", "timeout": 60, "expires": 12},
      {"val": "198.51.100.10", "timeout": 60, "expires": 0},
      {"val": "198.51.100.11", "timeout": 60, "interval_end": true},
      {"val": "198.51.100.14", "timeout": 60, "flags": ["interval_end"]},
      {"prefix": {"addr": "198.51.100.12", "len": 32}},
      {"prefix": {"addr": "198.51.100.0", "len": 24}},
      {"val": "not-an-ip"},
      {"elem": {"val": "198.51.100.13", "timeout": 60, "expires": 5}}
    ]}},
    {"element": {"family": "inet", "table": "fugare", "name": "blocked_v6", "elem": {"val": "2001:0DB8:0:0::2", "timeout": 60, "expires": 30}}},
    {"element": {"family": "inet", "table": "other", "name": "blocked_v4", "elem": {"val": "192.0.2.99"}}}
  ]
}`
		runner := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			if len(argv) == 6 && argv[1] == "-j" && argv[2] == "list" {
				return []byte(output), nil
			}
			return nil, fmt.Errorf("unexpected command %v", argv)
		}}
		enf, err := New(ModeNftJSON, WithRunner(runner))
		if err != nil {
			t.Fatalf("New(nft-json): %v", err)
		}
		got, err := enf.List(context.Background())
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		want := []string{
			"198.51.100.12",
			"198.51.100.13",
			"198.51.100.9",
			"2001:db8::2",
			"203.0.113.5",
		}
		assertCallStrings(t, got, want)
	})

	t.Run("rule detection parses expr structure", func(t *testing.T) {
		ctx := context.Background()
		const baseTable = `{"table":{"family":"inet","name":"fugare"}},
		  {"set":{"family":"inet","table":"fugare","name":"blocked_v4"}},
		  {"set":{"family":"inet","table":"fugare","name":"blocked_v6"}},
		  {"chain":{"family":"inet","table":"fugare","name":"input"}},
		  {"chain":{"family":"inet","table":"fugare","name":"forward"}}`

		// Lookup-form set references and immediate drop verdicts are
		// recognized as existing drop rules.
		recognized := `{"nftables":[` + baseTable + `,
		  {"rule":{"family":"inet","table":"fugare","chain":"input","expr":[
		    {"lookup":{"set":"blocked_v4","op":"in"}},
		    {"immediate":{"dreg":0,"verdict":"drop"}}
		  ]}},
		  {"rule":{"family":"inet","table":"fugare","chain":"input","expr":[
		    {"match":{"op":"in","right":"blocked_v6"}},
		    {"drop":null}
		  ]}},
		  {"rule":{"family":"inet","table":"fugare","chain":"forward","expr":[
		    {"match":{"op":"==","right":"@blocked_v4"}},
		    {"drop":null}
		  ]}},
		  {"rule":{"family":"inet","table":"fugare","chain":"forward","expr":[
		    {"match":{"op":"in","right":{"set":"blocked_v6"}}},
		    {"drop":null}
		  ]}}
		]}`
		recognizedRunner := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			if len(argv) == 6 && argv[1] == "-j" {
				return []byte(recognized), nil
			}
			return nil, fmt.Errorf("unexpected command %v", argv)
		}}
		enf, err := New(ModeNftJSON, WithRunner(recognizedRunner))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		assertCallStrings(t, recognizedRunner.CallStrings(), []string{
			"nft -j list table inet fugare",
		})

		// Text that merely mentions drop/@blocked_v4 without a structural
		// drop verdict or set lookup must not be treated as our rule.
		decoy := `{"nftables":[` + baseTable + `,
		  {"rule":{"family":"inet","table":"fugare","chain":"input","expr":[
		    {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@blocked_v4"}},
		    {"counter":null}
		  ]}},
		  {"rule":{"family":"inet","table":"fugare","chain":"input","expr":[
		    {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.1"}},
		    {"drop":null}
		  ]}},
		  {"rule":{"family":"inet","table":"fugare","chain":"input","expr":[
		    {"match":{"op":"==","right":"@blocked_v4"}},
		    {"counter":null}
		  ]}},
		  {"rule":{"family":"inet","table":"fugare","chain":"forward","expr":[
		    {"comment":"@blocked_v4 drop"}
		  ]}}
		]}`
		decoyRunner := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			if len(argv) == 6 && argv[1] == "-j" {
				return []byte(decoy), nil
			}
			return nil, nil
		}}
		enf2, err := New(ModeNftJSON, WithRunner(decoyRunner))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := enf2.Ensure(ctx); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		calls := decoyRunner.CallStrings()
		if len(calls) != 5 {
			t.Fatalf("Ensure with decoy rules made %d calls, want 5: %#v", len(calls), calls)
		}
		mustContain(t, calls, "nft add rule inet fugare input ip saddr @blocked_v4 drop")
		mustContain(t, calls, "nft add rule inet fugare input ip6 saddr @blocked_v6 drop")
		mustContain(t, calls, "nft add rule inet fugare forward ip saddr @blocked_v4 drop")
		mustContain(t, calls, "nft add rule inet fugare forward ip6 saddr @blocked_v6 drop")
	})

	t.Run("list tolerates missing table and rejects malformed output", func(t *testing.T) {
		ctx := context.Background()

		missing := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			return nil, errors.New("Error: Could not process rule: No such file or directory")
		}}
		enf, err := New(ModeNftJSON, WithRunner(missing))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		got, err := enf.List(ctx)
		if err != nil {
			t.Fatalf("List missing table error: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("List missing table = %#v, want empty", got)
		}

		malformed := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			return []byte("not-json"), nil
		}}
		enf2, err := New(ModeNftJSON, WithRunner(malformed))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := enf2.List(ctx); err == nil {
			t.Fatal("List malformed output should fail")
		}

		wrongShape := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			return []byte(`{"unexpected": true}`), nil
		}}
		enf3, err := New(ModeNftJSON, WithRunner(wrongShape))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := enf3.List(ctx); err == nil {
			t.Fatal("List output without nftables array should fail")
		}
	})

	t.Run("runner errors propagate", func(t *testing.T) {
		ctx := context.Background()
		const fullTable = `{"nftables":[
		  {"table":{"family":"inet","name":"fugare"}},
		  {"set":{"family":"inet","table":"fugare","name":"blocked_v4"}},
		  {"set":{"family":"inet","table":"fugare","name":"blocked_v6"}},
		  {"chain":{"family":"inet","table":"fugare","name":"input"}},
		  {"chain":{"family":"inet","table":"fugare","name":"forward"}},
		  {"rule":{"family":"inet","table":"fugare","chain":"input","expr":[{"match":{"right":"@blocked_v4"}},{"drop":null}]}},
		  {"rule":{"family":"inet","table":"fugare","chain":"input","expr":[{"match":{"right":"@blocked_v6"}},{"drop":null}]}},
		  {"rule":{"family":"inet","table":"fugare","chain":"forward","expr":[{"match":{"right":"@blocked_v4"}},{"drop":null}]}},
		  {"rule":{"family":"inet","table":"fugare","chain":"forward","expr":[{"match":{"right":"@blocked_v6"}},{"drop":null}]}}
		]}`
		permission := errors.New("Error: Operation not permitted")

		// A failing list command is never mistaken for a missing table.
		listFail := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			return nil, permission
		}}
		enf, err := New(ModeNftJSON, WithRunner(listFail))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := enf.Ensure(ctx); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
			t.Fatalf("Ensure error = %v, want permission error", err)
		}
		if _, err := enf.List(ctx); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
			t.Fatalf("List error = %v, want permission error", err)
		}

		// A failing unban propagates when the element is still present.
		const withElement = `{"nftables":[
		  {"table":{"family":"inet","name":"fugare"}},
		  {"element":{"family":"inet","table":"fugare","name":"blocked_v4","elem":{"val":"192.0.2.1"}}}
		]}`
		unbanFail := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			if len(argv) > 2 && argv[1] == "-j" {
				return []byte(withElement), nil
			}
			return nil, permission
		}}
		enf2, err := New(ModeNftJSON, WithRunner(unbanFail))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := enf2.Unban(ctx, "192.0.2.1"); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
			t.Fatalf("Unban error = %v, want permission error", err)
		}

		// A non-EEXIST add error is returned without a delete/retry.
		banFail := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			switch {
			case len(argv) > 2 && argv[1] == "-j":
				return []byte(fullTable), nil
			case len(argv) > 2 && argv[1] == "add" && argv[2] == "element":
				return nil, permission
			default:
				return nil, fmt.Errorf("unexpected command %v", argv)
			}
		}}
		enf3, err := New(ModeNftJSON, WithRunner(banFail))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := enf3.Ban(ctx, "192.0.2.1", time.Minute); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
			t.Fatalf("Ban error = %v, want permission error", err)
		}
		for _, call := range banFail.CallStrings() {
			if strings.Contains(call, "delete element") {
				t.Fatalf("non-EEXIST Ban error unexpectedly retried with %q", call)
			}
		}
	})
}

func TestReconcile(t *testing.T) {
	ctx := context.Background()

	t.Run("fresh ensure then idempotent", func(t *testing.T) {
		enf, runner, state := newFakeNftEnforcer(t)
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		calls := runner.CallStrings()
		if len(calls) != 10 {
			t.Fatalf("fresh Ensure made %d calls, want 10: %#v", len(calls), calls)
		}
		if calls[0] != "nft -j list table inet fugare" {
			t.Fatalf("first call = %q", calls[0])
		}
		wantTail := []string{
			"nft add table inet fugare",
			"nft add set inet fugare blocked_v4 { type ipv4_addr; flags timeout; }",
			"nft add set inet fugare blocked_v6 { type ipv6_addr; flags timeout; }",
			"nft add chain inet fugare input { type filter hook input priority -10; policy accept; }",
			"nft add chain inet fugare forward { type filter hook forward priority -10; policy accept; }",
			"nft add rule inet fugare input ip saddr @blocked_v4 drop",
			"nft add rule inet fugare input ip6 saddr @blocked_v6 drop",
			"nft add rule inet fugare forward ip saddr @blocked_v4 drop",
			"nft add rule inet fugare forward ip6 saddr @blocked_v6 drop",
		}
		assertCallStrings(t, calls[1:], wantTail)

		runner.Reset()
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("second Ensure: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{"nft -j list table inet fugare"})
		if !state.table || len(state.sets) != 2 || len(state.chains) != 2 {
			t.Fatalf("state after Ensure = %+v", state)
		}
	})

	t.Run("existing table reconciles missing objects only", func(t *testing.T) {
		enf, runner, state := newFakeNftEnforcer(t)
		state.table = true
		state.sets[SetBlockedV4] = true
		state.chains[ChainInput] = true
		state.rules[ChainInput] = map[string]bool{SetBlockedV4: true}
		// Pre-existing kernel elements must survive reconciliation.
		state.v4["198.51.100.20"] = true
		state.v6["2001:db8::20"] = true

		deleter, _ := enf.(Deleter)
		if deleter == nil {
			t.Fatal("missing Deleter implementation")
		}
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure on partial table: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{
			"nft -j list table inet fugare",
			"nft add set inet fugare blocked_v6 { type ipv6_addr; flags timeout; }",
			"nft add chain inet fugare forward { type filter hook forward priority -10; policy accept; }",
			"nft add rule inet fugare input ip6 saddr @blocked_v6 drop",
			"nft add rule inet fugare forward ip saddr @blocked_v4 drop",
			"nft add rule inet fugare forward ip6 saddr @blocked_v6 drop",
		})
		if !state.sets[SetBlockedV4] || !state.sets[SetBlockedV6] {
			t.Fatalf("sets after reconcile = %#v", state.sets)
		}
		if !state.chains[ChainInput] || !state.chains[ChainForward] {
			t.Fatalf("chains after reconcile = %#v", state.chains)
		}
		for _, chain := range []string{ChainInput, ChainForward} {
			if !state.rules[chain][SetBlockedV4] || !state.rules[chain][SetBlockedV6] {
				t.Fatalf("rules for %s = %#v", chain, state.rules[chain])
			}
		}
		got, err := enf.List(ctx)
		if err != nil {
			t.Fatalf("List after reconcile: %v", err)
		}
		assertCallStrings(t, got, []string{"198.51.100.20", "2001:db8::20"})
		for _, call := range runner.CallStrings() {
			if strings.Contains(call, "delete") || strings.Contains(call, "flush") {
				t.Fatalf("reconcile unexpectedly ran destructive command %q", call)
			}
		}
	})

	t.Run("empty existing table creates sets chains rules without add table", func(t *testing.T) {
		enf, runner, state := newFakeNftEnforcer(t)
		state.table = true
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure on empty table: %v", err)
		}
		calls := runner.CallStrings()
		if len(calls) != 9 {
			t.Fatalf("calls len = %d, want 9: %#v", len(calls), calls)
		}
		mustNotContain(t, calls, "nft add table inet fugare")
		mustContain(t, calls, "nft add set inet fugare blocked_v4 { type ipv4_addr; flags timeout; }")
		mustContain(t, calls, "nft add set inet fugare blocked_v6 { type ipv6_addr; flags timeout; }")
		mustContain(t, calls, "nft add chain inet fugare input { type filter hook input priority -10; policy accept; }")
		mustContain(t, calls, "nft add chain inet fugare forward { type filter hook forward priority -10; policy accept; }")
		mustContain(t, calls, "nft add rule inet fugare input ip saddr @blocked_v4 drop")
		mustContain(t, calls, "nft add rule inet fugare input ip6 saddr @blocked_v6 drop")
		mustContain(t, calls, "nft add rule inet fugare forward ip saddr @blocked_v4 drop")
		mustContain(t, calls, "nft add rule inet fugare forward ip6 saddr @blocked_v6 drop")
	})

	t.Run("delete only removes own table", func(t *testing.T) {
		enf, runner, state := newFakeNftEnforcer(t)
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		if err := enf.Ban(ctx, "192.0.2.50", time.Minute); err != nil {
			t.Fatalf("Ban: %v", err)
		}
		deleter := enf.(Deleter)
		runner.Reset()
		if err := deleter.Delete(ctx); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{"nft delete table inet fugare"})
		if state.table {
			t.Fatal("table fugare still present after Delete")
		}
		if !state.otherTable {
			t.Fatal("Delete modified an unrelated table")
		}
		got, err := enf.List(ctx)
		if err != nil {
			t.Fatalf("List after Delete: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("List after Delete = %#v, want empty", got)
		}
		// Deleting an absent table is a no-op.
		runner.Reset()
		if err := deleter.Delete(ctx); err != nil {
			t.Fatalf("second Delete: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{"nft delete table inet fugare"})
		// Ensure recreates the table afterwards.
		runner.Reset()
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure after Delete: %v", err)
		}
		if !state.table {
			t.Fatal("Ensure did not recreate table fugare")
		}
		mustContain(t, runner.CallStrings(), "nft add table inet fugare")
	})

	t.Run("legacy interval table is rebuilt with timeout-only sets", func(t *testing.T) {
		enf, runner, state := newFakeNftEnforcer(t)
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("initial Ensure: %v", err)
		}
		if err := enf.Ban(ctx, "192.0.2.40", time.Minute); err != nil {
			t.Fatalf("Ban: %v", err)
		}
		state.mu.Lock()
		state.legacyIntervals = true
		state.mu.Unlock()
		runner.Reset()
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure with legacy sets: %v", err)
		}
		calls := runner.CallStrings()
		if len(calls) == 0 || calls[0] != "nft -j list table inet fugare" {
			t.Fatalf("legacy Ensure calls = %#v", calls)
		}
		mustContain(t, calls, "nft delete table inet fugare")
		mustContain(t, calls, "nft add table inet fugare")
		mustContain(t, calls, "nft add set inet fugare blocked_v4 { type ipv4_addr; flags timeout; }")
		mustContain(t, calls, "nft add set inet fugare blocked_v6 { type ipv6_addr; flags timeout; }")
		if !state.table || !state.sets[SetBlockedV4] || !state.sets[SetBlockedV6] {
			t.Fatalf("state after legacy rebuild = %+v", state)
		}
		if len(state.v4) != 0 || len(state.v6) != 0 {
			t.Fatalf("legacy elements survived rebuild: v4=%v v6=%v", state.v4, state.v6)
		}
		// The rebuilt table is already current, so a second Ensure only lists.
		runner.Reset()
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure after rebuild: %v", err)
		}
		assertCallStrings(t, runner.CallStrings(), []string{"nft -j list table inet fugare"})
	})
}

type stubEnforcer struct {
	mode    string
	ensured int
	closed  bool
	ensure  error
}

func (s *stubEnforcer) Ensure(ctx context.Context) error {
	s.ensured++
	return s.ensure
}
func (s *stubEnforcer) Ban(ctx context.Context, ip string, timeout time.Duration) error { return nil }
func (s *stubEnforcer) Unban(ctx context.Context, ip string) error                      { return nil }
func (s *stubEnforcer) List(ctx context.Context) ([]string, error)                      { return nil, nil }
func (s *stubEnforcer) Mode() string                                                    { return s.mode }
func (s *stubEnforcer) Close() error                                                    { s.closed = true; return nil }

func TestFactory(t *testing.T) {
	ctx := context.Background()

	t.Run("memory allowed everywhere", func(t *testing.T) {
		enf, err := New(ModeMemory)
		if err != nil {
			t.Fatalf("New(memory): %v", err)
		}
		if enf.Mode() != protocol.EnforcerMemory {
			t.Fatalf("Mode() = %q", enf.Mode())
		}
		if err := enf.Ensure(ctx); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		if err := enf.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})

	t.Run("invalid mode", func(t *testing.T) {
		if _, err := New("iptables"); !errors.Is(err, ErrInvalidMode) {
			t.Fatalf("New(iptables) error = %v, want ErrInvalidMode", err)
		}
	})

	t.Run("nftables platform behavior", func(t *testing.T) {
		enf, err := New(ModeNftables)
		if runtime.GOOS == "linux" {
			if err != nil {
				t.Fatalf("New(nftables) on linux: %v", err)
			}
			if enf.Mode() != protocol.EnforcerNftables {
				t.Fatalf("Mode() = %q, want %q", enf.Mode(), protocol.EnforcerNftables)
			}
			if err := enf.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			return
		}
		if err == nil || !errors.Is(err, ErrUnsupported) {
			t.Fatalf("New(nftables) on %s error = %v, want ErrUnsupported", runtime.GOOS, err)
		}
	})

	t.Run("nft-json explicit and missing binary", func(t *testing.T) {
		runner := &fakeRunner{}
		enf, err := New(ModeNftJSON, WithRunner(runner))
		if err != nil {
			t.Fatalf("New(nft-json): %v", err)
		}
		if enf.Mode() != protocol.EnforcerNftJSON {
			t.Fatalf("Mode() = %q", enf.Mode())
		}
		if len(runner.Calls()) != 0 {
			t.Fatalf("explicit New(nft-json) ran commands: %#v", runner.CallStrings())
		}
		if err := enf.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		if _, err := New(ModeNftJSON, WithNftBinary("/nonexistent/path/to/nft")); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("New(nft-json) missing binary error = %v, want ErrUnsupported", err)
		}
	})

	t.Run("auto falls back to nft-json", func(t *testing.T) {
		state := newFakeNft()
		runner := &fakeRunner{fn: state.handle}
		enf, err := New(ModeAuto,
			WithRunner(runner),
			withNftablesFactory(func(config) (Enforcer, error) {
				return nil, fmt.Errorf("%w: simulated nftables failure", ErrUnsupported)
			}),
		)
		if err != nil {
			t.Fatalf("New(auto): %v", err)
		}
		if enf.Mode() != protocol.EnforcerNftJSON {
			t.Fatalf("Mode() = %q, want %q", enf.Mode(), protocol.EnforcerNftJSON)
		}
		if !state.table {
			t.Fatal("auto probe did not Ensure the nft-json backend")
		}
		mustContain(t, runner.CallStrings(), "nft add table inet fugare")
		_ = enf.Close()
	})

	t.Run("auto falls back when nftables probe fails", func(t *testing.T) {
		state := newFakeNft()
		runner := &fakeRunner{fn: state.handle}
		stub := &stubEnforcer{mode: protocol.EnforcerNftables, ensure: errors.New("permission denied")}
		enf, err := New(ModeAuto,
			WithRunner(runner),
			withNftablesFactory(func(config) (Enforcer, error) { return stub, nil }),
		)
		if err != nil {
			t.Fatalf("New(auto): %v", err)
		}
		if enf.Mode() != protocol.EnforcerNftJSON {
			t.Fatalf("Mode() = %q, want nft-json", enf.Mode())
		}
		if !stub.closed {
			t.Fatal("failed nftables candidate was not closed")
		}
		_ = enf.Close()
	})

	t.Run("auto prefers nftables when probe succeeds", func(t *testing.T) {
		stub := &stubEnforcer{mode: protocol.EnforcerNftables}
		runner := &fakeRunner{fn: func(argv []string, stdin []byte) ([]byte, error) {
			return nil, errors.New("nft-json should not be used")
		}}
		enf, err := New(ModeAuto,
			WithRunner(runner),
			withNftablesFactory(func(config) (Enforcer, error) { return stub, nil }),
		)
		if err != nil {
			t.Fatalf("New(auto): %v", err)
		}
		if enf != stub {
			t.Fatal("New(auto) did not return the probed nftables enforcer")
		}
		if stub.ensured != 1 {
			t.Fatalf("nftables probe Ensure calls = %d, want 1", stub.ensured)
		}
		if len(runner.Calls()) != 0 {
			t.Fatalf("auto unexpectedly used nft-json: %#v", runner.CallStrings())
		}
		_ = enf.Close()
	})

	t.Run("auto unsupported when no backend works", func(t *testing.T) {
		for _, mode := range []string{ModeAuto, ""} {
			enf, err := New(mode,
				WithNftBinary("/nonexistent/path/to/nft"),
				withNftablesFactory(func(config) (Enforcer, error) {
					return nil, fmt.Errorf("%w: nftables unavailable", ErrUnsupported)
				}),
			)
			if err == nil || enf != nil {
				t.Fatalf("New(%q) = (%v, %v), want error", mode, enf, err)
			}
			if !errors.Is(err, ErrUnsupported) {
				t.Fatalf("New(%q) error = %v, want ErrUnsupported", mode, err)
			}
			if !strings.Contains(err.Error(), "nftables") || !strings.Contains(err.Error(), "nft-json") {
				t.Fatalf("New(%q) error %q should mention both backends", mode, err)
			}
		}
	})
}

func TestNftablesIntegration(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("nftables integration test requires linux")
	}
	if os.Getenv("FUGARE_NFT_INTEGRATION") != "1" {
		t.Skip("set FUGARE_NFT_INTEGRATION=1 to run the real nftables test")
	}
	if os.Geteuid() != 0 {
		t.Skip("nftables integration test requires root or CAP_NET_ADMIN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	enf, err := New(ModeNftables)
	if err != nil {
		t.Fatalf("New(nftables): %v", err)
	}
	defer enf.Close()
	if err := enf.Ensure(ctx); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if err := enf.Ensure(ctx); err != nil {
		t.Fatalf("idempotent Ensure: %v", err)
	}
	for _, protectedIP := range []string{"127.0.0.1", "::1", "10.0.0.1", "192.168.1.1"} {
		if err := enf.Ban(ctx, protectedIP, time.Minute); !errors.Is(err, ErrProtectedIP) {
			t.Fatalf("Ban(%q) error = %v, want ErrProtectedIP", protectedIP, err)
		}
	}

	runner := ExecRunner{}
	const otherTable = "fugare_it_other"
	hasNft := true
	if _, err := runner.Run(ctx, []string{"nft", "add", "table", "inet", otherTable}, nil); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			hasNft = false
		} else {
			t.Fatalf("create unrelated table: %v", err)
		}
	}
	if hasNft {
		defer func() {
			_, _ = runner.Run(context.Background(), []string{"nft", "delete", "table", "inet", otherTable}, nil)
		}()
	}

	ip4 := "198.51.100.234"
	ip6 := "2001:db8::234"
	if err := enf.Ban(ctx, ip4, 30*time.Second); err != nil {
		t.Fatalf("Ban v4: %v", err)
	}
	if err := enf.Ban(ctx, ip6, 30*time.Second); err != nil {
		t.Fatalf("Ban v6: %v", err)
	}
	if err := enf.Ban(ctx, ip4, 45*time.Second); err != nil {
		t.Fatalf("refresh Ban v4: %v", err)
	}
	got, err := enf.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	mustContain(t, got, ip4)
	mustContain(t, got, ip6)
	if err := enf.Unban(ctx, ip4); err != nil {
		t.Fatalf("Unban v4: %v", err)
	}
	if err := enf.Unban(ctx, ip4); err != nil {
		t.Fatalf("idempotent Unban v4: %v", err)
	}
	got, err = enf.List(ctx)
	if err != nil {
		t.Fatalf("List after unban: %v", err)
	}
	mustNotContain(t, got, ip4)
	mustContain(t, got, ip6)
	if hasNft {
		out, err := runner.Run(ctx, []string{"nft", "-j", "list", "table", "inet", TableName}, nil)
		if err != nil {
			t.Fatalf("list nftables table: %v", err)
		}
		if strings.Contains(string(out), "interval_end") || strings.Contains(string(out), `"interval"`) {
			t.Fatalf("blocked sets unexpectedly use interval semantics: %s", out)
		}
	}

	deleter, ok := enf.(Deleter)
	if !ok {
		t.Fatal("nftables enforcer does not implement Deleter")
	}
	if err := deleter.Delete(ctx); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	got, err = enf.List(ctx)
	if err != nil {
		t.Fatalf("List after Delete: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("List after Delete = %#v, want empty", got)
	}
	if hasNft {
		if _, err := runner.Run(ctx, []string{"nft", "list", "table", "inet", otherTable}, nil); err != nil {
			t.Fatalf("unrelated table was affected by Delete: %v", err)
		}
	}
}
