package enforcer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

// ExecRunner executes real OS commands for the nft-json backend.
type ExecRunner struct{}

// Run executes argv with optional stdin and returns stdout. Errors include
// captured stderr when available.
func (ExecRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, errors.New("enforcer: empty command")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return stdout.Bytes(), fmt.Errorf("enforcer: run %s: %w: %s", argv[0], err, msg)
		}
		return stdout.Bytes(), fmt.Errorf("enforcer: run %s: %w", argv[0], err)
	}
	return stdout.Bytes(), nil
}

// nftJSONEnforcer implements the "nft -j" CLI fallback. Reads use JSON output
// (`nft -j list table inet fugare`) and writes use explicit nft commands that
// only reference table inet fugare.
type nftJSONEnforcer struct {
	mu      sync.Mutex
	runner  Runner
	binary  string
	ensured bool
	closed  bool
}

var (
	_ Enforcer = (*nftJSONEnforcer)(nil)
	_ Deleter  = (*nftJSONEnforcer)(nil)
)

func newNftJSON(cfg config) (Enforcer, error) {
	runner := cfg.runner
	if runner == nil {
		if _, err := exec.LookPath(cfg.nftBinary); err != nil {
			return nil, fmt.Errorf("%w: nft binary %q not found: %v", ErrUnsupported, cfg.nftBinary, err)
		}
		runner = ExecRunner{}
	}
	return &nftJSONEnforcer{runner: runner, binary: cfg.nftBinary}, nil
}

func (n *nftJSONEnforcer) Mode() string { return protocol.EnforcerNftJSON }

// Ensure creates the independent table inet fugare and reconciles any missing
// sets, base chains, or drop rules. Existing elements and unrelated tables are
// left untouched, so repeated calls are idempotent.
func (n *nftJSONEnforcer) Ensure(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return ErrClosed
	}
	return n.ensureLocked(ctx)
}

func (n *nftJSONEnforcer) ensureLocked(ctx context.Context) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	state, err := n.readStateLocked(ctx)
	if err != nil {
		return err
	}
	// Old agent versions created interval+timeout sets, which can corrupt
	// interval boundaries over time and block unrelated address ranges. Drop
	// only our own table and recreate it with timeout-only single-IP sets.
	if state.table && state.legacyInterval {
		if err := n.mutateLocked(ctx, "delete", "table", "inet", TableName); err != nil {
			return err
		}
		state = newNftState()
	}
	if !state.table {
		if err := n.mutateLocked(ctx, "add", "table", "inet", TableName); err != nil {
			return err
		}
		state.table = true
	}
	sets := []struct {
		name    string
		keyType string
	}{
		{SetBlockedV4, "ipv4_addr"},
		{SetBlockedV6, "ipv6_addr"},
	}
	for _, set := range sets {
		if state.sets[set.name] {
			continue
		}
		if err := n.mutateLocked(ctx,
			"add", "set", "inet", TableName, set.name, "{",
			"type", set.keyType+";",
			"flags", "timeout;",
			"}",
		); err != nil {
			return err
		}
		state.sets[set.name] = true
	}
	chains := []struct {
		name string
		hook string
	}{
		{ChainInput, "input"},
		{ChainForward, "forward"},
	}
	for _, chain := range chains {
		if state.chains[chain.name] {
			continue
		}
		if err := n.mutateLocked(ctx,
			"add", "chain", "inet", TableName, chain.name, "{",
			"type", "filter",
			"hook", chain.hook,
			"priority", strconv.Itoa(ChainPriority)+";",
			"policy", "accept;",
			"}",
		); err != nil {
			return err
		}
		state.chains[chain.name] = true
	}
	for _, chainName := range []string{ChainInput, ChainForward} {
		rules := []struct {
			setName string
			proto   string
		}{
			{SetBlockedV4, "ip"},
			{SetBlockedV6, "ip6"},
		}
		for _, rule := range rules {
			if state.rules[chainName][rule.setName] {
				continue
			}
			// In an inet table, "ip saddr @blocked_v4 drop" and
			// "ip6 saddr @blocked_v6 drop" let nft add the implicit nfproto
			// guard and only match the respective address family.
			if err := n.mutateLocked(ctx,
				"add", "rule", "inet", TableName, chainName,
				rule.proto, "saddr", "@"+rule.setName, "drop",
			); err != nil {
				return err
			}
			if state.rules[chainName] == nil {
				state.rules[chainName] = make(map[string]bool)
			}
			state.rules[chainName][rule.setName] = true
		}
	}
	n.ensured = true
	return nil
}

// Ban adds ip to the matching blocked_v4/blocked_v6 set with an nftables
// element timeout. Banning an existing element refreshes its timeout.
func (n *nftJSONEnforcer) Ban(ctx context.Context, ip string, timeout time.Duration) error {
	addr, err := normalizeIP(ip)
	if err != nil {
		return err
	}
	if err := validateBanIP(addr); err != nil {
		return err
	}
	if timeout <= 0 {
		return ErrInvalidTimeout
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if !n.ensured {
		if err := n.ensureLocked(ctx); err != nil {
			return err
		}
	}
	setName := ipSetName(addr)
	seconds := int64((timeout + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	timeoutArg := strconv.FormatInt(seconds, 10) + "s"
	addArgs := []string{
		"add", "element", "inet", TableName, setName, "{",
		addr.String(), "timeout", timeoutArg,
		"}",
	}
	err = n.mutateLocked(ctx, addArgs...)
	if err == nil {
		return nil
	}
	if !isElementExistsError(err) {
		return err
	}
	// The element already exists with an older timeout: delete and re-add to
	// refresh it.
	delArgs := []string{
		"delete", "element", "inet", TableName, setName, "{",
		addr.String(),
		"}",
	}
	if derr := n.mutateLocked(ctx, delArgs...); derr != nil && !isMissingTableError(derr) {
		return derr
	}
	return n.mutateLocked(ctx, addArgs...)
}

// Unban removes ip from the matching set. Removing an absent element is a
// no-op.
func (n *nftJSONEnforcer) Unban(ctx context.Context, ip string) error {
	addr, err := normalizeIP(ip)
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	setName := ipSetName(addr)
	err = n.mutateLocked(ctx,
		"delete", "element", "inet", TableName, setName, "{",
		addr.String(),
		"}",
	)
	if err == nil || isMissingTableError(err) {
		return nil
	}
	// Confirm whether the element is still present; if it is gone the unban is
	// already complete.
	if state, lerr := n.readStateLocked(ctx); lerr == nil {
		if _, ok := state.ips[addr.String()]; !ok {
			return nil
		}
	}
	return err
}

// List reads active elements from the nft -j JSON output.
func (n *nftJSONEnforcer) List(ctx context.Context) ([]string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	state, err := n.readStateLocked(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(state.ips))
	for ip := range state.ips {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out, nil
}

// Delete removes only table inet fugare. Missing tables are treated as already
// deleted.
func (n *nftJSONEnforcer) Delete(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	err := n.mutateLocked(ctx, "delete", "table", "inet", TableName)
	if err != nil && !isMissingTableError(err) {
		return err
	}
	n.ensured = false
	return nil
}

// Close marks the enforcer closed. It is idempotent.
func (n *nftJSONEnforcer) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.closed = true
	return nil
}

func (n *nftJSONEnforcer) runLocked(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(args)+1)
	argv = append(argv, n.binary)
	argv = append(argv, args...)
	return n.runner.Run(ctx, argv, stdin)
}

func (n *nftJSONEnforcer) mutateLocked(ctx context.Context, args ...string) error {
	if _, err := n.runLocked(ctx, nil, args...); err != nil {
		return fmt.Errorf("enforcer: nft %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func (n *nftJSONEnforcer) readStateLocked(ctx context.Context) (nftState, error) {
	out, err := n.runLocked(ctx, nil, "-j", "list", "table", "inet", TableName)
	if err != nil {
		if isMissingTableError(err) {
			return newNftState(), nil
		}
		return nftState{}, fmt.Errorf("enforcer: list table inet %s: %w", TableName, err)
	}
	state, err := parseNftTableJSON(out)
	if err != nil {
		return nftState{}, fmt.Errorf("enforcer: parse nft -j output: %w", err)
	}
	return state, nil
}

type nftState struct {
	table          bool
	legacyInterval bool
	sets           map[string]bool
	chains         map[string]bool
	rules          map[string]map[string]bool
	ips            map[string]struct{}
}

func newNftState() nftState {
	return nftState{
		sets:   make(map[string]bool),
		chains: make(map[string]bool),
		rules:  make(map[string]map[string]bool),
		ips:    make(map[string]struct{}),
	}
}

type nftJSONDocument struct {
	Nftables []json.RawMessage `json:"nftables"`
}

type nftJSONEntry struct {
	Table *struct {
		Family string `json:"family"`
		Name   string `json:"name"`
	} `json:"table"`
	Chain *struct {
		Family string `json:"family"`
		Table  string `json:"table"`
		Name   string `json:"name"`
	} `json:"chain"`
	Set *struct {
		Family string   `json:"family"`
		Table  string   `json:"table"`
		Name   string   `json:"name"`
		Flags  []string `json:"flags"`
	} `json:"set"`
	Rule *struct {
		Family string          `json:"family"`
		Table  string          `json:"table"`
		Chain  string          `json:"chain"`
		Expr   json.RawMessage `json:"expr"`
	} `json:"rule"`
	Element *struct {
		Family string          `json:"family"`
		Table  string          `json:"table"`
		Name   string          `json:"name"`
		Elem   json.RawMessage `json:"elem"`
	} `json:"element"`
}

// parseNftTableJSON parses the JSON output of `nft -j list table inet fugare`.
func parseNftTableJSON(data []byte) (nftState, error) {
	state := newNftState()
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return state, errors.New("empty nft output")
	}
	var doc nftJSONDocument
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return state, err
	}
	if doc.Nftables == nil {
		return state, errors.New("missing nftables array")
	}
	for _, raw := range doc.Nftables {
		var entry nftJSONEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			return state, err
		}
		switch {
		case entry.Table != nil:
			if entry.Table.Family == "inet" && entry.Table.Name == TableName {
				state.table = true
			}
		case entry.Set != nil:
			if entry.Set.Family == "inet" && entry.Set.Table == TableName {
				state.sets[entry.Set.Name] = true
				if (entry.Set.Name == SetBlockedV4 || entry.Set.Name == SetBlockedV6) &&
					hasString(entry.Set.Flags, "interval") {
					state.legacyInterval = true
				}
			}
		case entry.Chain != nil:
			if entry.Chain.Family == "inet" && entry.Chain.Table == TableName {
				state.chains[entry.Chain.Name] = true
			}
		case entry.Rule != nil:
			if entry.Rule.Family != "inet" || entry.Rule.Table != TableName {
				continue
			}
			drop, sets := parseRuleExpr(entry.Rule.Expr)
			if !drop {
				continue
			}
			for _, setName := range []string{SetBlockedV4, SetBlockedV6} {
				if !sets[setName] {
					continue
				}
				if state.rules[entry.Rule.Chain] == nil {
					state.rules[entry.Rule.Chain] = make(map[string]bool)
				}
				state.rules[entry.Rule.Chain][setName] = true
			}
		case entry.Element != nil:
			if entry.Element.Family != "inet" || entry.Element.Table != TableName {
				continue
			}
			if entry.Element.Name != SetBlockedV4 && entry.Element.Name != SetBlockedV6 {
				continue
			}
			for _, ip := range parseElementIPs(entry.Element.Elem) {
				state.ips[ip] = struct{}{}
			}
		}
	}
	return state, nil
}

type nftElementJSON struct {
	Val         string          `json:"val"`
	Expires     *float64        `json:"expires"`
	IntervalEnd bool            `json:"interval_end"`
	Flags       []string        `json:"flags"`
	Prefix      *nftPrefixJSON  `json:"prefix"`
	Elem        json.RawMessage `json:"elem"`
}

type nftPrefixJSON struct {
	Addr string `json:"addr"`
	Len  int    `json:"len"`
}

func parseElementIPs(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var items []json.RawMessage
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil
		}
	case '{':
		items = []json.RawMessage{trimmed}
	default:
		return nil
	}
	var out []string
	for _, item := range items {
		var elem nftElementJSON
		if err := json.Unmarshal(item, &elem); err != nil {
			continue
		}
		if elem.IntervalEnd {
			continue
		}
		if hasString(elem.Flags, "interval_end") {
			continue
		}
		if elem.Expires != nil && *elem.Expires <= 0 {
			continue
		}
		candidate := elem.Val
		if candidate == "" && elem.Prefix != nil && (elem.Prefix.Len == 32 || elem.Prefix.Len == 128) {
			candidate = elem.Prefix.Addr
		}
		if candidate == "" && len(elem.Elem) > 0 {
			out = append(out, parseElementIPs(elem.Elem)...)
			continue
		}
		if candidate == "" {
			continue
		}
		addr, err := protocol.ParseIP(candidate)
		if err != nil {
			continue
		}
		out = append(out, addr.String())
	}
	return out
}

// parseRuleExpr inspects a rule expr array structurally and reports whether it
// ends in a drop verdict and which named sets it looks up. It understands the
// common nft JSON shapes: match with right "@setname" (or "in" right "setname"),
// lookup objects with a "set"/"set_name" field, bare {"drop":null} verdicts,
// and immediate verdict expressions carrying "drop".
func parseRuleExpr(raw json.RawMessage) (bool, map[string]bool) {
	sets := make(map[string]bool)
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return false, sets
	}
	var exprs []json.RawMessage
	if err := json.Unmarshal(trimmed, &exprs); err != nil {
		return false, sets
	}
	drop := false
	for _, rawExpr := range exprs {
		var expr map[string]json.RawMessage
		if err := json.Unmarshal(rawExpr, &expr); err != nil {
			continue
		}
		if _, ok := expr["drop"]; ok {
			drop = true
		}
		if immRaw, ok := expr["immediate"]; ok {
			if immediateDrops(immRaw) {
				drop = true
			}
		}
		if matchRaw, ok := expr["match"]; ok {
			var match struct {
				Right json.RawMessage `json:"right"`
			}
			if json.Unmarshal(matchRaw, &match) == nil {
				if name := setReferenceName(match.Right); name != "" {
					sets[name] = true
				}
			}
		}
		if lookupRaw, ok := expr["lookup"]; ok {
			var lookup map[string]json.RawMessage
			if json.Unmarshal(lookupRaw, &lookup) == nil {
				for _, key := range []string{"set", "set_name"} {
					if value, ok := lookup[key]; ok {
						if name := setReferenceName(value); name != "" {
							sets[name] = true
						}
					}
				}
			}
		}
	}
	return drop, sets
}

func immediateDrops(raw json.RawMessage) bool {
	var imm struct {
		Verdict json.RawMessage `json:"verdict"`
	}
	if err := json.Unmarshal(raw, &imm); err != nil || len(imm.Verdict) == 0 {
		return false
	}
	var verdict string
	if err := json.Unmarshal(imm.Verdict, &verdict); err == nil {
		return strings.EqualFold(verdict, "drop")
	}
	var verdictObj struct {
		Kind string `json:"kind"`
		Drop *bool  `json:"drop"`
	}
	if err := json.Unmarshal(imm.Verdict, &verdictObj); err == nil {
		if strings.EqualFold(verdictObj.Kind, "drop") {
			return true
		}
		if verdictObj.Drop != nil && *verdictObj.Drop {
			return true
		}
	}
	return false
}

func setReferenceName(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	if trimmed[0] == '"' {
		var name string
		if err := json.Unmarshal(trimmed, &name); err != nil {
			return ""
		}
		return normalizeSetName(name)
	}
	if trimmed[0] == '{' {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return ""
		}
		for _, key := range []string{"set", "set_name", "name"} {
			if value, ok := obj[key]; ok {
				if name := setReferenceName(value); name != "" {
					return name
				}
			}
		}
	}
	return ""
}

func normalizeSetName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "@")
	return name
}

func hasString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func isMissingTableError(err error) bool {
	if err == nil || errors.Is(err, exec.ErrNotFound) {
		return false
	}
	return isNotFoundError(err)
}

func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"no such file", "no such table", "not found", "does not exist", "no such"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func isElementExistsError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"file exists", "already exists", "eexist"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
