// Package engine implements the deterministic rule engine shared by
// fugare-agent and fugare-center: rule condition matching, per-(rule, source IP)
// sliding-window thresholds, whitelist protection, circuit breaking and local
// network information collection.
//
// All time and random sources are injectable so tests and replays are fully
// deterministic.
package engine

import (
	"container/heap"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fugare/fugare/internal/parser"
	"github.com/fugare/fugare/internal/protocol"
)

// ReasonCircuitBreaker is the reason carried by circuit_breaker pause events.
const ReasonCircuitBreaker = "max_bans_per_minute exceeded"

const defaultMaxWindows = 100000

// Clock supplies the current time to the engine. All timestamps produced by
// the engine are Unix milliseconds derived from it.
type Clock interface {
	Now() time.Time
}

type ClockFunc func() time.Time

func (f ClockFunc) Now() time.Time { return f() }

// SystemClock is the default wall-clock implementation.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }

type Input struct {
	// TS is the detection timestamp in Unix milliseconds. When zero, the
	// engine uses its injected Clock.
	TS int64
	// Parser is the parser name that produced Fields (sshd or nginx).
	Parser string
	// Fields are the normalized parser fields. src_ip selects the address
	// that is counted and banned.
	Fields map[string]string
	// Line is the raw log line, truncated to protocol.MaxEvidenceLineBytes
	// for event evidence.
	Line string
}

// BanCandidate is a rule-triggered ban that passed every whitelist check and
// should be applied by the caller.
type BanCandidate struct {
	RuleID      string              `json:"rule_id"`
	RuleVersion int                 `json:"rule_version"`
	IP          string              `json:"ip"`
	Scope       string              `json:"scope"`
	BanSeconds  int                 `json:"ban_seconds"`
	DecisionID  string              `json:"decision_id"`
	TS          int64               `json:"ts"`
	ExpiresAt   int64               `json:"expires_at"`
	Reason      string              `json:"reason"`
	Evidence    []protocol.Evidence `json:"evidence,omitempty"`
}

// Rejection is a threshold-crossing ban attempt blocked by the whitelist. It
// carries the event and decision report the agent must emit; the caller must
// not write anything to the Enforcer for it.
type Rejection struct {
	RuleID      string                  `json:"rule_id"`
	RuleVersion int                     `json:"rule_version"`
	IP          string                  `json:"ip"`
	Scope       string                  `json:"scope"`
	BanSeconds  int                     `json:"ban_seconds"`
	DecisionID  string                  `json:"decision_id"`
	TS          int64                   `json:"ts"`
	Whitelist   WhitelistHit            `json:"whitelist"`
	Reason      string                  `json:"reason"`
	Evidence    []protocol.Evidence     `json:"evidence,omitempty"`
	Report      protocol.DecisionReport `json:"report"`
}

// Result is the deterministic outcome of evaluating one Input line against
// all enabled rules.
type Result struct {
	// Events are protocol events to persist and report, in emission order.
	Events []protocol.Event
	// Bans are whitelist-approved ban candidates to apply and persist.
	Bans []BanCandidate
	// Rejections are whitelist-blocked ban attempts.
	Rejections []Rejection
}

// Options configures an Engine. Zero values use SystemClock, protocol.NewID,
// a loopback-only whitelist and defaultMaxWindows.
type Options struct {
	ServerID  string
	Clock     Clock
	NewID     func() string
	Whitelist *WhitelistSet
	Rules     []protocol.Rule
	// MaxWindows caps the number of concurrent (rule, IP) sliding windows.
	// Zero uses defaultMaxWindows.
	MaxWindows int
	// Deprecated: WindowSweepInterval is retained only for configuration
	// compatibility and has no effect. Expired windows are not deleted while
	// the map is under MaxWindows, because that would change threshold
	// semantics for out-of-order events or a rolled-back clock; expired
	// windows are reclaimed when capacity overflow is enforced.
	WindowSweepInterval time.Duration
}

type windowKey struct {
	ruleID string
	ip     string
}

type windowEntry struct {
	key         windowKey
	times       []int64
	lastEventTS int64
	heapIndex   int
}

type windowHeap []*windowEntry

func (h windowHeap) Len() int { return len(h) }

func (h windowHeap) Less(i, j int) bool {
	a, b := h[i], h[j]
	if a.lastEventTS != b.lastEventTS {
		return a.lastEventTS < b.lastEventTS
	}
	if a.key.ruleID != b.key.ruleID {
		return a.key.ruleID < b.key.ruleID
	}
	return a.key.ip < b.key.ip
}

func (h windowHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *windowHeap) Push(x any) {
	entry := x.(*windowEntry)
	entry.heapIndex = len(*h)
	*h = append(*h, entry)
}

func (h *windowHeap) Pop() any {
	old := *h
	n := len(old)
	entry := old[n-1]
	old[n-1] = nil
	entry.heapIndex = -1
	*h = old[:n-1]
	return entry
}

// Engine evaluates parsed log lines against an in-memory rule snapshot.
type Engine struct {
	mu                   sync.Mutex
	serverID             string
	clock                Clock
	newID                func() string
	whitelist            *WhitelistSet
	rules                []protocol.Rule
	versions             map[string]int
	ruleWindowMS         map[string]int64
	windows              map[windowKey]*windowEntry
	windowHeap           windowHeap
	maxWindows           int
	windowEvictionRounds int
	breaker              *CircuitBreaker
}

func New(opts Options) *Engine {
	clock := opts.Clock
	if clock == nil {
		clock = SystemClock{}
	}
	newID := opts.NewID
	if newID == nil {
		newID = protocol.NewID
	}
	whitelist := opts.Whitelist
	if whitelist == nil {
		whitelist = NewWhitelistSet(WhitelistConfig{})
	}
	maxWindows := opts.MaxWindows
	if maxWindows <= 0 {
		maxWindows = defaultMaxWindows
	}
	e := &Engine{
		serverID:     opts.ServerID,
		clock:        clock,
		newID:        newID,
		whitelist:    whitelist,
		versions:     make(map[string]int),
		ruleWindowMS: make(map[string]int64),
		windows:      make(map[windowKey]*windowEntry),
		maxWindows:   maxWindows,
		breaker:      NewCircuitBreaker(clock),
	}
	e.SetRules(opts.Rules)
	return e
}

func (e *Engine) NowMS() int64 {
	return e.clock.Now().UnixMilli()
}

// CircuitBreaker exposes the engine's circuit breaker so callers can inspect
// or persist paused rules.
func (e *Engine) CircuitBreaker() *CircuitBreaker {
	return e.breaker
}

func (e *Engine) PausedRules() []string {
	return e.breaker.PausedRules()
}

func (e *Engine) Whitelist() *WhitelistSet {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.whitelist
}

// SetWhitelist replaces the active whitelist set. A nil set is replaced by a
// loopback-only whitelist so loopback protection is never disabled.
func (e *Engine) SetWhitelist(w *WhitelistSet) {
	if w == nil {
		w = NewWhitelistSet(WhitelistConfig{})
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.whitelist = w
}

// Rules returns a copy of the active rules.
func (e *Engine) Rules() []protocol.Rule {
	e.mu.Lock()
	defer e.mu.Unlock()
	return cloneRules(e.rules)
}

// SetRules replaces the active rule snapshot. Sliding-window counters are
// cleared for rules whose version changed or that were removed. Paused rules
// whose version changed (or that were removed) are unpaused; their sorted IDs
// are returned.
func (e *Engine) SetRules(rules []protocol.Rule) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := cloneRules(rules)
	newVersions := make(map[string]int, len(cp))
	newWindowMS := make(map[string]int64, len(cp))
	for _, rule := range cp {
		newVersions[rule.ID] = rule.Version
		newWindowMS[rule.ID] = int64(rule.WindowSeconds) * 1000
	}
	for key := range e.windows {
		newVersion, present := newVersions[key.ruleID]
		oldVersion, known := e.versions[key.ruleID]
		if !present || !known || newVersion != oldVersion {
			e.deleteWindowLocked(key)
		}
	}
	e.versions = newVersions
	e.ruleWindowMS = newWindowMS
	e.rules = cp
	return e.breaker.SyncRules(cp)
}

func (e *Engine) deleteWindowLocked(key windowKey) {
	entry, ok := e.windows[key]
	if !ok {
		return
	}
	if entry.heapIndex >= 0 && entry.heapIndex < len(e.windowHeap) && e.windowHeap[entry.heapIndex] == entry {
		heap.Remove(&e.windowHeap, entry.heapIndex)
	}
	delete(e.windows, key)
}

// deleteExpiredWindowsLocked removes every window whose latest event is no
// longer inside its rule's window. It is called only from
// enforceWindowCapLocked: with out-of-order or rolled-back timestamps a live
// key must not be deleted while the map is under MaxWindows, because that
// would change threshold semantics. Capacity overflow is where expiry
// reclamation is explicitly allowed.
func (e *Engine) deleteExpiredWindowsLocked(nowMS int64) {
	for key, entry := range e.windows {
		windowMS, ok := e.ruleWindowMS[key.ruleID]
		if !ok {
			e.deleteWindowLocked(key)
			continue
		}
		cutoff := nowMS - windowMS
		latest := entry.times[0]
		for _, ts := range entry.times[1:] {
			if ts > latest {
				latest = ts
			}
		}
		if latest <= cutoff {
			e.deleteWindowLocked(key)
		}
	}
}

// appendWindowTimestamp prunes timestamps at or before cutoff, inserts ts in
// ascending order and keeps at most limit newest timestamps. Storing only the
// newest limit timestamps is sufficient to preserve the exact "count reaches
// Threshold" trigger condition: any older discarded timestamp is no newer
// than every retained one, so it cannot make the retained count cross
// Threshold without the retained list already being full.
//
// The returned retainedBefore is the number of stored timestamps still inside
// the window before ts was appended.
func appendWindowTimestamp(times []int64, ts, cutoff int64, limit int) ([]int64, int) {
	if limit <= 0 {
		limit = 1
	}
	start := sort.Search(len(times), func(i int) bool { return times[i] > cutoff })
	times = times[start:]
	retainedBefore := len(times)
	pos := sort.Search(len(times), func(i int) bool { return times[i] >= ts })
	times = append(times, 0)
	copy(times[pos+1:], times[pos:])
	times[pos] = ts
	if len(times) > limit {
		copy(times, times[len(times)-limit:])
		times = times[:limit]
	}
	return times, retainedBefore
}

// enforceWindowCapLocked trims windows after a new key exceeds MaxWindows.
// Expired windows are removed first; if the map is still over the cap, the
// oldest live keys are evicted in a deterministic batch down to a low
// watermark so subsequent inserts do not rescan on every event.
func (e *Engine) enforceWindowCapLocked(nowMS int64) {
	if len(e.windows) <= e.maxWindows {
		return
	}
	e.deleteExpiredWindowsLocked(nowMS)
	if len(e.windows) <= e.maxWindows {
		return
	}
	batch := e.maxWindows / 10
	if batch < 1 {
		batch = 1
	}
	lowWater := e.maxWindows - batch
	e.windowEvictionRounds++
	for len(e.windows) > lowWater && len(e.windowHeap) > 0 {
		entry := heap.Pop(&e.windowHeap).(*windowEntry)
		delete(e.windows, entry.key)
	}
}

// Process evaluates one parsed log line against the active rule snapshot.
//
// For each enabled rule matching the parser and all conditions, the event is
// counted in a window_seconds sliding window keyed by (rule_id, src_ip). An
// event that falls at or before now-window_seconds is expired and not counted.
// A ban candidate (or a whitelist rejection) is produced exactly when the
// window count reaches rule.Threshold; further events above the threshold do
// not retrigger until the count drops below it and crosses the threshold
// again. Paused rules are skipped entirely.
func (e *Engine) Process(input Input) Result {
	e.mu.Lock()
	defer e.mu.Unlock()

	var result Result
	clockNowMS := e.clock.Now().UnixMilli()
	ts := input.TS
	if ts <= 0 {
		ts = clockNowMS
	}
	nowMS := clockNowMS
	if ts > nowMS {
		nowMS = ts
	}
	rawIP := input.Fields[parser.FieldSrcIP]
	if rawIP == "" {
		return result
	}
	addr, err := protocol.ParseIP(rawIP)
	if err != nil {
		return result
	}
	ip := addr.String()
	evidence := parser.Evidence(ts, input.Line, input.Fields)

	for _, rule := range e.rules {
		if !rule.Enabled || rule.Parser != input.Parser {
			continue
		}
		if e.breaker.IsPaused(rule.ID) {
			continue
		}
		if !MatchRule(rule, input.Parser, input.Fields) {
			continue
		}

		key := windowKey{ruleID: rule.ID, ip: ip}
		cutoff := ts - int64(rule.WindowSeconds)*1000
		entry, exists := e.windows[key]
		var retainedBefore int
		if !exists {
			newEntry := &windowEntry{key: key, lastEventTS: ts, heapIndex: -1}
			newEntry.times, retainedBefore = appendWindowTimestamp(nil, ts, cutoff, rule.Threshold)
			e.windows[key] = newEntry
			heap.Push(&e.windowHeap, newEntry)
			e.enforceWindowCapLocked(nowMS)
			if current, ok := e.windows[key]; !ok || current != newEntry {
				// The new key itself was evicted by the capacity policy; its
				// state is gone, so this event cannot trigger from it.
				continue
			}
			entry = newEntry
		} else {
			entry.times, retainedBefore = appendWindowTimestamp(entry.times, ts, cutoff, rule.Threshold)
			entry.lastEventTS = ts
			heap.Fix(&e.windowHeap, entry.heapIndex)
		}
		// appendWindowTimestamp keeps at most Threshold newest timestamps, so
		// retainedBefore == Threshold-1 is equivalent to the unbounded list
		// reaching exactly Threshold after appending this event.
		if retainedBefore != rule.Threshold-1 {
			continue
		}

		decisionID := e.newID()
		expiresAt := ts + int64(rule.BanSeconds)*1000

		if hit, blocked := e.whitelist.MatchAddr(addr); blocked {
			reason := "whitelist:" + hit.Reason
			event := protocol.Event{
				ID:         e.newID(),
				ServerID:   e.serverID,
				TS:         ts,
				Kind:       protocol.KindBanRejectedWhitelist,
				RuleID:     rule.ID,
				IP:         ip,
				Scope:      rule.Scope,
				Action:     protocol.ActionBan,
				Reason:     reason,
				DecisionID: decisionID,
				Evidence:   []protocol.Evidence{evidence},
			}
			report := protocol.DecisionReport{
				DecisionID: decisionID,
				IP:         ip,
				Action:     protocol.ActionBan,
				State:      protocol.StateRejectedWhitelist,
				Reason:     reason,
				TS:         ts,
			}
			result.Events = append(result.Events, event)
			result.Rejections = append(result.Rejections, Rejection{
				RuleID:      rule.ID,
				RuleVersion: rule.Version,
				IP:          ip,
				Scope:       rule.Scope,
				BanSeconds:  rule.BanSeconds,
				DecisionID:  decisionID,
				TS:          ts,
				Whitelist:   hit,
				Reason:      reason,
				Evidence:    []protocol.Evidence{evidence},
				Report:      report,
			})
			continue
		}

		reason := "rule:" + rule.ID
		candidate := BanCandidate{
			RuleID:      rule.ID,
			RuleVersion: rule.Version,
			IP:          ip,
			Scope:       rule.Scope,
			BanSeconds:  rule.BanSeconds,
			DecisionID:  decisionID,
			TS:          ts,
			ExpiresAt:   expiresAt,
			Reason:      reason,
			Evidence:    []protocol.Evidence{evidence},
		}
		result.Bans = append(result.Bans, candidate)
		result.Events = append(result.Events, protocol.Event{
			ID:         e.newID(),
			ServerID:   e.serverID,
			TS:         ts,
			Kind:       protocol.KindRuleMatch,
			RuleID:     rule.ID,
			IP:         ip,
			Scope:      rule.Scope,
			Action:     protocol.ActionBan,
			Reason:     reason,
			DecisionID: decisionID,
			BanSeconds: rule.BanSeconds,
			ExpiresAt:  expiresAt,
			Evidence:   []protocol.Evidence{evidence},
		})
		if e.breaker.RecordBanAt(rule, ts) {
			result.Events = append(result.Events, protocol.Event{
				ID:       e.newID(),
				ServerID: e.serverID,
				TS:       ts,
				Kind:     protocol.KindCircuitBreaker,
				RuleID:   rule.ID,
				IP:       ip,
				Scope:    rule.Scope,
				Action:   protocol.ActionPause,
				Reason:   ReasonCircuitBreaker,
			})
		}
	}
	return result
}

// MatchRule reports whether rule's parser and all of its conditions match the
// provided parser name and normalized fields. Enabled is not checked so the
// same matcher can be used for dryrun and replays of draft rules.
func MatchRule(rule protocol.Rule, parserName string, fields map[string]string) bool {
	if rule.Parser != parserName || len(rule.Conditions) == 0 {
		return false
	}
	for _, cond := range rule.Conditions {
		if !ConditionMatches(cond, fields) {
			return false
		}
	}
	return true
}

// ConditionMatches evaluates one condition against normalized fields. A
// condition whose field is absent never matches, including for the "ne"
// operator. "in" compares against comma-separated values; "gte" and "lte"
// compare as base-10 integers.
func ConditionMatches(cond protocol.Condition, fields map[string]string) bool {
	value, ok := fields[cond.Field]
	if !ok {
		return false
	}
	switch cond.Operator {
	case protocol.OperatorEq:
		return value == cond.Value
	case protocol.OperatorNe:
		return value != cond.Value
	case protocol.OperatorIn:
		for _, item := range strings.Split(cond.Value, ",") {
			if value == strings.TrimSpace(item) {
				return true
			}
		}
		return false
	case protocol.OperatorGte:
		left, okLeft := parseInteger(value)
		right, okRight := parseInteger(cond.Value)
		return okLeft && okRight && left >= right
	case protocol.OperatorLte:
		left, okLeft := parseInteger(value)
		right, okRight := parseInteger(cond.Value)
		return okLeft && okRight && left <= right
	default:
		return false
	}
}

func parseInteger(s string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

type ReplayOptions struct {
	// MaxLines caps the number of lines scanned; zero means no limit.
	MaxLines int
	// MaxSamples caps the number of evidence samples; zero uses 20.
	MaxSamples int
	// TS is assigned to each evidence sample's timestamp.
	TS int64
}

type ReplayResult struct {
	ScannedLines int
	MatchCount   int
	SampleIPs    []string
	Samples      []protocol.Evidence
}

// ReplayRule parses raw lines with rule.Parser and counts lines matching the
// rule's conditions. It does not touch window, breaker or enforcement state
// and is shared by center-side and agent-side dryruns.
func ReplayRule(rule protocol.Rule, lines []string, opts ReplayOptions) ReplayResult {
	maxSamples := opts.MaxSamples
	if maxSamples <= 0 {
		maxSamples = 20
	}
	res := ReplayResult{
		SampleIPs: make([]string, 0),
		Samples:   make([]protocol.Evidence, 0),
	}
	seenIPs := make(map[string]struct{})
	for _, line := range lines {
		if opts.MaxLines > 0 && res.ScannedLines >= opts.MaxLines {
			break
		}
		res.ScannedLines++
		fields, ok := parser.Parse(rule.Parser, line)
		if !ok {
			continue
		}
		if !MatchRule(rule, rule.Parser, fields) {
			continue
		}
		res.MatchCount++
		if ip := fields[parser.FieldSrcIP]; ip != "" {
			if _, dup := seenIPs[ip]; !dup {
				seenIPs[ip] = struct{}{}
				res.SampleIPs = append(res.SampleIPs, ip)
			}
		}
		if len(res.Samples) < maxSamples {
			res.Samples = append(res.Samples, parser.Evidence(opts.TS, line, fields))
		}
	}
	return res
}

func cloneRules(rules []protocol.Rule) []protocol.Rule {
	out := make([]protocol.Rule, len(rules))
	for i, rule := range rules {
		out[i] = rule
		if rule.Conditions != nil {
			out[i].Conditions = append([]protocol.Condition(nil), rule.Conditions...)
		}
	}
	return out
}
