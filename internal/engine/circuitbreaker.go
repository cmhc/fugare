package engine

import (
	"sort"
	"sync"

	"github.com/fugare/fugare/internal/protocol"
)

// CircuitBreakerWindowSeconds is the fixed sliding window used to count bans
// per rule.
const CircuitBreakerWindowSeconds = 60

// PausedRule is the persisted pause state of one rule. It is cleared when the
// rule produces a new version (or is removed from the policy).
type PausedRule struct {
	RuleID   string `json:"rule_id"`
	Version  int    `json:"version"`
	PausedAt int64  `json:"paused_at"`
}

// CircuitBreaker pauses a rule when more than max_bans_per_minute bans were
// recorded for it within the trailing 60 second window. Time comes from the
// injected Clock. It is safe for concurrent use.
type CircuitBreaker struct {
	clock    Clock
	windowMS int64

	mu       sync.Mutex
	bans     map[string][]int64
	paused   map[string]PausedRule
	versions map[string]int
}

// NewCircuitBreaker creates a breaker using clock (SystemClock when nil).
func NewCircuitBreaker(clock Clock) *CircuitBreaker {
	if clock == nil {
		clock = SystemClock{}
	}
	return &CircuitBreaker{
		clock:    clock,
		windowMS: CircuitBreakerWindowSeconds * 1000,
		bans:     make(map[string][]int64),
		paused:   make(map[string]PausedRule),
		versions: make(map[string]int),
	}
}

func (cb *CircuitBreaker) nowMS() int64 {
	if cb.clock == nil {
		return SystemClock{}.Now().UnixMilli()
	}
	return cb.clock.Now().UnixMilli()
}

func (cb *CircuitBreaker) window() int64 {
	if cb.windowMS > 0 {
		return cb.windowMS
	}
	return CircuitBreakerWindowSeconds * 1000
}

// RecordBan records one applied ban for rule at the current clock time and
// reports whether the rule just tripped the breaker. A rule that is already
// paused does not record further bans and never trips twice.
func (cb *CircuitBreaker) RecordBan(rule protocol.Rule) bool {
	return cb.RecordBanAt(rule, cb.nowMS())
}

// RecordBanAt is RecordBan with an explicit ban timestamp in Unix
// milliseconds. A ban trips the breaker when the number of bans for the rule
// in the trailing 60 seconds is strictly greater than max_bans_per_minute.
func (cb *CircuitBreaker) RecordBanAt(rule protocol.Rule, ts int64) bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.paused == nil {
		cb.paused = make(map[string]PausedRule)
	}
	if cb.bans == nil {
		cb.bans = make(map[string][]int64)
	}
	if cb.versions == nil {
		cb.versions = make(map[string]int)
	}
	if _, alreadyPaused := cb.paused[rule.ID]; alreadyPaused {
		return false
	}
	cb.versions[rule.ID] = rule.Version
	cutoff := ts - cb.window()
	times := append(pruneTimestamps(cb.bans[rule.ID], cutoff), ts)
	cb.bans[rule.ID] = times
	if len(times) > rule.MaxBansPerMinute {
		cb.paused[rule.ID] = PausedRule{
			RuleID:   rule.ID,
			Version:  rule.Version,
			PausedAt: ts,
		}
		return true
	}
	return false
}

func (cb *CircuitBreaker) IsPaused(ruleID string) bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	_, ok := cb.paused[ruleID]
	return ok
}

// PausedRules returns the sorted IDs of all paused rules.
func (cb *CircuitBreaker) PausedRules() []string {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	ids := make([]string, 0, len(cb.paused))
	for id := range cb.paused {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Paused returns a sorted copy of the paused rule records, suitable for
// persistence.
func (cb *CircuitBreaker) Paused() []PausedRule {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	out := make([]PausedRule, 0, len(cb.paused))
	for _, p := range cb.paused {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RuleID < out[j].RuleID })
	return out
}

// Restore replaces the paused rule set from persisted state. The rule version
// stored with each paused rule is used by SyncRules to decide whether the
// pause still applies.
func (cb *CircuitBreaker) Restore(paused []PausedRule) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.paused = make(map[string]PausedRule, len(paused))
	if cb.versions == nil {
		cb.versions = make(map[string]int)
	}
	for _, p := range paused {
		if p.RuleID == "" {
			continue
		}
		cb.paused[p.RuleID] = p
		cb.versions[p.RuleID] = p.Version
	}
	cb.bans = make(map[string][]int64)
}

// Reset clears the pause state and ban history of one rule.
func (cb *CircuitBreaker) Reset(ruleID string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	delete(cb.paused, ruleID)
	delete(cb.bans, ruleID)
}

// SyncRules reconciles breaker state with the authoritative rule set. A paused
// rule is unpaused when its version differs from the paused version or when
// the rule is no longer present. Ban history is cleared for every rule whose
// version changed. The sorted IDs of rules whose pause was cleared are
// returned.
func (cb *CircuitBreaker) SyncRules(rules []protocol.Rule) []string {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.paused == nil {
		cb.paused = make(map[string]PausedRule)
	}
	if cb.bans == nil {
		cb.bans = make(map[string][]int64)
	}
	if cb.versions == nil {
		cb.versions = make(map[string]int)
	}

	byID := make(map[string]protocol.Rule, len(rules))
	for _, r := range rules {
		byID[r.ID] = r
	}

	cleared := make(map[string]struct{})
	for id, p := range cb.paused {
		r, ok := byID[id]
		if !ok || r.Version != p.Version {
			delete(cb.paused, id)
			delete(cb.bans, id)
			cleared[id] = struct{}{}
		}
	}

	for id, oldVersion := range cb.versions {
		r, ok := byID[id]
		if !ok {
			delete(cb.versions, id)
			delete(cb.bans, id)
			continue
		}
		if r.Version != oldVersion {
			delete(cb.bans, id)
		}
	}
	for _, r := range rules {
		cb.versions[r.ID] = r.Version
	}

	reset := make([]string, 0, len(cleared))
	for id := range cleared {
		reset = append(reset, id)
	}
	sort.Strings(reset)
	return reset
}

func pruneTimestamps(timestamps []int64, cutoff int64) []int64 {
	kept := timestamps[:0]
	for _, ts := range timestamps {
		if ts > cutoff {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}
