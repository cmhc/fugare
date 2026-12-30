//go:build linux

package enforcer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// nftablesEnforcer implements the Enforcer interface through the kernel
// nftables netlink API. It manages only the independent table inet fugare.
type nftablesEnforcer struct {
	mu      sync.Mutex
	conn    *nftables.Conn
	table   *nftables.Table
	v4      *nftables.Set
	v6      *nftables.Set
	ensured bool
	closed  bool
}

var (
	_ Enforcer = (*nftablesEnforcer)(nil)
	_ Deleter  = (*nftablesEnforcer)(nil)
)

func newNftables(cfg config) (Enforcer, error) {
	_ = cfg
	conn, err := nftables.New(nftables.AsLasting())
	if err != nil {
		return nil, fmt.Errorf("enforcer: open nftables netlink: %w", err)
	}
	return &nftablesEnforcer{
		conn:  conn,
		table: &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName},
	}, nil
}

func (e *nftablesEnforcer) Mode() string { return protocol.EnforcerNftables }

func newBlockedSet(table *nftables.Table, name string, v6 bool) *nftables.Set {
	keyType := nftables.TypeIPAddr
	if v6 {
		keyType = nftables.TypeIP6Addr
	}
	return &nftables.Set{
		Table:      table,
		Name:       name,
		KeyType:    keyType,
		HasTimeout: true,
	}
}

func (e *nftablesEnforcer) addChain(name string, hook *nftables.ChainHook) *nftables.Chain {
	policy := nftables.ChainPolicyAccept
	return e.conn.AddChain(&nftables.Chain{
		Name:     name,
		Table:    e.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  hook,
		Priority: nftables.ChainPriorityRef(ChainPriority),
		Policy:   &policy,
	})
}

func (e *nftablesEnforcer) addDropRule(chain *nftables.Chain, set *nftables.Set, v6 bool) {
	proto := byte(unix.NFPROTO_IPV4)
	offset := uint32(12)
	length := uint32(4)
	if v6 {
		proto = byte(unix.NFPROTO_IPV6)
		offset = 8
		length = 16
	}
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: chain,
		Exprs: []expr.Any{
			// The meta nfproto guard mirrors the implicit check nft adds for
			// "ip saddr" / "ip6 saddr" in an inet table, so an IPv6 packet can
			// never match the IPv4 set (and vice versa).
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseNetworkHeader,
				Offset:       offset,
				Len:          length,
			},
			&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})
}

// Ensure creates table inet fugare, the two timeout-only single-IP sets, the
// input and forward base chains at priority -10, and the four drop rules. When
// the table already exists it reconciles only missing objects and preserves
// existing elements and all other tables; a legacy interval+timeout table is
// rebuilt to avoid corrupted interval ranges.
func (e *nftablesEnforcer) Ensure(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	return e.ensureLocked(ctx)
}

func (e *nftablesEnforcer) ensureLocked(ctx context.Context) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	tables, err := e.conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("enforcer: list nftables tables: %w", err)
	}
	exists := false
	for _, t := range tables {
		if t.Name == TableName {
			exists = true
			break
		}
	}
	if !exists {
		if err := e.createFreshLocked(); err != nil {
			return err
		}
		e.ensured = true
		return nil
	}

	e.table = &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
	sets, err := e.conn.GetSets(e.table)
	if err != nil {
		return fmt.Errorf("enforcer: list sets in table inet %s: %w", TableName, err)
	}
	haveSet := make(map[string]bool, len(sets))
	legacyInterval := false
	e.v4, e.v6 = nil, nil
	for _, set := range sets {
		haveSet[set.Name] = true
		switch set.Name {
		case SetBlockedV4:
			e.v4 = set
			if set.Interval || !set.HasTimeout {
				legacyInterval = true
			}
		case SetBlockedV6:
			e.v6 = set
			if set.Interval || !set.HasTimeout {
				legacyInterval = true
			}
		}
	}
	if legacyInterval {
		// Old versions used interval+timeout sets, whose boundary elements can
		// be corrupted over time and merge unrelated addresses into giant
		// block ranges. Delete only our own table and recreate it with
		// timeout-only single-IP sets; the runtime re-applies active
		// decisions after startup.
		e.conn.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: TableName})
		if err := e.conn.Flush(); err != nil {
			return fmt.Errorf("enforcer: delete legacy table inet %s: %w", TableName, err)
		}
		if err := e.createFreshLocked(); err != nil {
			return err
		}
		e.ensured = true
		return nil
	}
	pending := false
	if e.v4 == nil {
		e.v4 = newBlockedSet(e.table, SetBlockedV4, false)
		if err := e.conn.AddSet(e.v4, nil); err != nil {
			return fmt.Errorf("enforcer: add set %s: %w", SetBlockedV4, err)
		}
		pending = true
	}
	if e.v6 == nil {
		e.v6 = newBlockedSet(e.table, SetBlockedV6, true)
		if err := e.conn.AddSet(e.v6, nil); err != nil {
			return fmt.Errorf("enforcer: add set %s: %w", SetBlockedV6, err)
		}
		pending = true
	}

	chains, err := e.conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("enforcer: list nftables chains: %w", err)
	}
	chainByName := make(map[string]*nftables.Chain)
	for _, chain := range chains {
		if chain.Table != nil && chain.Table.Name == TableName {
			chainByName[chain.Name] = chain
		}
	}
	ensureChain := func(name string, hook *nftables.ChainHook) *nftables.Chain {
		if chain := chainByName[name]; chain != nil {
			return chain
		}
		chain := e.addChain(name, hook)
		chainByName[name] = chain
		pending = true
		return chain
	}
	input := ensureChain(ChainInput, nftables.ChainHookInput)
	forward := ensureChain(ChainForward, nftables.ChainHookForward)
	if pending {
		if err := e.conn.Flush(); err != nil {
			return fmt.Errorf("enforcer: reconcile table inet %s: %w", TableName, err)
		}
	}

	chainTargets := []struct {
		name  string
		chain *nftables.Chain
	}{
		{ChainInput, input},
		{ChainForward, forward},
	}
	ruleTargets := []struct {
		set *nftables.Set
		v6  bool
	}{
		{e.v4, false},
		{e.v6, true},
	}
	for _, chainTarget := range chainTargets {
		rules, err := e.conn.GetRules(e.table, &nftables.Chain{Name: chainTarget.name, Table: e.table})
		if err != nil {
			return fmt.Errorf("enforcer: list rules in chain %s: %w", chainTarget.name, err)
		}
		for _, ruleTarget := range ruleTargets {
			if hasDropRule(rules, ruleTarget.set.Name) {
				continue
			}
			e.addDropRule(chainTarget.chain, ruleTarget.set, ruleTarget.v6)
			if err := e.conn.Flush(); err != nil {
				return fmt.Errorf("enforcer: add drop rule to chain %s: %w", chainTarget.name, err)
			}
		}
	}
	e.ensured = true
	return nil
}

func (e *nftablesEnforcer) createFreshLocked() error {
	e.table = e.conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: TableName})
	setV4 := newBlockedSet(e.table, SetBlockedV4, false)
	setV6 := newBlockedSet(e.table, SetBlockedV6, true)
	if err := e.conn.AddSet(setV4, nil); err != nil {
		return fmt.Errorf("enforcer: add set %s: %w", SetBlockedV4, err)
	}
	if err := e.conn.AddSet(setV6, nil); err != nil {
		return fmt.Errorf("enforcer: add set %s: %w", SetBlockedV6, err)
	}
	input := e.addChain(ChainInput, nftables.ChainHookInput)
	forward := e.addChain(ChainForward, nftables.ChainHookForward)
	e.addDropRule(input, setV4, false)
	e.addDropRule(input, setV6, true)
	e.addDropRule(forward, setV4, false)
	e.addDropRule(forward, setV6, true)
	if err := e.conn.Flush(); err != nil {
		return fmt.Errorf("enforcer: create table inet %s: %w", TableName, err)
	}
	e.v4, e.v6 = setV4, setV6
	return nil
}

func hasDropRule(rules []*nftables.Rule, setName string) bool {
	for _, rule := range rules {
		lookup := false
		drop := false
		for _, ex := range rule.Exprs {
			switch v := ex.(type) {
			case *expr.Lookup:
				if v.SetName == setName {
					lookup = true
				}
			case *expr.Verdict:
				if v.Kind == expr.VerdictDrop {
					drop = true
				}
			}
		}
		if lookup && drop {
			return true
		}
	}
	return false
}

// Ban adds ip to blocked_v4/blocked_v6 as a single-IP timeout element.
// Refreshing an existing ban deletes and re-adds the element with the new
// timeout.
func (e *nftablesEnforcer) Ban(ctx context.Context, ip string, timeout time.Duration) error {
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
	if timeout < time.Millisecond {
		timeout = time.Millisecond
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if !e.ensured {
		if err := e.ensureLocked(ctx); err != nil {
			return err
		}
	}
	set := e.v4
	if !addr.Is4() {
		set = e.v6
	}
	if set == nil {
		return errors.New("enforcer: blocked set is not initialized")
	}
	addElements := []nftables.SetElement{{Key: ipKeyBytes(addr), Timeout: timeout}}
	delElements := []nftables.SetElement{{Key: ipKeyBytes(addr)}}
	if err := e.conn.SetAddElements(set, addElements); err != nil {
		return fmt.Errorf("enforcer: ban %s: %w", addr, err)
	}
	if err := e.conn.Flush(); err == nil {
		return nil
	}
	// Refresh an existing element: delete it, then add it again with the new
	// timeout.
	_ = e.deleteElementsLocked(set, delElements)
	if aerr := e.conn.SetAddElements(set, addElements); aerr != nil {
		return fmt.Errorf("enforcer: ban %s: %w", addr, aerr)
	}
	if ferr := e.conn.Flush(); ferr != nil {
		return fmt.Errorf("enforcer: ban %s: %w", addr, ferr)
	}
	return nil
}

// deleteElementsLocked deletes elements as one batch and falls back to
// per-element deletes so partially present elements are still cleaned up.
// It returns nil only when every requested element was deleted.
func (e *nftablesEnforcer) deleteElementsLocked(set *nftables.Set, elements []nftables.SetElement) error {
	if len(elements) == 0 {
		return nil
	}
	var firstErr error
	if err := e.conn.SetDeleteElements(set, elements); err != nil {
		firstErr = err
	} else if err := e.conn.Flush(); err != nil {
		firstErr = err
	} else {
		return nil
	}
	lastErr := firstErr
	allDeleted := true
	for _, element := range elements {
		if err := e.conn.SetDeleteElements(set, []nftables.SetElement{element}); err != nil {
			lastErr = err
			allDeleted = false
			continue
		}
		if err := e.conn.Flush(); err != nil {
			lastErr = err
			allDeleted = false
		}
	}
	if allDeleted {
		return nil
	}
	return lastErr
}

// Unban removes ip from the matching set; missing elements are treated as an
// already-completed unban.
func (e *nftablesEnforcer) Unban(ctx context.Context, ip string) error {
	addr, err := normalizeIP(ip)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if !e.ensured {
		if err := e.ensureLocked(ctx); err != nil {
			return err
		}
	}
	set := e.v4
	if !addr.Is4() {
		set = e.v6
	}
	if set == nil {
		return errors.New("enforcer: blocked set is not initialized")
	}
	delElements := []nftables.SetElement{{Key: ipKeyBytes(addr)}}
	delErr := e.deleteElementsLocked(set, delElements)
	if delErr == nil {
		return nil
	}
	ips, lerr := e.listLocked()
	if lerr == nil {
		found := false
		for _, candidate := range ips {
			if candidate == addr.String() {
				found = true
				break
			}
		}
		if !found {
			return nil
		}
	}
	return fmt.Errorf("enforcer: unban %s: %w", addr, delErr)
}

// List returns the sorted canonical IPs currently present in blocked_v4 and
// blocked_v6.
func (e *nftablesEnforcer) List(ctx context.Context) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	return e.listLocked()
}

func (e *nftablesEnforcer) listLocked() ([]string, error) {
	tables, err := e.conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("enforcer: list nftables tables: %w", err)
	}
	exists := false
	for _, t := range tables {
		if t.Name == TableName {
			exists = true
			break
		}
	}
	if !exists {
		return []string{}, nil
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
	sets, err := e.conn.GetSets(table)
	if err != nil {
		return nil, fmt.Errorf("enforcer: list sets in table inet %s: %w", TableName, err)
	}
	found := make(map[string]struct{})
	for _, set := range sets {
		if set.Name != SetBlockedV4 && set.Name != SetBlockedV6 {
			continue
		}
		set.Table = table
		elements, err := e.conn.GetSetElements(set)
		if err != nil {
			return nil, fmt.Errorf("enforcer: list elements of set %s: %w", set.Name, err)
		}
		for _, element := range elements {
			if element.IntervalEnd || len(element.Key) == 0 {
				continue
			}
			// Skip an element that has expired but has not been garbage
			// collected yet.
			if element.Timeout > 0 && element.Expires == 0 {
				continue
			}
			var addr netip.Addr
			switch {
			case set.Name == SetBlockedV4 && len(element.Key) == 4:
				var b [4]byte
				copy(b[:], element.Key)
				addr = netip.AddrFrom4(b)
			case set.Name == SetBlockedV6 && len(element.Key) == 16:
				var b [16]byte
				copy(b[:], element.Key)
				addr = netip.AddrFrom16(b).Unmap()
			default:
				continue
			}
			found[addr.String()] = struct{}{}
		}
	}
	out := make([]string, 0, len(found))
	for ip := range found {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out, nil
}

// Delete removes only table inet fugare. Missing tables are a no-op.
func (e *nftablesEnforcer) Delete(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	tables, err := e.conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("enforcer: list nftables tables: %w", err)
	}
	exists := false
	for _, t := range tables {
		if t.Name == TableName {
			exists = true
			break
		}
	}
	if !exists {
		e.ensured = false
		return nil
	}
	e.conn.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: TableName})
	if err := e.conn.Flush(); err != nil {
		return fmt.Errorf("enforcer: delete table inet %s: %w", TableName, err)
	}
	e.v4, e.v6 = nil, nil
	e.ensured = false
	return nil
}

// Close releases the lasting netlink connection. It is idempotent.
func (e *nftablesEnforcer) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.conn != nil {
		return e.conn.CloseLasting()
	}
	return nil
}
