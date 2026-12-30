package engine

import (
	"net/netip"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// Whitelist match reasons. A WhitelistHit always reports which source
// protected the address; the first matching source in WhitelistSet.MatchAddr
// precedence order wins (loopback, interface, gateway, DNS, global, local).
const (
	WhitelistReasonLoopback       = "loopback"
	WhitelistReasonInterfaceIP    = "interface_ip"
	WhitelistReasonDefaultGateway = "default_gateway"
	WhitelistReasonDNSServer      = "dns_server"
	WhitelistReasonGlobal         = "global_whitelist"
	WhitelistReasonLocal          = "local_whitelist"
)

// WhitelistHit describes which whitelist source protected an IP address.
type WhitelistHit struct {
	Reason string `json:"reason"`
	Entry  string `json:"entry"`
}

// WhitelistConfig lists the sources merged into a WhitelistSet. Loopback
// protection (127.0.0.0/8 and ::1) is always active and does not need to be
// listed. NetInfo may be nil, in which case no local network information is
// merged.
type WhitelistConfig struct {
	GlobalWhitelist []string
	LocalWhitelist  []string
	NetInfo         NetInfo
}

type whitelistEntry struct {
	prefix netip.Prefix
	entry  string
}

// WhitelistSet is an immutable union of loopback, local network information
// (interface IPs, default gateways, DNS servers), the center global whitelist
// and the agent local whitelist. It is safe for concurrent use.
type WhitelistSet struct {
	interfaces []netip.Prefix
	gateways   []netip.Addr
	dns        []netip.Addr
	global     []whitelistEntry
	local      []whitelistEntry
}

// NewWhitelistSet builds the union whitelist from cfg. Malformed whitelist
// entries and malformed NetInfo values are ignored so a single bad entry can
// never disable protection from the remaining sources.
func NewWhitelistSet(cfg WhitelistConfig) *WhitelistSet {
	w := &WhitelistSet{
		global: parseWhitelistEntries(cfg.GlobalWhitelist),
		local:  parseWhitelistEntries(cfg.LocalWhitelist),
	}
	if cfg.NetInfo == nil {
		return w
	}

	seenPrefix := make(map[netip.Prefix]struct{})
	for _, p := range cfg.NetInfo.InterfaceIPs() {
		prefix, ok := normalizePrefix(p)
		if !ok {
			continue
		}
		if _, dup := seenPrefix[prefix]; dup {
			continue
		}
		seenPrefix[prefix] = struct{}{}
		w.interfaces = append(w.interfaces, prefix)
	}

	seenAddr := make(map[netip.Addr]struct{})
	for _, a := range cfg.NetInfo.DefaultGateways() {
		addr, ok := normalizeAddr(a)
		if !ok {
			continue
		}
		if _, dup := seenAddr[addr]; dup {
			continue
		}
		seenAddr[addr] = struct{}{}
		w.gateways = append(w.gateways, addr)
	}

	seenDNS := make(map[netip.Addr]struct{})
	for _, a := range cfg.NetInfo.DNSServers() {
		addr, ok := normalizeAddr(a)
		if !ok {
			continue
		}
		if _, dup := seenDNS[addr]; dup {
			continue
		}
		seenDNS[addr] = struct{}{}
		w.dns = append(w.dns, addr)
	}
	return w
}

// Match reports whether ip is protected by the whitelist and, when it is,
// which source matched. Invalid IP addresses never match.
func (w *WhitelistSet) Match(ip string) (WhitelistHit, bool) {
	addr, err := protocol.ParseIP(ip)
	if err != nil {
		return WhitelistHit{}, false
	}
	return w.MatchAddr(addr)
}

// MatchAddr reports whether addr is protected by the whitelist and which
// source matched. Loopback is always protected, even on a nil *WhitelistSet.
func (w *WhitelistSet) MatchAddr(addr netip.Addr) (WhitelistHit, bool) {
	if !addr.IsValid() {
		return WhitelistHit{}, false
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() {
		entry := "127.0.0.0/8"
		if addr.Is6() {
			entry = "::1/128"
		}
		return WhitelistHit{Reason: WhitelistReasonLoopback, Entry: entry}, true
	}
	if w == nil {
		return WhitelistHit{}, false
	}
	for _, prefix := range w.interfaces {
		if prefix.Contains(addr) {
			return WhitelistHit{Reason: WhitelistReasonInterfaceIP, Entry: prefix.String()}, true
		}
	}
	for _, gateway := range w.gateways {
		if gateway == addr {
			return WhitelistHit{Reason: WhitelistReasonDefaultGateway, Entry: gateway.String()}, true
		}
	}
	for _, server := range w.dns {
		if server == addr {
			return WhitelistHit{Reason: WhitelistReasonDNSServer, Entry: server.String()}, true
		}
	}
	for _, entry := range w.global {
		if entry.prefix.Contains(addr) {
			return WhitelistHit{Reason: WhitelistReasonGlobal, Entry: entry.entry}, true
		}
	}
	for _, entry := range w.local {
		if entry.prefix.Contains(addr) {
			return WhitelistHit{Reason: WhitelistReasonLocal, Entry: entry.entry}, true
		}
	}
	return WhitelistHit{}, false
}

func parseWhitelistEntries(entries []string) []whitelistEntry {
	out := make([]whitelistEntry, 0, len(entries))
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			prefix, err := protocol.ParseCIDR(entry)
			if err != nil {
				continue
			}
			out = append(out, whitelistEntry{prefix: prefix, entry: entry})
			continue
		}
		addr, err := protocol.ParseIP(entry)
		if err != nil {
			continue
		}
		out = append(out, whitelistEntry{
			prefix: netip.PrefixFrom(addr, addr.BitLen()),
			entry:  entry,
		})
	}
	return out
}

func normalizePrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	original := p.Addr()
	addr := original.Unmap().WithZone("")
	if !addr.IsValid() {
		return netip.Prefix{}, false
	}
	bits := p.Bits()
	if original.Is4In6() && bits >= 96 {
		bits -= 96
	}
	if bits < 0 || bits > addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

func normalizeAddr(addr netip.Addr) (netip.Addr, bool) {
	if !addr.IsValid() {
		return netip.Addr{}, false
	}
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() || addr.IsUnspecified() {
		return netip.Addr{}, false
	}
	return addr, true
}
