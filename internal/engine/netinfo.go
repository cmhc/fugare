package engine

import (
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
)

// Default paths read by SystemNetInfo.
const (
	DefaultProcRoutePath     = "/proc/net/route"
	DefaultProcIPv6RoutePath = "/proc/net/ipv6_route"
	DefaultResolvConfPath    = "/etc/resolv.conf"
)

// NetInfo supplies the local network addresses that must never be banned.
// Implementations may read the live system or return fixed test data.
type NetInfo interface {
	// InterfaceIPs returns the local interface addresses. Values are matched
	// as CIDR prefixes; the default SystemNetInfo returns single-address
	// prefixes (/32 or /128) so only the host's own addresses are protected.
	InterfaceIPs() []netip.Prefix
	DefaultGateways() []netip.Addr
	DNSServers() []netip.Addr
}

// StaticNetInfo is an injectable NetInfo backed by fixed data, for tests and
// replays.
type StaticNetInfo struct {
	Prefixes []netip.Prefix
	Gateways []netip.Addr
	DNS      []netip.Addr
}

func (s StaticNetInfo) InterfaceIPs() []netip.Prefix {
	return append([]netip.Prefix(nil), s.Prefixes...)
}

func (s StaticNetInfo) DefaultGateways() []netip.Addr {
	return append([]netip.Addr(nil), s.Gateways...)
}

func (s StaticNetInfo) DNSServers() []netip.Addr {
	return append([]netip.Addr(nil), s.DNS...)
}

// SystemNetInfo is the default NetInfo implementation. Enumeration functions
// and file paths are injectable. Read failures return an empty set for the
// affected source and record a warning instead of failing or panicking.
type SystemNetInfo struct {
	RoutePath      string
	IPv6RoutePath  string
	ResolvConfPath string

	// Interfaces defaults to net.Interfaces.
	Interfaces func() ([]net.Interface, error)
	// InterfaceAddrs defaults to iface.Addrs.
	InterfaceAddrs func(iface net.Interface) ([]net.Addr, error)
	// Warnf receives formatted warnings. When nil, warnings are logged with
	// log.Printf and retained for Warnings.
	Warnf func(format string, args ...any)

	mu       sync.Mutex
	warnings []string
}

// NewSystemNetInfo returns a SystemNetInfo configured with the default
// Linux proc/resolv.conf paths and net package enumeration functions.
func NewSystemNetInfo() *SystemNetInfo {
	return &SystemNetInfo{}
}

// Warnings returns a copy of all warnings recorded so far.
func (s *SystemNetInfo) Warnings() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.warnings...)
}

func (s *SystemNetInfo) warnf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	s.mu.Lock()
	s.warnings = append(s.warnings, msg)
	s.mu.Unlock()
	if s.Warnf != nil {
		s.Warnf("%s", msg)
		return
	}
	log.Printf("engine/netinfo: %s", msg)
}

// InterfaceIPs implements NetInfo using the injectable interface enumeration
// functions and returns one host prefix (/32 or /128) per interface address.
func (s *SystemNetInfo) InterfaceIPs() []netip.Prefix {
	list := s.Interfaces
	if list == nil {
		list = net.Interfaces
	}
	addrsFn := s.InterfaceAddrs
	if addrsFn == nil {
		addrsFn = func(iface net.Interface) ([]net.Addr, error) {
			return iface.Addrs()
		}
	}

	ifaces, err := list()
	if err != nil {
		s.warnf("list interfaces: %v", err)
		return nil
	}
	var out []netip.Prefix
	seen := make(map[netip.Prefix]struct{})
	for _, iface := range ifaces {
		addrs, err := addrsFn(iface)
		if err != nil {
			s.warnf("interface %s addresses: %v", iface.Name, err)
			continue
		}
		for _, raw := range addrs {
			addr, ok := netAddrToAddr(raw)
			if !ok {
				continue
			}
			prefix := netip.PrefixFrom(addr, addr.BitLen())
			if _, dup := seen[prefix]; dup {
				continue
			}
			seen[prefix] = struct{}{}
			out = append(out, prefix)
		}
	}
	return out
}

// DefaultGateways implements NetInfo by parsing /proc/net/route and
// /proc/net/ipv6_route (or the configured paths).
func (s *SystemNetInfo) DefaultGateways() []netip.Addr {
	routePath := s.RoutePath
	if routePath == "" {
		routePath = DefaultProcRoutePath
	}
	ipv6Path := s.IPv6RoutePath
	if ipv6Path == "" {
		ipv6Path = DefaultProcIPv6RoutePath
	}

	var out []netip.Addr
	seen := make(map[netip.Addr]struct{})
	appendAddrs := func(addrs []netip.Addr) {
		for _, addr := range addrs {
			if !addr.IsValid() || addr.IsUnspecified() {
				continue
			}
			addr = addr.Unmap()
			if _, dup := seen[addr]; dup {
				continue
			}
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}

	if data, err := os.ReadFile(routePath); err != nil {
		s.warnf("read %s: %v", routePath, err)
	} else {
		addrs, warns := parseProcRouteIPv4(data)
		for _, w := range warns {
			s.warnf("%s: %s", routePath, w)
		}
		appendAddrs(addrs)
	}

	if data, err := os.ReadFile(ipv6Path); err != nil {
		s.warnf("read %s: %v", ipv6Path, err)
	} else {
		addrs, warns := parseProcIPv6Route(data)
		for _, w := range warns {
			s.warnf("%s: %s", ipv6Path, w)
		}
		appendAddrs(addrs)
	}
	return out
}

// DNSServers implements NetInfo by parsing nameserver lines from
// /etc/resolv.conf (or the configured path).
func (s *SystemNetInfo) DNSServers() []netip.Addr {
	resolvPath := s.ResolvConfPath
	if resolvPath == "" {
		resolvPath = DefaultResolvConfPath
	}
	data, err := os.ReadFile(resolvPath)
	if err != nil {
		s.warnf("read %s: %v", resolvPath, err)
		return nil
	}
	addrs, warns := parseResolvConf(data)
	for _, w := range warns {
		s.warnf("%s: %s", resolvPath, w)
	}
	return addrs
}

// parseProcRouteIPv4 parses the IPv4 routing table exported at
// /proc/net/route. Default routes have destination 0.0.0.0, mask 0.0.0.0 and
// the RTF_UP flag set. The gateway field is a 32-bit value in host byte order
// (little-endian on the supported amd64/arm64 Linux targets) printed as hex.
func parseProcRouteIPv4(data []byte) ([]netip.Addr, []string) {
	var out []netip.Addr
	var warns []string
	seen := make(map[netip.Addr]struct{})
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Iface") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			warns = append(warns, fmt.Sprintf("malformed route line %d", i+1))
			continue
		}
		destination, gateway, flags, mask := fields[1], fields[2], fields[3], fields[7]
		if destination != "00000000" || mask != "00000000" {
			continue
		}
		flagVal, err := strconv.ParseUint(flags, 16, 32)
		if err != nil {
			warns = append(warns, fmt.Sprintf("route line %d: invalid flags %q", i+1, flags))
			continue
		}
		if flagVal&0x1 == 0 { // RTF_UP
			continue
		}
		value, err := strconv.ParseUint(gateway, 16, 32)
		if err != nil {
			warns = append(warns, fmt.Sprintf("route line %d: invalid gateway %q", i+1, gateway))
			continue
		}
		addr := netip.AddrFrom4([4]byte{
			byte(value),
			byte(value >> 8),
			byte(value >> 16),
			byte(value >> 24),
		})
		if addr.IsUnspecified() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out, warns
}

// parseProcIPv6Route parses /proc/net/ipv6_route. Default routes have an
// all-zero destination with prefix length 0; the next-hop gateway is a
// 128-bit address encoded as 32 hex characters in network byte order.
func parseProcIPv6Route(data []byte) ([]netip.Addr, []string) {
	var out []netip.Addr
	var warns []string
	seen := make(map[netip.Addr]struct{})
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			warns = append(warns, fmt.Sprintf("malformed IPv6 route line %d", i+1))
			continue
		}
		destination, prefixLen, gateway := fields[0], fields[1], fields[4]
		bits, err := strconv.ParseUint(prefixLen, 16, 8)
		if err != nil {
			warns = append(warns, fmt.Sprintf("IPv6 route line %d: invalid prefix length %q", i+1, prefixLen))
			continue
		}
		if !isAllZeroHex(destination) || bits != 0 {
			continue
		}
		addr, ok := parseIPv6Hex(gateway)
		if !ok {
			warns = append(warns, fmt.Sprintf("IPv6 route line %d: invalid gateway %q", i+1, gateway))
			continue
		}
		if addr.IsUnspecified() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out, warns
}

func parseResolvConf(data []byte) ([]netip.Addr, []string) {
	var out []netip.Addr
	var warns []string
	seen := make(map[netip.Addr]struct{})
	for i, raw := range strings.Split(string(data), "\n") {
		line := raw
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			warns = append(warns, fmt.Sprintf("line %d: invalid nameserver %q", i+1, fields[1]))
			continue
		}
		addr = addr.WithZone("").Unmap()
		if addr.IsUnspecified() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out, warns
}

func isAllZeroHex(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func parseIPv6Hex(s string) (netip.Addr, bool) {
	if len(s) != 32 {
		return netip.Addr{}, false
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 16 {
		return netip.Addr{}, false
	}
	var b [16]byte
	copy(b[:], raw)
	return netip.AddrFrom16(b).Unmap(), true
}

func netAddrToAddr(addr net.Addr) (netip.Addr, bool) {
	switch v := addr.(type) {
	case *net.IPNet:
		if v == nil {
			return netip.Addr{}, false
		}
		return ipToAddr(v.IP)
	case *net.IPAddr:
		if v == nil {
			return netip.Addr{}, false
		}
		return ipToAddr(v.IP)
	default:
		if addr == nil {
			return netip.Addr{}, false
		}
		parsed, err := netip.ParseAddr(addr.String())
		if err != nil {
			return netip.Addr{}, false
		}
		parsed = parsed.Unmap().WithZone("")
		if !parsed.IsValid() {
			return netip.Addr{}, false
		}
		return parsed, true
	}
}

func ipToAddr(ip net.IP) (netip.Addr, bool) {
	if v4 := ip.To4(); v4 != nil {
		var b [4]byte
		copy(b[:], v4)
		return netip.AddrFrom4(b), true
	}
	if len(ip) == net.IPv6len {
		if v6 := ip.To16(); v6 != nil {
			var b [16]byte
			copy(b[:], v6)
			return netip.AddrFrom16(b).Unmap(), true
		}
	}
	return netip.Addr{}, false
}
