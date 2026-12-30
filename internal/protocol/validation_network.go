package protocol

import (
	"net/netip"
	"strings"
	"unicode/utf8"
)

// ParseIP parses a strict IPv4 or IPv6 address without a zone and normalizes
// IPv4-mapped IPv6 addresses to IPv4.
func ParseIP(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, validationErrorf("invalid IP address %q", s)
	}
	if addr.Zone() != "" {
		return netip.Addr{}, validationErrorf("IP address %q must not contain a zone", s)
	}
	return addr.Unmap(), nil
}

func ValidateIP(s string) error {
	_, err := ParseIP(s)
	return err
}

// ParseCIDR parses an IPv4 or IPv6 CIDR prefix and returns it masked.
func ParseCIDR(s string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, validationErrorf("invalid CIDR %q", s)
	}
	if prefix.Addr().Zone() != "" {
		return netip.Prefix{}, validationErrorf("CIDR %q must not contain a zone", s)
	}
	return prefix.Masked(), nil
}

func ValidateCIDR(s string) error {
	_, err := ParseCIDR(s)
	return err
}

func ValidateIPOrCIDR(s string) error {
	if strings.Contains(s, "/") {
		return ValidateCIDR(s)
	}
	return ValidateIP(s)
}

func ValidateWhitelistEntry(s string) error {
	return ValidateIPOrCIDR(s)
}

func ValidateWhitelist(entries []string) error {
	for i, entry := range entries {
		if err := ValidateWhitelistEntry(entry); err != nil {
			return validationErrorf("whitelist entry %d: %v", i, err)
		}
	}
	return nil
}

// WhitelistMatch reports whether ip matches any whitelist entry. Entries may be
// single IP addresses or CIDR prefixes. A malformed entry returns an error.
// Loopback protection is not implicit here; use IsProtectedIP for the full
// loopback plus whitelist check.
func WhitelistMatch(ip string, entries []string) (bool, error) {
	addr, err := ParseIP(ip)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if strings.Contains(entry, "/") {
			prefix, err := ParseCIDR(entry)
			if err != nil {
				return false, err
			}
			if prefix.Contains(addr) {
				return true, nil
			}
			continue
		}
		entryAddr, err := ParseIP(entry)
		if err != nil {
			return false, err
		}
		if entryAddr == addr {
			return true, nil
		}
	}
	return false, nil
}

func IsLoopbackIP(ip string) bool {
	addr, err := ParseIP(ip)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func IsProtectedIP(ip string, whitelist []string) (bool, error) {
	addr, err := ParseIP(ip)
	if err != nil {
		return false, err
	}
	if addr.IsLoopback() {
		return true, nil
	}
	return WhitelistMatch(ip, whitelist)
}

// TruncateEvidenceLine truncates line to at most MaxEvidenceLineBytes bytes
// without leaving an invalid UTF-8 sequence.
func TruncateEvidenceLine(line string) string {
	line = strings.ToValidUTF8(line, "\uFFFD")
	if len(line) <= MaxEvidenceLineBytes {
		return line
	}
	b := []byte(line)[:MaxEvidenceLineBytes]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

// TruncateEvidence returns at most MaxEvidenceCount evidence entries with each
// line truncated to MaxEvidenceLineBytes bytes. The input is not modified.
func TruncateEvidence(evidence []Evidence) []Evidence {
	if evidence == nil {
		return nil
	}
	if len(evidence) > MaxEvidenceCount {
		evidence = evidence[:MaxEvidenceCount]
	}
	out := make([]Evidence, len(evidence))
	for i, ev := range evidence {
		out[i] = ev
		out[i].Line = TruncateEvidenceLine(ev.Line)
		if ev.Fields != nil {
			fields := make(map[string]string, len(ev.Fields))
			for k, v := range ev.Fields {
				fields[k] = v
			}
			out[i].Fields = fields
		}
	}
	return out
}
