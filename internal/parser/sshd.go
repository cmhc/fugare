package parser

import (
	"strconv"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// sshdParser parses OpenSSH authentication log lines.
//
// Supported message shapes (optionally prefixed by a BSD syslog or RFC3339
// timestamp, host name and sshd[pid]: / sshd-session[pid]: tag):
//
//	Accepted <method> for <user> from <ip> port <port> [ssh2[: <keytype> <fingerprint>]]
//	Failed <method> for [invalid user ]<user> from <ip> port <port> [ssh2[: <keytype> <fingerprint>]]
//	Invalid user <user> from <ip> port <port> [[preauth]]
//
// The source address is always taken from the right-most structured
// " from <ip> port <port>" anchor of the message, and only when that anchor is
// followed by an allowed, anchor-free suffix. Text inside the user name (for
// example a forged "from x port y" fragment or prompt-injection prose) is
// therefore captured as the "user" field only and can never change "src_ip".
// User names containing control characters cause the whole line to be
// rejected.
type sshdParser struct{}

func (sshdParser) Name() string { return protocol.ParserSSHD }

func (sshdParser) Parse(line string) (Fields, bool) {
	cleaned, ok := prepareLine(line)
	if !ok {
		return nil, false
	}
	msg, ok := sshdMessage(cleaned)
	if !ok {
		return nil, false
	}

	var result, segment string
	switch {
	case strings.HasPrefix(msg, "Accepted "):
		result = ResultSuccess
		segment, ok = sshdMethodSegment(msg[len("Accepted "):])
		if !ok {
			return nil, false
		}
	case strings.HasPrefix(msg, "Failed "):
		result = ResultFailed
		segment, ok = sshdMethodSegment(msg[len("Failed "):])
		if !ok {
			return nil, false
		}
		if strings.HasPrefix(segment, "invalid user ") {
			result = ResultInvalidUser
			segment = segment[len("invalid user "):]
		}
	case strings.HasPrefix(msg, "Invalid user "):
		result = ResultInvalidUser
		segment = msg[len("Invalid user "):]
	default:
		return nil, false
	}

	// For Accepted/Failed the message carries an authentication method after
	// the keyword; Invalid user does not use the ssh2 suffix.
	allowSSH2 := result != ResultInvalidUser || strings.HasPrefix(msg, "Failed ")
	idx, ip, port, ok := splitSSHDAnchor(segment, allowSSH2)
	if !ok {
		return nil, false
	}
	user := strings.TrimSpace(segment[:idx])
	if user == "" {
		return nil, false
	}

	return Fields{
		FieldSrcIP:  ip,
		FieldUser:   truncateField(user),
		FieldPort:   port,
		FieldResult: result,
	}, true
}

// sshdMessage strips an optional syslog/journald prefix and returns the sshd
// message body. It accepts either a bare message starting with a known sshd
// keyword, a leading program tag such as "sshd[123]: ...", or a BSD/RFC3339
// timestamp + host + program tag prefix.
func sshdMessage(line string) (string, bool) {
	if isSSHDMessageStart(line) {
		return line, true
	}
	pos := 0
	for tokIndex := 0; tokIndex <= 4; tokIndex++ {
		tok, next, ok := nextToken(line, pos)
		if !ok {
			return "", false
		}
		if isSSHDTag(tok) {
			if next >= len(line) || line[next] != ' ' {
				return "", false
			}
			msg := line[next+1:]
			if msg == "" {
				return "", false
			}
			return msg, true
		}
		pos = next
	}
	return "", false
}

func isSSHDMessageStart(line string) bool {
	return strings.HasPrefix(line, "Accepted ") ||
		strings.HasPrefix(line, "Failed ") ||
		strings.HasPrefix(line, "Invalid user ")
}

// isSSHDTag reports whether tok is an sshd program tag ending in a colon, such
// as "sshd[1234]:", "sshd:", "sshd-session[99]:" or "sshd-session:".
func isSSHDTag(tok string) bool {
	if !strings.HasSuffix(tok, ":") {
		return false
	}
	name := tok[:len(tok)-1]
	program := name
	if open := strings.IndexByte(name, '['); open >= 0 {
		if !strings.HasSuffix(name, "]") || open == len(name)-1 {
			return false
		}
		pid := name[open+1 : len(name)-1]
		if !allDigits(pid) {
			return false
		}
		program = name[:open]
	}
	return program == "sshd" || program == "sshd-session"
}

// nextToken returns the next space-delimited token starting at or after pos and
// the index just past it.
func nextToken(line string, pos int) (string, int, bool) {
	for pos < len(line) && line[pos] == ' ' {
		pos++
	}
	start := pos
	for pos < len(line) && line[pos] != ' ' {
		pos++
	}
	if pos == start {
		return "", pos, false
	}
	return line[start:pos], pos, true
}

// sshdMethodSegment parses "<method> for <rest>" after an Accepted/Failed
// keyword and returns <rest>.
func sshdMethodSegment(s string) (string, bool) {
	const sep = " for "
	idx := strings.Index(s, sep)
	if idx <= 0 {
		return "", false
	}
	method := s[:idx]
	if len(method) > 64 || !validSSHDMethod(method) {
		return "", false
	}
	rest := s[idx+len(sep):]
	if rest == "" {
		return "", false
	}
	return rest, true
}

func validSSHDMethod(method string) bool {
	for i := 0; i < len(method); i++ {
		c := method[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '/' || c == '-' || c == '_' || c == '.':
		default:
			return false
		}
	}
	return true
}

// splitSSHDAnchor finds the right-most structured " from <ip> port <port>"
// anchor in segment whose trailing suffix is allowed. It returns the index of
// the space preceding "from" in segment, the canonical IP string, and the
// normalized port.
func splitSSHDAnchor(segment string, allowSSH2 bool) (int, string, string, bool) {
	const sep = " from "
	limit := len(segment)
	for limit > 0 {
		idx := strings.LastIndex(segment[:limit], sep)
		if idx < 0 {
			return 0, "", "", false
		}
		rest := segment[idx+len(sep):]
		ip, port, tail, ok := parseSSHDAnchor(rest)
		if ok && sshdTailOK(tail, allowSSH2) {
			return idx, ip, port, true
		}
		limit = idx
	}
	return 0, "", "", false
}

// parseSSHDAnchor parses "<ip> port <port><tail>".
func parseSSHDAnchor(s string) (ip, port, tail string, ok bool) {
	sp := strings.IndexByte(s, ' ')
	if sp <= 0 {
		return "", "", "", false
	}
	addr, err := protocol.ParseIP(s[:sp])
	if err != nil {
		return "", "", "", false
	}
	s = s[sp+1:]
	if !strings.HasPrefix(s, "port ") {
		return "", "", "", false
	}
	s = s[len("port "):]
	end := strings.IndexByte(s, ' ')
	if end < 0 {
		end = len(s)
	}
	portToken := s[:end]
	if !validPort(portToken) {
		return "", "", "", false
	}
	tail = s[end:]
	return addr.String(), portToken, tail, true
}

// sshdTailOK reports whether tail is an allowed suffix after the port anchor.
// The suffix never may contain another from/port anchor, so the right-most
// anchor is always the structured one.
func sshdTailOK(tail string, allowSSH2 bool) bool {
	if tail == "" {
		return true
	}
	if !allowSSH2 {
		return tail == " [preauth]"
	}
	if tail == " ssh2" {
		return true
	}
	const prefix = " ssh2: "
	if !strings.HasPrefix(tail, prefix) {
		return false
	}
	parts := strings.Split(tail[len(prefix):], " ")
	if len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 256 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] <= ' ' || p[i] == 0x7f {
				return false
			}
		}
	}
	return true
}

func validPort(s string) bool {
	if len(s) == 0 || len(s) > 5 {
		return false
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	if !allDigits(s) {
		return false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return false
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
