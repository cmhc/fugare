package parser

import (
	"strconv"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// nginxParser parses nginx "combined" access log lines:
//
//	$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
//
// Only the first field (client address), the quoted request line and the
// status token are extracted. Forwarded headers or trailing fields such as the
// referer and user agent are never used to determine the client address.
//
// The quoted request must be "<method> <path> <protocol>". The method is an
// upper-case token, the protocol is HTTP/<digits>[.<digits>], and the path is
// the non-empty text between them (interior spaces, when present, are kept as
// plain path data). The status is a three-digit HTTP status code (100-599).
type nginxParser struct{}

func (nginxParser) Name() string { return protocol.ParserNginx }

func (nginxParser) Parse(line string) (Fields, bool) {
	cleaned, ok := prepareLine(line)
	if !ok {
		return nil, false
	}

	// First field: strict client IP.
	sp := strings.IndexByte(cleaned, ' ')
	if sp <= 0 {
		return nil, false
	}
	addr, err := protocol.ParseIP(cleaned[:sp])
	if err != nil {
		return nil, false
	}
	pos := sp + 1

	// $ident and $remote_user.
	if _, pos, ok = consumeToken(cleaned, pos); !ok {
		return nil, false
	}
	if _, pos, ok = consumeToken(cleaned, pos); !ok {
		return nil, false
	}

	// [$time_local]
	if pos >= len(cleaned) || cleaned[pos] != '[' {
		return nil, false
	}
	closeBracket := strings.IndexByte(cleaned[pos+1:], ']')
	if closeBracket <= 0 {
		return nil, false
	}
	pos += 1 + closeBracket + 1
	if pos >= len(cleaned) || cleaned[pos] != ' ' {
		return nil, false
	}
	pos++

	// "$request"
	if pos >= len(cleaned) || cleaned[pos] != '"' {
		return nil, false
	}
	pos++
	requestStart := pos
	quoteEnd := -1
	for j := pos; j < len(cleaned); j++ {
		c := cleaned[j]
		if c == '\\' {
			// Skip the escaped byte when present. nginx normally escapes with
			// \xHH sequences, which are plain path data here.
			if j+1 < len(cleaned) {
				j++
			}
			continue
		}
		if c == '"' {
			quoteEnd = j
			break
		}
	}
	if quoteEnd < 0 {
		return nil, false
	}
	request := cleaned[requestStart:quoteEnd]
	pos = quoteEnd + 1

	// $status
	if pos >= len(cleaned) || cleaned[pos] != ' ' {
		return nil, false
	}
	pos++
	statusStart := pos
	for pos < len(cleaned) && cleaned[pos] != ' ' {
		pos++
	}
	status := cleaned[statusStart:pos]
	if len(status) != 3 || !allDigits(status) {
		return nil, false
	}
	code, err := strconv.Atoi(status)
	if err != nil || code < 100 || code > 599 {
		return nil, false
	}

	// Optional trailing combined fields ($body_bytes_sent, "$http_referer",
	// "$http_user_agent", ...). They are ignored for field extraction, but must
	// remain well-formed printable text with balanced quotes.
	if pos < len(cleaned) {
		if cleaned[pos] != ' ' {
			return nil, false
		}
		tail := cleaned[pos+1:]
		if strings.TrimSpace(tail) == "" || !balancedQuotes(tail) {
			return nil, false
		}
	}

	method, reqPath, ok := parseRequestLine(request)
	if !ok {
		return nil, false
	}

	return Fields{
		FieldSrcIP:  addr.String(),
		FieldMethod: method,
		FieldPath:   truncateField(reqPath),
		FieldStatus: status,
	}, true
}

// consumeToken consumes a non-empty space-delimited token at pos and returns
// the index of the character just past the following single space.
func consumeToken(line string, pos int) (string, int, bool) {
	if pos >= len(line) || line[pos] == ' ' {
		return "", pos, false
	}
	start := pos
	for pos < len(line) && line[pos] != ' ' {
		pos++
	}
	if pos >= len(line) {
		return "", pos, false
	}
	return line[start:pos], pos + 1, true
}

func balancedQuotes(s string) bool {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
			}
		case '"':
			inQuote = !inQuote
		}
	}
	return !inQuote
}

// parseRequestLine splits "<method> <path> <protocol>".
func parseRequestLine(request string) (method, reqPath string, ok bool) {
	first := strings.IndexByte(request, ' ')
	if first <= 0 {
		return "", "", false
	}
	method = request[:first]
	if !validHTTPMethod(method) {
		return "", "", false
	}
	rest := request[first+1:]
	last := strings.LastIndexByte(rest, ' ')
	if last <= 0 {
		return "", "", false
	}
	reqPath = rest[:last]
	if !validHTTPPath(reqPath) {
		return "", "", false
	}
	if !validHTTPProtocol(rest[last+1:]) {
		return "", "", false
	}
	return method, reqPath, true
}

func validHTTPMethod(method string) bool {
	if len(method) == 0 || len(method) > 32 {
		return false
	}
	for i := 0; i < len(method); i++ {
		c := method[i]
		if (c >= 'A' && c <= 'Z') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validHTTPPath(p string) bool {
	if p == "" || p[0] == ' ' || p[len(p)-1] == ' ' {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return false
		}
	}
	return true
}

func validHTTPProtocol(proto string) bool {
	const prefix = "HTTP/"
	if !strings.HasPrefix(proto, prefix) {
		return false
	}
	rest := proto[len(prefix):]
	dot := strings.IndexByte(rest, '.')
	if dot < 0 {
		return allDigits(rest)
	}
	major := rest[:dot]
	minor := rest[dot+1:]
	if !allDigits(major) || !allDigits(minor) {
		return false
	}
	return len(major) <= 2 && len(minor) <= 2
}
