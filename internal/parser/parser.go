// Package parser provides the log parsers shared by fugare-center and
// fugare-agent.
//
// Two built-in parsers are provided: sshd and nginx. Each parser extracts a
// small, fixed set of normalized fields from one log line. Log content is
// treated strictly as data: it is never interpreted as an instruction, command
// or rule expression.
//
// A line is rejected (Parse returns ok=false) when it is longer than
// MaxLineBytes, is not valid UTF-8, contains control characters, has an invalid
// or non-canonical IP address anchor, or does not match the parser's grammar.
// Rejected lines never produce fields.
package parser

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fugare/fugare/internal/protocol"
)

const (
	// MaxLineBytes is the maximum length in bytes of a log line accepted by a
	// parser. Longer lines are rejected without being matched.
	MaxLineBytes = 8192
	// MaxFieldBytes is the maximum length in bytes of a normalized field value.
	// Longer values are truncated at a valid UTF-8 boundary.
	MaxFieldBytes = protocol.MaxEvidenceLineBytes
)

// Normalized field names emitted by the built-in parsers.
const (
	FieldSrcIP  = "src_ip"
	FieldUser   = "user"
	FieldPort   = "port"
	FieldResult = "result"
	FieldMethod = "method"
	FieldPath   = "path"
	FieldStatus = "status"
)

// Normalized values for the sshd "result" field.
const (
	// ResultSuccess is emitted for "Accepted ..." sshd lines.
	ResultSuccess = "success"
	// ResultFailed is emitted for "Failed ..." sshd lines for a valid user.
	ResultFailed = "failed"
	// ResultInvalidUser is emitted for "Invalid user ..." lines and for
	// "Failed ... for invalid user ..." lines.
	ResultInvalidUser = "invalid_user"
)

// Fields holds the normalized fields extracted from a single log line.
type Fields = map[string]string

// Parser parses one log line into normalized fields.
//
// Parse must be safe for concurrent use. It returns a new Fields map on every
// match and (nil, false) when the line is not recognized or is malformed.
type Parser interface {
	// Name returns the canonical parser name (protocol.ParserSSHD or
	// protocol.ParserNginx).
	Name() string
	Parse(line string) (Fields, bool)
}

var registry = map[string]Parser{
	protocol.ParserSSHD:  sshdParser{},
	protocol.ParserNginx: nginxParser{},
}

func Supported() []string {
	return []string{protocol.ParserSSHD, protocol.ParserNginx}
}

func For(name string) (Parser, bool) {
	p, ok := registry[name]
	return p, ok
}

// Parse parses line with the named parser. It returns (nil, false) for unknown
// parser names and for lines that do not match.
func Parse(name, line string) (Fields, bool) {
	p, ok := For(name)
	if !ok {
		return nil, false
	}
	return p.Parse(line)
}

// FieldNames returns the normalized field names emitted by the named parser,
// in a stable order, or nil for an unknown parser.
func FieldNames(name string) []string {
	switch name {
	case protocol.ParserSSHD:
		return []string{FieldSrcIP, FieldUser, FieldPort, FieldResult}
	case protocol.ParserNginx:
		return []string{FieldSrcIP, FieldMethod, FieldPath, FieldStatus}
	default:
		return nil
	}
}

func IsKnownField(name, field string) bool {
	for _, f := range FieldNames(name) {
		if f == field {
			return true
		}
	}
	return false
}

// Evidence builds a protocol.Evidence value from a parsed line. The raw line is
// truncated to protocol.MaxEvidenceLineBytes at a valid UTF-8 boundary and the
// fields map is copied with each value bounded to MaxFieldBytes.
func Evidence(ts int64, line string, fields Fields) protocol.Evidence {
	ev := protocol.Evidence{
		TS:   ts,
		Line: protocol.TruncateEvidenceLine(line),
	}
	if fields != nil {
		ev.Fields = make(map[string]string, len(fields))
		for k, v := range fields {
			ev.Fields[k] = truncateField(v)
		}
	}
	return ev
}

// prepareLine validates the common line envelope: byte length, UTF-8 validity,
// absence of control characters and of embedded line breaks. A single trailing
// carriage return from CRLF input is ignored.
func prepareLine(line string) (string, bool) {
	if len(line) == 0 || len(line) > MaxLineBytes {
		return "", false
	}
	if strings.HasSuffix(line, "\r") {
		line = line[:len(line)-1]
		if len(line) == 0 {
			return "", false
		}
	}
	if strings.ContainsAny(line, "\r\n\x00") {
		return "", false
	}
	if !utf8.ValidString(line) {
		return "", false
	}
	for _, r := range line {
		if r == '\t' || unicode.IsControl(r) {
			return "", false
		}
	}
	return line, true
}

// truncateField bounds a field value to MaxFieldBytes without splitting a
// UTF-8 sequence. Invalid sequences are replaced.
func truncateField(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= MaxFieldBytes {
		return s
	}
	b := []byte(s)[:MaxFieldBytes]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}
