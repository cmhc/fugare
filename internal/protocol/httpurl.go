package protocol

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// ValidateHTTPBaseURL checks that raw is an absolute http:// or https:// URL
// with a non-empty hostname and, when present, a valid port in 1..65535. It
// rejects whitespace, control characters, and credentials-only authorities
// such as "http://user@:80".
func ValidateHTTPBaseURL(raw string) error {
	value := strings.TrimSpace(raw)
	if value == "" {
		return errors.New("URL is required")
	}
	if strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return errors.New("URL must not contain whitespace or control characters")
	}
	if strings.Contains(value, "\\") {
		return errors.New("URL must not contain backslashes")
	}
	if strings.ContainsAny(value, "?#") {
		return errors.New("URL must not contain a query or fragment")
	}
	u, err := url.Parse(value)
	if err != nil {
		return errors.New("URL is not valid")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("URL must use http:// or https://")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("URL must include a hostname")
	}
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("URL host has an empty port")
	}
	if host := u.Hostname(); strings.Contains(host, "%") {
		return errors.New("URL host must not contain a zone identifier")
	} else if isNumericDottedHost(host) && net.ParseIP(host) == nil {
		return errors.New("URL host is not a valid IP address")
	}
	if port := u.Port(); port != "" {
		if len(port) > 5 || strings.HasPrefix(port, "0") {
			return errors.New("URL port must be between 1 and 65535 without leading zeros")
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("URL port must be between 1 and 65535")
		}
	}
	return nil
}

func isNumericDottedHost(host string) bool {
	if host == "" {
		return false
	}
	for _, r := range host {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}
