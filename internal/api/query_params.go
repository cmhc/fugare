package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// --- Query helpers ---

func parseQueryTimestampMS(raw string) (int64, bool) {
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

// parseQueryPage parses the optional limit and offset query params. It
// writes a VALIDATION_ERROR response and returns ok=false when a value is
// malformed.
func parseQueryPage(w http.ResponseWriter, q interface{ Get(string) string }) (limit, offset int, ok bool) {
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			WriteError(w, protocol.ErrCodeValidationError, "limit must be a positive integer")
			return 0, 0, false
		}
		limit = v
	}
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			WriteError(w, protocol.ErrCodeValidationError, "offset must be a non-negative integer")
			return 0, 0, false
		}
		offset = v
	}
	return limit, offset, true
}

func normalizeQueryLimit(limit, def, maxLimit int) int {
	if limit <= 0 {
		return def
	}
	if limit > maxLimit {
		return maxLimit
	}
	return limit
}
