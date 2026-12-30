package ai

import (
	"encoding/json"
	"testing"
)

func validPageContextJSON(t *testing.T) string {
	t.Helper()
	page := map[string]any{
		"key":   "decisions",
		"title": "封禁",
		"route": map[string]any{
			"segments": []string{"decisions"},
			"query":    map[string]string{"status": "active", "ip": "203.0.113.7"},
		},
		"state": map[string]any{
			"filters": map[string]any{
				"status": "active",
				"scope":  "",
			},
			"offset": 0,
			"limit":  50,
			"detail": map[string]any{
				"open": true,
				"tags": []string{"brute-force", "ssh"},
				"meta": map[string]any{
					"pagination": map[string]any{"page": 1},
				},
			},
		},
		"capabilities": []map[string]any{
			{"action": "set_filter", "fields": []string{"server_id", "scope", "status", "ip"}},
			{"action": "prefill_ban"},
		},
	}
	data, err := json.Marshal(page)
	if err != nil {
		t.Fatalf("marshal page: %v", err)
	}
	return string(data)
}
