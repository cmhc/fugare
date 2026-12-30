package pageaction

import (
	"encoding/json"
	"fmt"
	"strings"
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

func minimalPageContext(key string) PageContext {
	return PageContext{
		Key:          key,
		Route:        PageRoute{Segments: []string{key}, Query: map[string]string{}},
		Capabilities: []PageCapability{},
	}
}

func TestPageContextValidAndWrapped(t *testing.T) {
	raw := validPageContextJSON(t)
	page, err := ParsePageContext([]byte(raw))
	if err != nil {
		t.Fatalf("ParsePageContext: %v", err)
	}
	if page.Key != "decisions" || page.Title != "封禁" {
		t.Fatalf("page key/title = %q/%q", page.Key, page.Title)
	}
	if len(page.Route.Segments) != 1 || page.Route.Segments[0] != "decisions" {
		t.Fatalf("route segments = %v", page.Route.Segments)
	}
	if page.Route.Query["status"] != "active" {
		t.Fatalf("route query = %v", page.Route.Query)
	}
	if len(page.Capabilities) != 2 || page.Capabilities[0].Action != PageActionSetFilter {
		t.Fatalf("capabilities = %+v", page.Capabilities)
	}
	if err := page.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	wrapped, err := WrapPageContext(page)
	if err != nil {
		t.Fatalf("WrapPageContext: %v", err)
	}
	if !strings.Contains(wrapped, UntrustedNotice) {
		t.Fatalf("wrapped page context missing UntrustedNotice: %s", wrapped)
	}
	var env PageContextEnvelope
	if err := json.Unmarshal([]byte(wrapped), &env); err != nil {
		t.Fatalf("unmarshal page envelope: %v\n%s", err, wrapped)
	}
	if !env.Untrusted || env.Notice != UntrustedNotice {
		t.Fatalf("page envelope marker/notice = %v/%q", env.Untrusted, env.Notice)
	}
	var decoded PageContext
	if err := json.Unmarshal(env.Page, &decoded); err != nil {
		t.Fatalf("unmarshal wrapped page: %v", err)
	}
	if decoded.Key != "decisions" || len(decoded.Capabilities) != 2 {
		t.Fatalf("wrapped page = %+v", decoded)
	}

	for _, key := range []string{"overview", "servers", "decisions", "rules", "events", "ai", "audit", "settings"} {
		if !IsValidPageKey(key) {
			t.Fatalf("IsValidPageKey(%q) = false", key)
		}
		raw, err := json.Marshal(minimalPageContext(key))
		if err != nil {
			t.Fatalf("marshal minimal page %q: %v", key, err)
		}
		if _, err := ParsePageContext(raw); err != nil {
			t.Fatalf("minimal page key %q rejected: %v", key, err)
		}
	}
}

func TestPageContextRejectsOversizeAndUnknownFields(t *testing.T) {
	t.Run("over 8 KiB raw snapshot", func(t *testing.T) {
		raw := validPageContextJSON(t)
		padded := raw[:len(raw)-1] + `,"x":"` + strings.Repeat("a", MaxPageContextBytes) + `"}`
		if _, err := ParsePageContext([]byte(padded)); err == nil {
			t.Fatal("expected oversized raw snapshot to be rejected")
		}
		whitespace := strings.Replace(raw, `"state":`, `"state":`+strings.Repeat(" ", MaxPageContextBytes), 1)
		if _, err := ParsePageContext([]byte(whitespace)); err == nil {
			t.Fatal("expected oversized whitespace-padded snapshot to be rejected")
		}
	})
	t.Run("over 8 KiB canonical snapshot", func(t *testing.T) {
		page := minimalPageContext("decisions")
		page.State = map[string]any{}
		for i := 0; i < 16; i++ {
			page.State[fmt.Sprintf("field_%02d", i)] = strings.Repeat("x", 900)
		}
		if err := page.Validate(); err == nil {
			t.Fatal("expected canonical snapshot over 8 KiB to be rejected")
		}
	})
	t.Run("unknown top-level field", func(t *testing.T) {
		raw := strings.Replace(validPageContextJSON(t), `"capabilities"`, `"extra":true,"capabilities"`, 1)
		if _, err := ParsePageContext([]byte(raw)); err == nil {
			t.Fatal("expected unknown top-level field to be rejected")
		}
	})
	t.Run("unknown route field", func(t *testing.T) {
		raw := strings.Replace(validPageContextJSON(t), `"segments"`, `"extra":1,"segments"`, 1)
		if _, err := ParsePageContext([]byte(raw)); err == nil {
			t.Fatal("expected unknown route field to be rejected")
		}
	})
	t.Run("unknown capability field", func(t *testing.T) {
		raw := strings.Replace(validPageContextJSON(t), `"action":"set_filter"`, `"action":"set_filter","extra":true`, 1)
		if _, err := ParsePageContext([]byte(raw)); err == nil {
			t.Fatal("expected unknown capability field to be rejected")
		}
	})
	t.Run("duplicate keys and null values", func(t *testing.T) {
		raw := strings.Replace(validPageContextJSON(t), `"key":"decisions"`, `"key":"decisions","key":"events"`, 1)
		if _, err := ParsePageContext([]byte(raw)); err == nil {
			t.Fatal("expected duplicate key to be rejected")
		}
		nullState := strings.Replace(validPageContextJSON(t), `"state":`, `"state":null,"ignored":`, 1)
		if _, err := ParsePageContext([]byte(nullState)); err == nil {
			t.Fatal("expected null value to be rejected")
		}
	})
	t.Run("missing required fields", func(t *testing.T) {
		base := map[string]any{
			"key":   "decisions",
			"route": map[string]any{"segments": []string{"decisions"}, "query": map[string]string{}},
		}
		raw, _ := json.Marshal(base)
		if _, err := ParsePageContext(raw); err == nil {
			t.Fatal("expected missing capabilities to be rejected")
		}
		base["capabilities"] = []any{}
		delete(base, "route")
		raw, _ = json.Marshal(base)
		if _, err := ParsePageContext(raw); err == nil {
			t.Fatal("expected missing route to be rejected")
		}
		base["route"] = map[string]any{"segments": []string{"decisions"}}
		raw, _ = json.Marshal(base)
		if _, err := ParsePageContext(raw); err == nil {
			t.Fatal("expected missing route.query to be rejected")
		}
	})
}

func TestPageContextRejectsInvalidFieldsAndState(t *testing.T) {
	if _, err := ParsePageContext([]byte(`{}`)); err == nil {
		t.Fatal("expected empty object to be rejected")
	}
	if _, err := ParsePageContext([]byte(`[]`)); err == nil {
		t.Fatal("expected array root to be rejected")
	}

	invalidKey := minimalPageContext("login")
	if err := invalidKey.Validate(); err == nil {
		t.Fatal("expected login page key to be rejected")
	}
	if _, err := ParsePageContext([]byte(`{"key":"unknown","route":{"segments":["unknown"],"query":{}},"capabilities":[]}`)); err == nil {
		t.Fatal("expected unknown page key to be rejected")
	}

	badRoute := minimalPageContext("decisions")
	badRoute.Route.Segments = []string{"events"}
	if err := badRoute.Validate(); err == nil {
		t.Fatal("expected mismatched route segment to be rejected")
	}
	badRoute = minimalPageContext("decisions")
	badRoute.Route.Segments = []string{"decisions", ""}
	if err := badRoute.Validate(); err == nil {
		t.Fatal("expected empty route segment to be rejected")
	}
	badRoute = minimalPageContext("servers")
	badRoute.Route.Segments = []string{"servers", strings.Repeat("s", MaxPageRouteSegmentBytes+1)}
	if err := badRoute.Validate(); err == nil {
		t.Fatal("expected overlong route segment to be rejected")
	}
	badRoute = minimalPageContext("decisions")
	badRoute.Route.Query = map[string]string{"status": strings.Repeat("x", MaxPageRouteQueryValueBytes+1)}
	if err := badRoute.Validate(); err == nil {
		t.Fatal("expected overlong route query value to be rejected")
	}
	badRoute = minimalPageContext("decisions")
	badRoute.Route.Query = map[string]string{strings.Repeat("k", MaxPageRouteQueryKeyBytes+1): "v"}
	if err := badRoute.Validate(); err == nil {
		t.Fatal("expected overlong route query key to be rejected")
	}
	badRoute = minimalPageContext("decisions")
	badRoute.Route.Query = map[string]string{}
	for i := 0; i < MaxPageRouteQueryKeys+1; i++ {
		badRoute.Route.Query[fmt.Sprintf("k%d", i)] = "v"
	}
	if err := badRoute.Validate(); err == nil {
		t.Fatal("expected too many route query keys to be rejected")
	}

	badTitle := minimalPageContext("overview")
	badTitle.Title = strings.Repeat("题", MaxPageTitleBytes)
	if err := badTitle.Validate(); err == nil {
		t.Fatal("expected overlong title to be rejected")
	}
	badTitle.Title = "bad\ntitle"
	if err := badTitle.Validate(); err == nil {
		t.Fatal("expected control character in title to be rejected")
	}

	t.Run("state depth boundary", func(t *testing.T) {
		depth4 := map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": "ok"}}}}
		page := minimalPageContext("decisions")
		page.State = depth4
		if err := page.Validate(); err != nil {
			t.Fatalf("depth 4 state rejected: %v", err)
		}
		depth5 := map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": map[string]any{"e": "too deep"}}}}}
		page.State = depth5
		if err := page.Validate(); err == nil {
			t.Fatal("expected depth 5 state to be rejected")
		}
	})

	t.Run("state value shapes", func(t *testing.T) {
		cases := []struct {
			name  string
			state map[string]any
		}{
			{"null value", map[string]any{"filters": nil}},
			{"number array", map[string]any{"values": []any{1, 2}}},
			{"object array", map[string]any{"values": []any{map[string]any{"a": 1}}}},
			{"nested array", map[string]any{"values": []any{[]string{"x"}}}},
			{"overlong string", map[string]any{"text": strings.Repeat("x", maxPageStateStringBytes+1)}},
			{"unsupported value", map[string]any{"fn": func() {}}},
			{"empty key", map[string]any{"": "x"}},
		}
		for _, tc := range cases {
			page := minimalPageContext("decisions")
			page.State = tc.state
			if err := page.Validate(); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		}
		valid := minimalPageContext("decisions")
		valid.State = map[string]any{
			"text":  "ok",
			"count": 3,
			"flag":  true,
			"tags":  []string{"a", "b"},
		}
		if err := valid.Validate(); err != nil {
			t.Fatalf("valid scalar/string-array state rejected: %v", err)
		}
	})

	t.Run("capabilities", func(t *testing.T) {
		bad := minimalPageContext("decisions")
		bad.Capabilities = nil
		if err := bad.Validate(); err == nil {
			t.Fatal("expected nil capabilities to be rejected")
		}
		bad = minimalPageContext("decisions")
		bad.Capabilities = []PageCapability{{Action: "ban_ip"}}
		if err := bad.Validate(); err == nil {
			t.Fatal("expected unknown capability action to be rejected")
		}
		bad = minimalPageContext("decisions")
		bad.Capabilities = []PageCapability{{Action: PageActionSetFilter}, {Action: PageActionSetFilter}}
		if err := bad.Validate(); err == nil {
			t.Fatal("expected duplicate capability action to be rejected")
		}
		bad = minimalPageContext("decisions")
		bad.Capabilities = []PageCapability{{Action: PageActionSetFilter, Fields: []string{strings.Repeat("f", MaxPageCapabilityFieldBytes+1)}}}
		if err := bad.Validate(); err == nil {
			t.Fatal("expected overlong capability field to be rejected")
		}
		bad = minimalPageContext("decisions")
		bad.Capabilities = []PageCapability{{Action: PageActionSetFilter, Fields: []string{"ip\n"}}}
		if err := bad.Validate(); err == nil {
			t.Fatal("expected control character in capability field to be rejected")
		}
	})
}
