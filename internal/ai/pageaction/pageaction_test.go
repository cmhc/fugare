package pageaction

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestPageActionValid(t *testing.T) {
	if MaxPageActionsPerReply != 5 {
		t.Fatalf("MaxPageActionsPerReply = %d, want 5", MaxPageActionsPerReply)
	}
	cases := []struct {
		name     string
		pageKey  string
		raw      string
		wantAct  string
		want     map[string]any
		wantDesc []string
	}{
		{
			name:     "navigate decisions with query",
			pageKey:  "overview",
			raw:      `{"action":"navigate","params":{"page":"decisions","query":{"status":"active","ip":" 203.0.113.7 "}}}`,
			wantAct:  PageActionNavigate,
			want:     map[string]any{"page": "decisions", "query": map[string]any{"status": "active", "ip": "203.0.113.7"}},
			wantDesc: []string{"跳转", "封禁", "状态=active", "来源 IP=203.0.113.7"},
		},
		{
			name:     "navigate events query whitelist",
			pageKey:  "overview",
			raw:      `{"action":"navigate","params":{"page":"events","query":{"server_id":"srv-1","kind":"rule_match","ip":"203.0.113.7"}}}`,
			wantAct:  PageActionNavigate,
			want:     map[string]any{"page": "events", "query": map[string]any{"server_id": "srv-1", "kind": "rule_match", "ip": "203.0.113.7"}},
			wantDesc: []string{"事件", "服务器=srv-1", "事件类型=rule_match"},
		},
		{
			name:     "navigate audit query whitelist",
			pageKey:  "overview",
			raw:      `{"action":"navigate","params":{"page":"audit","query":{"actor":"admin","action":"ban.create"}}}`,
			wantAct:  PageActionNavigate,
			want:     map[string]any{"page": "audit", "query": map[string]any{"actor": "admin", "action": "ban.create"}},
			wantDesc: []string{"审计", "操作者=admin", "操作=ban.create"},
		},
		{
			name:     "navigate servers item id",
			pageKey:  "overview",
			raw:      `{"action":"navigate","params":{"page":"servers","item_id":" srv-1 "}}`,
			wantAct:  PageActionNavigate,
			want:     map[string]any{"page": "servers", "item_id": "srv-1"},
			wantDesc: []string{"跳转", "服务器", "srv-1"},
		},
		{
			name:     "navigate without query",
			pageKey:  "decisions",
			raw:      `{"action":"navigate","params":{"page":"overview"}}`,
			wantAct:  PageActionNavigate,
			want:     map[string]any{"page": "overview"},
			wantDesc: []string{"跳转", "总览"},
		},
		{
			name:     "set_filter decisions",
			pageKey:  "decisions",
			raw:      `{"action":"set_filter","params":{"fields":{"status":"active","ip":"203.0.113.7"}}}`,
			wantAct:  PageActionSetFilter,
			want:     map[string]any{"fields": map[string]any{"status": "active", "ip": "203.0.113.7"}},
			wantDesc: []string{"封禁", "筛选", "状态=active", "来源 IP=203.0.113.7"},
		},
		{
			name:     "set_filter events",
			pageKey:  "events",
			raw:      `{"action":"set_filter","params":{"fields":{"server_id":"srv-1","kind":"ban_applied","ip":""}}}`,
			wantAct:  PageActionSetFilter,
			want:     map[string]any{"fields": map[string]any{"server_id": "srv-1", "kind": "ban_applied", "ip": ""}},
			wantDesc: []string{"事件", "服务器=srv-1", "来源 IP="},
		},
		{
			name:     "set_filter audit",
			pageKey:  "audit",
			raw:      `{"action":"set_filter","params":{"fields":{"actor":"admin","action":"login"}}}`,
			wantAct:  PageActionSetFilter,
			want:     map[string]any{"fields": map[string]any{"actor": "admin", "action": "login"}},
			wantDesc: []string{"审计", "操作者=admin", "操作=login"},
		},
		{
			name:     "set_filter without page key uses fixed union",
			pageKey:  "",
			raw:      `{"action":"set_filter","params":{"fields":{"kind":"rule_match"}}}`,
			wantAct:  PageActionSetFilter,
			want:     map[string]any{"fields": map[string]any{"kind": "rule_match"}},
			wantDesc: []string{"筛选条件", "事件类型=rule_match"},
		},
		{
			name:     "open_event",
			pageKey:  "events",
			raw:      `{"action":"open_event","params":{"event_id":" ev-1 "}}`,
			wantAct:  PageActionOpenEvent,
			want:     map[string]any{"event_id": "ev-1"},
			wantDesc: []string{"打开事件", "ev-1"},
		},
		{
			name:     "prefill_ban local",
			pageKey:  "decisions",
			raw:      `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"local","server_id":"srv-1","duration_seconds":600,"reason":" 多次 SSH 登录失败 "}}`,
			wantAct:  PageActionPrefillBan,
			want:     map[string]any{"ip": "203.0.113.7", "scope": "local", "server_id": "srv-1", "duration_seconds": float64(600), "reason": "多次 SSH 登录失败"},
			wantDesc: []string{"预填手动封禁表单", "203.0.113.7", "本机", "srv-1", "600", "多次 SSH 登录失败", "手动提交"},
		},
		{
			name:     "prefill_ban global ignores server and normalizes zero duration",
			pageKey:  "decisions",
			raw:      `{"action":"prefill_ban","params":{"ip":"203.0.113.8","scope":"global","server_id":"srv-1","duration_seconds":0,"reason":"manual"}}`,
			wantAct:  PageActionPrefillBan,
			want:     map[string]any{"ip": "203.0.113.8", "scope": "global", "duration_seconds": float64(3600), "reason": "manual"},
			wantDesc: []string{"全局", "3600"},
		},
		{
			name:     "open_rule_editor create",
			pageKey:  "rules",
			raw:      `{"action":"open_rule_editor","params":{}}`,
			wantAct:  PageActionOpenRuleEditor,
			want:     map[string]any{"mode": "create"},
			wantDesc: []string{"打开", "新建规则编辑器"},
		},
		{
			name:     "open_rule_editor edit",
			pageKey:  "rules",
			raw:      `{"action":"open_rule_editor","params":{"mode":"edit","rule_id":" rule-1 "}}`,
			wantAct:  PageActionOpenRuleEditor,
			want:     map[string]any{"mode": "edit", "rule_id": "rule-1"},
			wantDesc: []string{"打开", "rule-1", "编辑表单"},
		},
		{
			name:     "prefill_rule create",
			pageKey:  "rules",
			raw:      `{"action":"prefill_rule","params":{"name":" SSH prefill ","parser":"sshd","conditions":[{"field":"result","operator":"eq","value":"failed"}],"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30}}`,
			wantAct:  PageActionPrefillRule,
			want:     map[string]any{"mode": "create", "name": "SSH prefill", "enabled": true, "parser": "sshd", "conditions": []any{map[string]any{"field": "result", "operator": "eq", "value": "failed"}}, "threshold": float64(5), "window_seconds": float64(60), "ban_seconds": float64(3600), "scope": "local", "max_bans_per_minute": float64(30)},
			wantDesc: []string{"预填规则表单", "SSH prefill", "sshd", "本机", "5", "60", "3600", "手动提交"},
		},
		{
			name:     "prefill_rule edit trims in values",
			pageKey:  "rules",
			raw:      `{"action":"prefill_rule","params":{"mode":"edit","rule_id":"rule-1","name":"Edit","enabled":false,"parser":"nginx","conditions":[{"field":"status","operator":"in","value":" 401 , 403 "}],"threshold":10,"window_seconds":120,"ban_seconds":600,"scope":"global","max_bans_per_minute":20}}`,
			wantAct:  PageActionPrefillRule,
			want:     map[string]any{"mode": "edit", "rule_id": "rule-1", "name": "Edit", "enabled": false, "parser": "nginx", "conditions": []any{map[string]any{"field": "status", "operator": "in", "value": "401,403"}}, "threshold": float64(10), "window_seconds": float64(120), "ban_seconds": float64(600), "scope": "global", "max_bans_per_minute": float64(20)},
			wantDesc: []string{"rule-1", "Edit", "nginx", "全局", "10", "120", "600"},
		},
		{
			name:     "prefill_llm builtin ignores base_url",
			pageKey:  "settings",
			raw:      `{"action":"prefill_llm","params":{"provider":"deepseek","base_url":"https://ignored.example/v1","model":"deepseek-chat","timeout_seconds":45}}`,
			wantAct:  PageActionPrefillLLM,
			want:     map[string]any{"provider": "deepseek", "model": "deepseek-chat", "timeout_seconds": float64(45)},
			wantDesc: []string{"预填 LLM 配置表单", "deepseek", "deepseek-chat", "45", "不保存", "手动提交"},
		},
		{
			name:     "prefill_llm custom keeps base_url",
			pageKey:  "settings",
			raw:      `{"action":"prefill_llm","params":{"provider":"custom","base_url":"https://llm.example/v1","model":"local-model","timeout_seconds":30}}`,
			wantAct:  PageActionPrefillLLM,
			want:     map[string]any{"provider": "custom", "base_url": "https://llm.example/v1", "model": "local-model", "timeout_seconds": float64(30)},
			wantDesc: []string{"custom", "https://llm.example/v1", "local-model", "30"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			action, err := ParsePageActionForPage(tc.pageKey, tc.raw)
			if err != nil {
				t.Fatalf("ParsePageActionForPage: %v", err)
			}
			if action.Action != tc.wantAct {
				t.Fatalf("action = %q, want %q", action.Action, tc.wantAct)
			}
			var got map[string]any
			if err := json.Unmarshal(action.Params, &got); err != nil {
				t.Fatalf("params are not a JSON object: %v\n%s", err, action.Params)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("params = %#v, want %#v", got, tc.want)
			}
			for _, needle := range tc.wantDesc {
				if !strings.Contains(action.Description, needle) {
					t.Fatalf("description %q missing %q", action.Description, needle)
				}
			}
			if action.Description == "" {
				t.Fatal("description is empty")
			}
		})
	}

	t.Run("ParsePageAction wrapper", func(t *testing.T) {
		action, err := ParsePageAction(`{"action":"navigate","params":{"page":"audit","query":{"actor":"admin"}}}`)
		if err != nil {
			t.Fatalf("ParsePageAction: %v", err)
		}
		if action.Action != PageActionNavigate || !strings.Contains(action.Description, "审计") {
			t.Fatalf("action = %+v", action)
		}
	})
}

func TestPageActionRejectsInvalidAndOverlong(t *testing.T) {
	long := strings.Repeat("x", MaxPageActionValueBytes+1)
	longReason := strings.Repeat("r", MaxPageActionReasonBytes+1)
	longID := strings.Repeat("i", MaxPageActionIDBytes+1)
	cases := []struct {
		name    string
		pageKey string
		raw     string
	}{
		{"unknown action", "decisions", `{"action":"ban_ip","params":{"ip":"203.0.113.7"}}`},
		{"uppercase action", "decisions", `{"action":"NAVIGATE","params":{"page":"overview"}}`},
		{"navigate missing page", "decisions", `{"action":"navigate","params":{}}`},
		{"navigate unknown page", "decisions", `{"action":"navigate","params":{"page":"login"}}`},
		{"navigate unknown page key", "decisions", `{"action":"navigate","params":{"page":"bogus"}}`},
		{"navigate item_id on non-servers", "decisions", `{"action":"navigate","params":{"page":"decisions","item_id":"srv-1"}}`},
		{"navigate empty item_id", "servers", `{"action":"navigate","params":{"page":"servers","item_id":" "}}`},
		{"navigate overlong item_id", "servers", `{"action":"navigate","params":{"page":"servers","item_id":"` + longID + `"}}`},
		{"navigate query key not whitelisted for decisions", "overview", `{"action":"navigate","params":{"page":"decisions","query":{"actor":"admin"}}}`},
		{"navigate query key not whitelisted for events", "overview", `{"action":"navigate","params":{"page":"events","query":{"status":"active"}}}`},
		{"navigate query key not whitelisted for audit", "overview", `{"action":"navigate","params":{"page":"audit","query":{"ip":"203.0.113.7"}}}`},
		{"navigate query on page without whitelist", "overview", `{"action":"navigate","params":{"page":"overview","query":{"status":"active"}}}`},
		{"navigate overlong query value", "overview", `{"action":"navigate","params":{"page":"decisions","query":{"ip":"` + long + `"}}}`},
		{"navigate unknown field", "overview", `{"action":"navigate","params":{"page":"overview","extra":true}}`},
		{"navigate control char in query", "overview", `{"action":"navigate","params":{"page":"decisions","query":{"ip":"203.0.113.7\n"}}}`},
		{"navigate null query value", "overview", `{"action":"navigate","params":{"page":"decisions","query":{"ip":null}}}`},
		{"set_filter missing fields", "decisions", `{"action":"set_filter","params":{}}`},
		{"set_filter empty fields", "decisions", `{"action":"set_filter","params":{"fields":{}}}`},
		{"set_filter unknown field", "decisions", `{"action":"set_filter","params":{"fields":{"password":"x"}}}`},
		{"set_filter field from another page", "decisions", `{"action":"set_filter","params":{"fields":{"actor":"admin"}}}`},
		{"set_filter events field from decisions", "events", `{"action":"set_filter","params":{"fields":{"status":"active"}}}`},
		{"set_filter page without filters", "rules", `{"action":"set_filter","params":{"fields":{"status":"active"}}}`},
		{"set_filter unknown param field", "decisions", `{"action":"set_filter","params":{"fields":{"ip":"1"},"extra":1}}`},
		{"set_filter overlong value", "decisions", `{"action":"set_filter","params":{"fields":{"ip":"` + long + `"}}}`},
		{"set_filter overlong key", "decisions", `{"action":"set_filter","params":{"fields":{"` + strings.Repeat("k", MaxPageActionKeyBytes+1) + `":"v"}}}`},
		{"open_event missing event id", "events", `{"action":"open_event","params":{}}`},
		{"open_event empty event id", "events", `{"action":"open_event","params":{"event_id":" "}}`},
		{"open_event overlong event id", "events", `{"action":"open_event","params":{"event_id":"` + longID + `"}}`},
		{"open_event unknown field", "events", `{"action":"open_event","params":{"event_id":"ev-1","extra":1}}`},
		{"open_event control char", "events", `{"action":"open_event","params":{"event_id":"ev\n1"}}`},
		{"prefill_ban missing ip", "decisions", `{"action":"prefill_ban","params":{"scope":"global","duration_seconds":600,"reason":"x"}}`},
		{"prefill_ban invalid ip", "decisions", `{"action":"prefill_ban","params":{"ip":"not-an-ip","scope":"global","duration_seconds":600,"reason":"x"}}`},
		{"prefill_ban missing scope", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","duration_seconds":600,"reason":"x"}}`},
		{"prefill_ban invalid scope", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"everywhere","duration_seconds":600,"reason":"x"}}`},
		{"prefill_ban local missing server", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"local","duration_seconds":600,"reason":"x"}}`},
		{"prefill_ban overlong server", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"local","server_id":"` + longID + `","duration_seconds":600,"reason":"x"}}`},
		{"prefill_ban missing duration", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","reason":"x"}}`},
		{"prefill_ban duration too small", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":59,"reason":"x"}}`},
		{"prefill_ban duration too large", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":2592001,"reason":"x"}}`},
		{"prefill_ban duration negative", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":-60,"reason":"x"}}`},
		{"prefill_ban duration string", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":"60","reason":"x"}}`},
		{"prefill_ban duration float", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":60.5,"reason":"x"}}`},
		{"prefill_ban missing reason", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":600}}`},
		{"prefill_ban empty reason", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":600,"reason":"  "}}`},
		{"prefill_ban overlong reason", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":600,"reason":"` + longReason + `"}}`},
		{"prefill_ban unknown field", "decisions", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":600,"reason":"x","submit":true}}`},
		{"missing action", "decisions", `{"params":{"page":"overview"}}`},
		{"missing params", "decisions", `{"action":"navigate"}`},
		{"params not object", "decisions", `{"action":"navigate","params":[]}`},
		{"params null", "decisions", `{"action":"navigate","params":null}`},
		{"unknown top-level field", "decisions", `{"action":"navigate","params":{"page":"overview"},"extra":1}`},
		{"duplicate key", "overview", `{"action":"navigate","params":{"page":"decisions","query":{"ip":"1","ip":"2"}}}`},
		{"unknown current page", "bogus", `{"action":"navigate","params":{"page":"overview"}}`},
		{"open_rule_editor invalid mode", "rules", `{"action":"open_rule_editor","params":{"mode":"delete"}}`},
		{"open_rule_editor edit missing id", "rules", `{"action":"open_rule_editor","params":{"mode":"edit"}}`},
		{"open_rule_editor create with id", "rules", `{"action":"open_rule_editor","params":{"mode":"create","rule_id":"rule-1"}}`},
		{"open_rule_editor unknown field", "rules", `{"action":"open_rule_editor","params":{"mode":"create","extra":true}}`},
		{"open_rule_editor control char", "rules", `{"action":"open_rule_editor","params":{"mode":"edit","rule_id":"bad\nid"}}`},
		{"prefill_rule missing name", "rules", `{"action":"prefill_rule","params":{"parser":"sshd","conditions":[{"field":"result","operator":"eq","value":"failed"}],"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30}}`},
		{"prefill_rule invalid parser", "rules", `{"action":"prefill_rule","params":{"name":"x","parser":"apache","conditions":[{"field":"result","operator":"eq","value":"failed"}],"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30}}`},
		{"prefill_rule empty conditions", "rules", `{"action":"prefill_rule","params":{"name":"x","parser":"sshd","conditions":[],"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30}}`},
		{"prefill_rule invalid operator", "rules", `{"action":"prefill_rule","params":{"name":"x","parser":"sshd","conditions":[{"field":"result","operator":"like","value":"failed"}],"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30}}`},
		{"prefill_rule zero threshold", "rules", `{"action":"prefill_rule","params":{"name":"x","parser":"sshd","conditions":[{"field":"result","operator":"eq","value":"failed"}],"threshold":0,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30}}`},
		{"prefill_rule empty in item", "rules", `{"action":"prefill_rule","params":{"name":"x","parser":"sshd","conditions":[{"field":"result","operator":"in","value":"failed,"}],"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30}}`},
		{"prefill_rule invalid scope", "rules", `{"action":"prefill_rule","params":{"name":"x","parser":"sshd","conditions":[{"field":"result","operator":"eq","value":"failed"}],"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"all","max_bans_per_minute":30}}`},
		{"prefill_rule unknown field", "rules", `{"action":"prefill_rule","params":{"name":"x","parser":"sshd","conditions":[{"field":"result","operator":"eq","value":"failed"}],"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30,"submit":true}}`},
		{"prefill_llm missing provider", "settings", `{"action":"prefill_llm","params":{"model":"m","timeout_seconds":30}}`},
		{"prefill_llm invalid provider", "settings", `{"action":"prefill_llm","params":{"provider":"bogus","model":"m","timeout_seconds":30}}`},
		{"prefill_llm empty model", "settings", `{"action":"prefill_llm","params":{"provider":"openai","model":"  ","timeout_seconds":30}}`},
		{"prefill_llm timeout out of range", "settings", `{"action":"prefill_llm","params":{"provider":"openai","model":"m","timeout_seconds":601}}`},
		{"prefill_llm custom missing base_url", "settings", `{"action":"prefill_llm","params":{"provider":"custom","model":"m","timeout_seconds":30}}`},
		{"prefill_llm custom invalid base_url", "settings", `{"action":"prefill_llm","params":{"provider":"custom","base_url":"ftp://bad.example/v1","model":"m","timeout_seconds":30}}`},
		{"prefill_llm unknown field", "settings", `{"action":"prefill_llm","params":{"provider":"openai","model":"m","timeout_seconds":30,"api_key":"sk-secret"}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePageActionForPage(tc.pageKey, tc.raw)
			if err == nil {
				t.Fatal("expected invalid page action to be rejected")
			}
			if !errors.Is(err, ErrInvalidToolCall) {
				t.Fatalf("error %v does not wrap ErrInvalidToolCall", err)
			}
		})
	}

	t.Run("overlong raw arguments", func(t *testing.T) {
		raw := `{"action":"navigate","params":{"page":"decisions","query":{"ip":"` + strings.Repeat("a", MaxPageActionArgumentsBytes) + `"}}}`
		_, err := ParsePageAction(raw)
		if !errors.Is(err, ErrInvalidToolCall) {
			t.Fatalf("error = %v, want ErrInvalidToolCall", err)
		}
	})
	t.Run("malformed JSON arguments", func(t *testing.T) {
		for _, raw := range []string{"", "not json", "[]", `{"action":"navigate"`, `{"action":"navigate","params":{"page":"overview"}} trailing`} {
			if _, err := ParsePageAction(raw); !errors.Is(err, ErrInvalidToolCall) {
				t.Fatalf("ParsePageAction(%q) error = %v, want ErrInvalidToolCall", raw, err)
			}
		}
	})
	t.Run("ValidatePageAction direct", func(t *testing.T) {
		action, err := ValidatePageAction("events", PageActionOpenEvent, json.RawMessage(`{"event_id":"ev-9"}`))
		if err != nil {
			t.Fatalf("ValidatePageAction: %v", err)
		}
		if action.Action != PageActionOpenEvent || !strings.Contains(action.Description, "ev-9") {
			t.Fatalf("action = %+v", action)
		}
	})
}

func TestPageActionFilterEnumAndURLValidation(t *testing.T) {
	bad := []struct {
		name string
		raw  string
	}{
		{"navigate decision bad status", `{"action":"navigate","params":{"page":"decisions","query":{"status":"banned"}}}`},
		{"navigate decision bad scope", `{"action":"navigate","params":{"page":"decisions","query":{"scope":"all"}}}`},
		{"set_filter events bad kind", `{"action":"set_filter","params":{"fields":{"kind":"unknown"}}}`},
		{"set_filter audit bad action", `{"action":"set_filter","params":{"fields":{"action":"destroy"}}}`},
		{"prefill_llm url without host", `{"action":"prefill_llm","params":{"provider":"custom","base_url":"https://","model":"m","timeout_seconds":10}}`},
	}
	for _, tc := range bad {
		if _, err := ParsePageAction(tc.raw); !errors.Is(err, ErrInvalidToolCall) {
			t.Errorf("%s: err = %v, want ErrInvalidToolCall", tc.name, err)
		}
	}
	for _, raw := range []string{
		`{"action":"set_filter","params":{"fields":{"status":""}}}`,
		`{"action":"prefill_llm","params":{"provider":"opencode-go","model":"m","timeout_seconds":10}}`,
		`{"action":"prefill_llm","params":{"provider":"command-code","model":"m","timeout_seconds":10}}`,
		`{"action":"prefill_llm","params":{"provider":"custom","base_url":"https://llm.example/v1","model":"m","timeout_seconds":10}}`,
	} {
		if _, err := ParsePageAction(raw); err != nil {
			t.Errorf("valid page action %s rejected: %v", raw, err)
		}
	}
}

func TestPageActionRejectedWhenPageDoesNotSupportAction(t *testing.T) {
	cases := []struct {
		pageKey string
		raw     string
	}{
		{"overview", `{"action":"prefill_llm","params":{"provider":"openai","model":"m","timeout_seconds":30}}`},
		{"servers", `{"action":"prefill_llm","params":{"provider":"openai","model":"m","timeout_seconds":30}}`},
		{"settings", `{"action":"prefill_ban","params":{"ip":"203.0.113.7","scope":"global","duration_seconds":600,"reason":"x"}}`},
		{"rules", `{"action":"open_event","params":{"event_id":"ev-1"}}`},
		{"decisions", `{"action":"prefill_rule","params":{"name":"x","parser":"sshd","conditions":[{"field":"result","operator":"eq","value":"failed"}],"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30}}`},
	}
	for _, tc := range cases {
		if _, err := ParsePageActionForPage(tc.pageKey, tc.raw); !errors.Is(err, ErrInvalidToolCall) {
			t.Errorf("page %s action accepted/rejected unexpectedly: %v", tc.pageKey, err)
		}
	}
	if !PageAllowsAction("overview", PageActionNavigate) || PageAllowsAction("overview", PageActionSetFilter) {
		t.Fatal("overview should allow navigate only")
	}
}

func TestPrefillRuleValidationMessages(t *testing.T) {
	validBase := func(conditions string) string {
		return `{"action":"prefill_rule","params":{"name":"x","parser":"sshd","conditions":` + conditions +
			`,"threshold":5,"window_seconds":60,"ban_seconds":3600,"scope":"local","max_bans_per_minute":30}}`
	}
	longSpacedIn := strings.Repeat("a", 500) + strings.Repeat(" ", 60) + "," + strings.Repeat(" ", 60) + strings.Repeat("b", 500)

	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "missing condition subfield",
			raw:  validBase(`[{"field":"result","operator":"eq"}]`),
			want: "prefill_rule.conditions[0] requires field, operator, and value",
		},
		{
			name: "empty condition list",
			raw:  validBase(`[]`),
			want: "prefill_rule.conditions must not be empty",
		},
		{
			name: "invalid in list reports index",
			raw:  validBase(`[{"field":"result","operator":"eq","value":"failed"},{"field":"user","operator":"in","value":"root,,admin"}]`),
			want: "prefill_rule.conditions[1].value has empty items",
		},
		{
			name: "protocol condition error is wrapped",
			raw:  validBase(`[{"field":"result","operator":"like","value":"failed"}]`),
			want: `prefill_rule.conditions[0]: invalid condition operator "like"`,
		},
		{
			name: "control char check runs before length checks",
			raw:  validBase(`[{"field":"result","operator":"eq","value":"fa\niled"}]`),
			want: "prefill_rule.conditions[0] must not contain control characters",
		},
		{
			name: "field too long",
			raw:  validBase(fmt.Sprintf(`[{"field":%q,"operator":"eq","value":"failed"}]`, strings.Repeat("f", 65))),
			want: "prefill_rule.conditions[0].field is invalid",
		},
		{
			name: "value length checked before in normalization",
			raw:  validBase(fmt.Sprintf(`[{"field":"user","operator":"in","value":%q}]`, longSpacedIn)),
			want: "prefill_rule.conditions[0].value is invalid",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePageActionForPage("rules", tc.raw)
			if err == nil {
				t.Fatal("expected invalid page action to be rejected")
			}
			if !errors.Is(err, ErrInvalidToolCall) {
				t.Fatalf("error %v does not wrap ErrInvalidToolCall", err)
			}
			want := "ai: invalid tool call: page_action: " + tc.want
			if err.Error() != want {
				t.Fatalf("error = %q, want %q", err.Error(), want)
			}
		})
	}
}
