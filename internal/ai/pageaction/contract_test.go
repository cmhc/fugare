package pageaction

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type pageActionsContract struct {
	Vocabulary        []string            `json:"vocabulary"`
	Limits            pageActionLimits    `json:"limits"`
	FilterWhitelists  map[string][]string `json:"filterWhitelists"`
	FilterFieldLabels map[string]string   `json:"filterFieldLabels"`
	FilterCases       []struct {
		PageKey string            `json:"pageKey"`
		Fields  map[string]string `json:"fields"`
		Valid   bool              `json:"valid"`
	} `json:"filterCases"`
}

type pageActionLimits struct {
	MaxPerReply       int `json:"maxPerReply"`
	MaxArgumentsBytes int `json:"maxArgumentsBytes"`
	MaxQueryKeys      int `json:"maxQueryKeys"`
	MaxKeyBytes       int `json:"maxKeyBytes"`
	MaxValueBytes     int `json:"maxValueBytes"`
	MaxIDBytes        int `json:"maxIDBytes"`
	MaxReasonBytes    int `json:"maxReasonBytes"`
}

type pageActionsContractFile struct {
	PageActions pageActionsContract `json:"pageActions"`
}

func loadPageActionsContract(t *testing.T) pageActionsContract {
	t.Helper()
	data, err := os.ReadFile("../../../contracts/go-js-contract.json")
	if err != nil {
		t.Fatalf("read shared contract: %v", err)
	}
	var contract pageActionsContractFile
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatalf("decode shared contract: %v", err)
	}
	if len(contract.PageActions.Vocabulary) == 0 {
		t.Fatal("shared contract has no page action vocabulary")
	}
	return contract.PageActions
}

func sortedStrings(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func TestPageActionsContract(t *testing.T) {
	contract := loadPageActionsContract(t)

	gotActions := make([]string, 0, len(validPageActions))
	for action := range validPageActions {
		gotActions = append(gotActions, action)
	}
	if !reflect.DeepEqual(sortedStrings(gotActions), sortedStrings(contract.Vocabulary)) {
		t.Fatalf("validPageActions = %v, contract vocabulary = %v", sortedStrings(gotActions), sortedStrings(contract.Vocabulary))
	}
	actionConstants := map[string]string{
		"PageActionNavigate":       PageActionNavigate,
		"PageActionSetFilter":      PageActionSetFilter,
		"PageActionOpenEvent":      PageActionOpenEvent,
		"PageActionPrefillBan":     PageActionPrefillBan,
		"PageActionOpenRuleEditor": PageActionOpenRuleEditor,
		"PageActionPrefillRule":    PageActionPrefillRule,
		"PageActionPrefillLLM":     PageActionPrefillLLM,
	}
	if len(actionConstants) != len(contract.Vocabulary) {
		t.Fatalf("action constants count = %d, contract vocabulary count = %d", len(actionConstants), len(contract.Vocabulary))
	}
	for name, value := range actionConstants {
		if !IsValidPageAction(value) {
			t.Errorf("%s = %q is not accepted by IsValidPageAction", name, value)
		}
	}
	for action := range validPageActions {
		if !IsValidPageAction(action) {
			t.Errorf("IsValidPageAction(%q) = false, want true", action)
		}
	}
	if IsValidPageAction("ban_ip") || IsValidPageAction("NAVIGATE") {
		t.Fatal("IsValidPageAction accepted an action outside the contract")
	}

	if MaxPageActionsPerReply != contract.Limits.MaxPerReply ||
		MaxPageActionArgumentsBytes != contract.Limits.MaxArgumentsBytes ||
		MaxPageActionQueryKeys != contract.Limits.MaxQueryKeys ||
		MaxPageActionKeyBytes != contract.Limits.MaxKeyBytes ||
		MaxPageActionValueBytes != contract.Limits.MaxValueBytes ||
		MaxPageActionIDBytes != contract.Limits.MaxIDBytes ||
		MaxPageActionReasonBytes != contract.Limits.MaxReasonBytes {
		t.Fatalf("page action limits differ from contract: got {%d %d %d %d %d %d %d}, contract %+v",
			MaxPageActionsPerReply,
			MaxPageActionArgumentsBytes,
			MaxPageActionQueryKeys,
			MaxPageActionKeyBytes,
			MaxPageActionValueBytes,
			MaxPageActionIDBytes,
			MaxPageActionReasonBytes,
			contract.Limits,
		)
	}

	gotWhitelists := make(map[string][]string, len(pageFilterWhitelists))
	for page, fields := range pageFilterWhitelists {
		list := make([]string, 0, len(fields))
		for field := range fields {
			list = append(list, field)
		}
		gotWhitelists[page] = sortedStrings(list)
	}
	wantWhitelists := make(map[string][]string, len(contract.FilterWhitelists))
	for page, fields := range contract.FilterWhitelists {
		wantWhitelists[page] = sortedStrings(fields)
	}
	if !reflect.DeepEqual(gotWhitelists, wantWhitelists) {
		t.Fatalf("pageFilterWhitelists = %v, contract = %v", gotWhitelists, wantWhitelists)
	}

	gotAllFields := make([]string, 0, len(allPageFilterFields))
	for field := range allPageFilterFields {
		gotAllFields = append(gotAllFields, field)
	}
	wantAllFieldsSet := make(map[string]struct{})
	for _, fields := range contract.FilterWhitelists {
		for _, field := range fields {
			wantAllFieldsSet[field] = struct{}{}
		}
	}
	wantAllFields := make([]string, 0, len(wantAllFieldsSet))
	for field := range wantAllFieldsSet {
		wantAllFields = append(wantAllFields, field)
	}
	if !reflect.DeepEqual(sortedStrings(gotAllFields), sortedStrings(wantAllFields)) {
		t.Fatalf("allPageFilterFields = %v, contract whitelist union = %v", sortedStrings(gotAllFields), sortedStrings(wantAllFields))
	}
	if !reflect.DeepEqual(pageFilterFieldLabels, contract.FilterFieldLabels) {
		t.Fatalf("pageFilterFieldLabels = %v, contract = %v", pageFilterFieldLabels, contract.FilterFieldLabels)
	}

	for _, tc := range contract.FilterCases {
		raw, err := json.Marshal(map[string]any{"fields": tc.Fields})
		if err != nil {
			t.Fatalf("marshal filter case %s: %v", tc.PageKey, err)
		}
		_, err = ValidatePageAction(tc.PageKey, PageActionSetFilter, json.RawMessage(raw))
		if (err == nil) != tc.Valid {
			t.Errorf("filter case page=%s fields=%v: err = %v, want valid=%v", tc.PageKey, tc.Fields, err, tc.Valid)
		}
	}
}

func TestPageActionLimitsContractBehavior(t *testing.T) {
	contract := loadPageActionsContract(t)

	t.Run("arguments bytes", func(t *testing.T) {
		raw := `{"action":"navigate","params":{"page":"decisions","query":{"ip":"` +
			strings.Repeat("a", contract.Limits.MaxArgumentsBytes) + `"}}}`
		if _, err := ParsePageAction(raw); err == nil {
			t.Fatal("overlong raw arguments accepted")
		}
	})
	t.Run("query value bytes", func(t *testing.T) {
		raw, err := json.Marshal(map[string]any{
			"fields": map[string]string{"ip": strings.Repeat("v", contract.Limits.MaxValueBytes+1)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ValidatePageAction("decisions", PageActionSetFilter, raw); err == nil {
			t.Fatal("overlong query value accepted")
		}
	})
	t.Run("id bytes", func(t *testing.T) {
		raw, err := json.Marshal(map[string]any{
			"event_id": strings.Repeat("i", contract.Limits.MaxIDBytes+1),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ValidatePageAction("events", PageActionOpenEvent, raw); err == nil {
			t.Fatal("overlong event id accepted")
		}
	})
	t.Run("reason bytes", func(t *testing.T) {
		raw, err := json.Marshal(map[string]any{
			"ip":               "203.0.113.7",
			"scope":            "local",
			"server_id":        "srv-1",
			"duration_seconds": 60,
			"reason":           strings.Repeat("r", contract.Limits.MaxReasonBytes+1),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ValidatePageAction("decisions", PageActionPrefillBan, raw); err == nil {
			t.Fatal("overlong prefill_ban reason accepted")
		}
	})
}
