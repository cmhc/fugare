package protocol

import (
	"strings"
	"testing"
)

func TestAgentUpdateMessagesAndValidation(t *testing.T) {
	if !IsCenterToAgentType(TypeAgentUpdate) || !IsAgentToCenterType(TypeAgentUpdateResult) {
		t.Fatal("agent update message types are not registered in the right direction")
	}
	for _, req := range []AgentUpdateRequest{
		{},
		{RequestID: " "},
		{RequestID: strings.Repeat("a", 129)},
		{RequestID: "bad\nid"},
	} {
		if err := req.Validate(); err == nil {
			t.Errorf("AgentUpdateRequest %+v: expected validation error", req)
		}
	}
	if err := (AgentUpdateRequest{RequestID: "req-1"}).Validate(); err != nil {
		t.Fatalf("valid AgentUpdateRequest: %v", err)
	}

	valid := AgentUpdateResult{RequestID: "req-1", Status: AgentUpdateStatusUpdated, Message: "updated a -> b"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid AgentUpdateResult: %v", err)
	}
	for name, res := range map[string]AgentUpdateResult{
		"empty request": {Status: AgentUpdateStatusUpdated},
		"bad status":    {RequestID: "req-1", Status: "done"},
		"bad message":   {RequestID: "req-1", Status: AgentUpdateStatusFailed, Message: "bad\nline"},
		"long message":  {RequestID: "req-1", Status: AgentUpdateStatusFailed, Message: strings.Repeat("x", MaxAgentUpdateMessageBytes+1)},
	} {
		if err := res.Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}
