package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type approvalStore struct {
	assetMockStore
	source, reason string
}

func (s *approvalStore) AddTaskScope(_ context.Context, _ int64, _, _, reason, source string) (bool, error) {
	s.source = source
	s.reason = reason
	return source == "agent", nil
}
func TestConversationalScopeApproval(t *testing.T) {
	s := &approvalStore{}
	tool := makeAddTaskScope(s, 1)
	r, err := tool.Run(context.Background(), json.RawMessage(`{"kind":"subdomain","value":"docs.example.com","reason":"research"}`))
	if err != nil || r.IsError || s.source != "agent" || !strings.Contains(r.Content, `"pending":true`) {
		t.Fatalf("unapproved addition: %+v %v", r, err)
	}
	r, err = tool.Run(context.Background(), json.RawMessage(`{"kind":"subdomain","value":"docs.example.com","reason":"research","user_approval":"Yes, add docs.example.com","approval_reference":"conversation/test/message/42"}`))
	if err != nil || r.IsError || s.source != "manual" || strings.Contains(r.Content, `"pending":true`) || !strings.Contains(s.reason, "message/42") {
		t.Fatalf("approved addition: %+v %v source=%s reason=%s", r, err, s.source, s.reason)
	}
	for _, input := range []string{`{"user_approval":"yes"}`, `{"approval_reference":"42"}`} {
		r, _ = tool.Run(context.Background(), json.RawMessage(input))
		if !r.IsError {
			t.Fatal("accepted partial approval", input)
		}
	}
}
func TestScopeFailureIsActionable(t *testing.T) {
	r := scopeApprovalRequired("outside.example", "not matched")
	if !r.IsError {
		t.Fatal("should not execute before approval")
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
		t.Fatal(err)
	}
	if out["code"] != "scope_approval_required" || out["next_tool"] != "add_task_scope" || out["target"] != "outside.example" {
		t.Fatal(out)
	}
}
