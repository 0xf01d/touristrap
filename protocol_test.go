package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildUpstreamRequestWithTools(t *testing.T) {
	body := []byte(`{
		"model":"deepseek-v4-1-flash-uncensored",
		"messages":[
			{"role":"system","content":"Be concise."},
			{"role":"user","content":"Read a.txt"},
			{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"read","arguments":"{\"path\":\"a.txt\"}"}}]},
			{"role":"tool","tool_call_id":"call_1","content":"hello"}
		],
		"tools":[{"type":"function","function":{"name":"read","description":"Read a file","parameters":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}}],
		"reasoning_effort":"low"
	}`)
	var req ChatRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	up, err := BuildUpstreamRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if up.ModelID != req.Model || up.ReasoningMode != "disabled" {
		t.Fatalf("wrong model/reasoning: %+v", up)
	}
	if !strings.Contains(up.SystemPrompt.Instructions, "Be concise.") || !strings.Contains(up.SystemPrompt.Instructions, "Return ONLY one valid JSON object") {
		t.Fatalf("system prompt missing instructions/tool contract: %q", up.SystemPrompt.Instructions)
	}
	if !strings.Contains(up.SystemPrompt.Instructions, `"name":"read"`) {
		t.Fatalf("tool schema missing: %q", up.SystemPrompt.Instructions)
	}
	if len(up.Messages) != 4 { // system is separate; user, assistant, tool, reminder
		t.Fatalf("got %d messages, want 4", len(up.Messages))
	}
	assistant := up.Messages[1].Text()
	if !strings.Contains(assistant, `"tool_calls"`) || !strings.Contains(assistant, `"call_1"`) {
		t.Fatalf("assistant history not envelope-encoded: %q", assistant)
	}
	tool := up.Messages[2].Text()
	if !strings.Contains(tool, `"tool_result"`) || !strings.Contains(tool, `"call_1"`) || !strings.Contains(tool, "hello") {
		t.Fatalf("tool result not encoded: %q", tool)
	}
	last := up.Messages[len(up.Messages)-1].Text()
	if !strings.Contains(last, "Reply with exactly one JSON object") {
		t.Fatalf("format reminder missing: %q", last)
	}
	if len(up.Tools) != 0 || len(up.ClientTools) != 0 {
		t.Fatal("native Venice tools must stay empty")
	}
}

func TestParseToolReplyStrictAndSchemas(t *testing.T) {
	tools := []Tool{{
		Type: "function",
		Function: FunctionDef{Name: "write", Parameters: map[string]any{
			"type":       "object",
			"properties": map[string]any{"path": map[string]any{"type": "string"}, "content": map[string]any{"type": "string"}},
			"required":   []any{"path", "content"},
		}},
	}}
	valid := `{"content":"","status":"continue","tool_calls":[{"name":"write","arguments":{"path":"a.txt","content":"hello"}}]}`
	reply, err := ParseToolReply([]byte(valid), tools)
	if err != nil {
		t.Fatalf("valid reply rejected: %v", err)
	}
	if len(reply.ToolCalls) != 1 || reply.ToolCalls[0].Name != "write" {
		t.Fatalf("wrong calls: %+v", reply)
	}
	if reply.ToolCalls[0].ID == "" || string(reply.ToolCalls[0].Arguments) != `{"content":"hello","path":"a.txt"}` {
		t.Fatalf("call not normalized: %+v", reply.ToolCalls[0])
	}

	bad := []string{
		`{"content":"","status":"continue","tool_calls":[{"name":"write","arguments":{"path":"a.txt","content":"half`,
		`{"content":"","status":"continue","tool_calls":[{"name":"write","arguments":{"path":"a.txt"}}]}`,
		`{"content":"","status":"continue","tool_calls":[{"name":"unknown","arguments":{}}]}`,
		`{"__proto__":{"tool_calls":[{"name":"write","arguments":{"path":"a","content":"x"}}]}}`,
		`{"content":"","status":"continue","tool_calls":[{"name":"write","arguments":{"path":123,"content":"x"}}]}`,
		`{"content":"","status":"done","tool_calls":[]} trailing-garbage`,
		`{"content":"first","content":"second","status":"done","tool_calls":[]}`,
		`{"content":"","status":"done","tool_calls":[]} {"status":"done"}`,
	}
	for _, input := range bad {
		if _, err := ParseToolReply([]byte(input), tools); err == nil {
			t.Errorf("unsafe reply accepted: %s", input)
		}
	}
}

func TestParseToolReplyDone(t *testing.T) {
	reply, err := ParseToolReply([]byte(`{"content":"finished","status":"done","tool_calls":[]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Content != "finished" || reply.Status != "done" || len(reply.ToolCalls) != 0 {
		t.Fatalf("wrong done reply: %+v", reply)
	}
}
