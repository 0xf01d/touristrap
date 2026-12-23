package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProtocolCoverageToolCallAccessorsAndMessageText(t *testing.T) {
	nested := ToolCall{Name: "fallback", Arguments: "fallback args"}
	nested.Function = &struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	}{Name: "nested", Arguments: `{"x":1}`}
	if nested.CallName() != "nested" || nested.CallArguments() != `{"x":1}` {
		t.Fatalf("nested accessors returned %q, %q", nested.CallName(), nested.CallArguments())
	}
	flat := ToolCall{Name: "flat", Arguments: "{}"}
	if flat.CallName() != "flat" || flat.CallArguments() != "{}" {
		t.Fatalf("flat accessors returned %q, %q", flat.CallName(), flat.CallArguments())
	}

	raw := UpstreamMessage{rawText: "raw", Content: []UpstreamContent{{Text: "ignored"}}}
	if raw.Text() != "raw" {
		t.Fatalf("raw text = %q", raw.Text())
	}
	parts := UpstreamMessage{Content: []UpstreamContent{{Text: "one"}, {Text: "two"}}}
	if parts.Text() != "onetwo" {
		t.Fatalf("combined text = %q", parts.Text())
	}
}

func TestProtocolCoverageMessageTextContentParts(t *testing.T) {
	tests := []struct {
		name    string
		content any
		want    string
		wantErr string
	}{
		{name: "nil", content: nil, want: ""},
		{name: "string", content: "hello", want: "hello"},
		{name: "all supported text parts", content: []any{
			map[string]any{"type": "text", "text": "a"},
			map[string]any{"type": "input_text", "text": "b"},
			map[string]any{"type": "output_text", "text": "c"},
			map[string]any{"type": "text"},
		}, want: "abc"},
		{name: "empty parts", content: []any{}, want: ""},
		{name: "non object part", content: []any{"text"}, wantErr: "invalid content part"},
		{name: "unsupported part", content: []any{map[string]any{"type": "image", "text": "x"}}, wantErr: `unsupported content part "image"`},
		{name: "missing part type", content: []any{map[string]any{"text": "x"}}, wantErr: `unsupported content part ""`},
		{name: "wrong content type", content: 42, wantErr: "content must be a string or content-part array"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := messageText(tt.content)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("messageText = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestProtocolCoverageReasoningModeMappings(t *testing.T) {
	for _, effort := range []string{"", "none", "minimal", "low", "disabled"} {
		if got := reasoningMode(effort); got != "disabled" {
			t.Errorf("reasoningMode(%q) = %q", effort, got)
		}
	}
	for _, effort := range []string{"medium", "auto", "adaptive"} {
		if got := reasoningMode(effort); got != "adaptive" {
			t.Errorf("reasoningMode(%q) = %q", effort, got)
		}
	}
	for _, effort := range []string{"high", "xhigh", "unexpected"} {
		if got := reasoningMode(effort); got != "enabled" {
			t.Errorf("reasoningMode(%q) = %q", effort, got)
		}
	}
}

func TestProtocolCoverageBuildUpstreamRequestValidationAndRoles(t *testing.T) {
	validMessage := ChatMessage{Role: "user", Content: "hello"}
	for _, tt := range []struct {
		name    string
		req     ChatRequest
		wantErr string
	}{
		{name: "missing model", req: ChatRequest{Messages: []ChatMessage{validMessage}}, wantErr: "model and messages are required"},
		{name: "missing messages", req: ChatRequest{Model: "model"}, wantErr: "model and messages are required"},
		{name: "too many messages", req: ChatRequest{Model: "model", Messages: make([]ChatMessage, 257)}, wantErr: "too many messages or tools"},
		{name: "too many tools", req: ChatRequest{Model: "model", Messages: []ChatMessage{validMessage}, Tools: make([]Tool, 65)}, wantErr: "too many messages or tools"},
		{name: "message content error", req: ChatRequest{Model: "model", Messages: []ChatMessage{{Role: "user", Content: 1}}}, wantErr: "content must be"},
		{name: "invalid tool arguments", req: ChatRequest{Model: "model", Messages: []ChatMessage{{Role: "assistant", ToolCalls: []ToolCall{{ID: "call", Name: "tool", Arguments: "not-json"}}}}}, wantErr: "invalid assistant tool arguments"},
		{name: "tool result missing id", req: ChatRequest{Model: "model", Messages: []ChatMessage{{Role: "tool", Content: "result"}}}, wantErr: "tool result missing tool_call_id"},
		{name: "unsupported role", req: ChatRequest{Model: "model", Messages: []ChatMessage{{Role: "other", Content: "x"}}}, wantErr: `unsupported role "other"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := BuildUpstreamRequest(tt.req)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}

	t.Run("tool result without known call", func(t *testing.T) {
		req := ChatRequest{Model: "model", Messages: []ChatMessage{{Role: "tool", ToolCallID: "unknown", Content: "result"}}}
		up, err := BuildUpstreamRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(up.Messages[0].Text(), `"tool_call_id":"unknown"`) || strings.Contains(up.Messages[0].Text(), `"name"`) {
			t.Fatalf("unexpected tool result: %q", up.Messages[0].Text())
		}
	})
}

func TestProtocolCoverageBuildUpstreamRequestToolSchemasAndReminders(t *testing.T) {
	t.Run("marshal tool schema error", func(t *testing.T) {
		req := ChatRequest{
			Model:    "model",
			Messages: []ChatMessage{{Role: "user", Content: "hello"}},
			Tools: []Tool{{Type: "function", Function: FunctionDef{
				Name:       "bad",
				Parameters: map[string]any{"unsupported": make(chan int)},
			}}},
		}
		if _, err := BuildUpstreamRequest(req); err == nil || !strings.Contains(err.Error(), "unsupported type") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("developer and flat assistant tool call", func(t *testing.T) {
		req := ChatRequest{
			Model: "model",
			Messages: []ChatMessage{
				{Role: "developer", Content: "developer instructions"},
				{Role: "assistant", Content: nil, ToolCalls: []ToolCall{{ID: "flat", Name: "lookup", Arguments: `{"q":"x"}`}}},
				{Role: "tool", ToolCallID: "flat", Content: "result"},
			},
			Tools: []Tool{{Type: "function", Function: FunctionDef{Name: "lookup", Parameters: map[string]any{"type": "object"}}}},
		}
		up, err := BuildUpstreamRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(up.SystemPrompt.Instructions, "developer instructions") {
			t.Fatalf("system prompt = %q", up.SystemPrompt.Instructions)
		}
		assistant := up.Messages[0].Text()
		if !strings.Contains(assistant, `"status":"continue"`) || !strings.Contains(assistant, `"name":"lookup"`) {
			t.Fatalf("assistant = %q", assistant)
		}
		tool := up.Messages[1].Text()
		if !strings.Contains(tool, `"name":"lookup"`) {
			t.Fatalf("tool result did not retain call name: %q", tool)
		}
		if got := up.Messages[len(up.Messages)-1].Text(); got != afterToolReminder {
			t.Fatalf("reminder = %q", got)
		}
	})

	t.Run("first reminder after user", func(t *testing.T) {
		req := ChatRequest{
			Model:    "model",
			Messages: []ChatMessage{{Role: "user", Content: "hello"}},
			Tools:    []Tool{{Type: "function", Function: FunctionDef{Name: "lookup"}}},
		}
		up, err := BuildUpstreamRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		if got := up.Messages[len(up.Messages)-1].Text(); got != firstReminder {
			t.Fatalf("reminder = %q", got)
		}
	})
}

func TestProtocolCoverageParseToolReplyValidation(t *testing.T) {
	tool := Tool{Type: "function", Function: FunctionDef{Name: "work", Parameters: map[string]any{
		"type":                 "object",
		"properties":           map[string]any{"value": map[string]any{"type": "string"}},
		"required":             []any{"value"},
		"additionalProperties": false,
	}}}
	valid := func(status, calls string) []byte {
		return []byte(`{"content":"","status":"` + status + `","tool_calls":` + calls + `}`)
	}

	t.Run("empty and oversized", func(t *testing.T) {
		if _, err := ParseToolReply(nil, nil); err == nil || !strings.Contains(err.Error(), "empty or oversized") {
			t.Fatalf("empty error = %v", err)
		}
		if _, err := ParseToolReply(make([]byte, int(defaultMaxUpstream)+1), nil); err == nil || !strings.Contains(err.Error(), "empty or oversized") {
			t.Fatalf("oversized error = %v", err)
		}
	})

	t.Run("status and call count", func(t *testing.T) {
		if _, err := ParseToolReply(valid("invalid", `[]`), nil); err == nil || err.Error() != "invalid status" {
			t.Fatalf("status error = %v", err)
		}
		calls := make([]string, 17)
		for i := range calls {
			calls[i] = `{"name":"work","arguments":{"value":"x"}}`
		}
		if _, err := ParseToolReply(valid("continue", `[`+strings.Join(calls, ",")+`]`), []Tool{tool}); err == nil || err.Error() != "too many tool calls" {
			t.Fatalf("call count error = %v", err)
		}
	})

	t.Run("invalid definitions", func(t *testing.T) {
		for _, invalid := range []Tool{{Type: "other", Function: FunctionDef{Name: "work"}}, {Type: "function"}} {
			if _, err := ParseToolReply(valid("done", `[]`), []Tool{invalid}); err == nil || err.Error() != "invalid tool definition" {
				t.Fatalf("definition error = %v", err)
			}
		}
	})

	t.Run("unknown tool", func(t *testing.T) {
		input := valid("continue", `[{"name":"missing","arguments":{}}]`)
		if _, err := ParseToolReply(input, []Tool{tool}); err == nil || err.Error() != `unknown tool "missing"` {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("argument validation error", func(t *testing.T) {
		input := valid("continue", `[{"name":"work","arguments":{"value":1}}]`)
		if _, err := ParseToolReply(input, []Tool{tool}); err == nil || !strings.Contains(err.Error(), `tool work: argument "value": expected string`) {
			t.Fatalf("argument error = %v", err)
		}
	})

	t.Run("status and tool call consistency", func(t *testing.T) {
		if _, err := ParseToolReply(valid("continue", `[]`), []Tool{tool}); err == nil || err.Error() != "continue status requires a tool call" {
			t.Fatalf("continue error = %v", err)
		}
		for _, status := range []string{"done", "ask"} {
			input := valid(status, `[{"name":"work","arguments":{"value":"x"}}]`)
			if _, err := ParseToolReply(input, []Tool{tool}); err == nil || err.Error() != "done/ask status cannot include tool calls" {
				t.Fatalf("%s error = %v", status, err)
			}
		}
	})

	t.Run("ask without calls succeeds", func(t *testing.T) {
		reply, err := ParseToolReply(valid("ask", `[]`), []Tool{tool})
		if err != nil || reply.Status != "ask" {
			t.Fatalf("reply = %+v, error = %v", reply, err)
		}
	})
}

func TestProtocolCoverageValidateArgumentsSchemas(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		schema  map[string]any
		wantErr string
	}{
		{name: "nil schema defaults to object", data: `{"x":1}`, schema: nil},
		{name: "empty schema defaults to object", data: `{}`, schema: map[string]any{}},
		{name: "incomplete JSON", data: `{"x":`, schema: nil, wantErr: "arguments are not complete JSON"},
		{name: "not an object", data: `[]`, schema: nil, wantErr: "arguments must be an object"},
		{name: "unsupported root schema", data: `{}`, schema: map[string]any{"type": "array"}, wantErr: "only object argument schemas are supported"},
		{name: "missing required", data: `{}`, schema: map[string]any{"required": []any{"needed"}}, wantErr: `missing required argument "needed"`},
		{name: "non string required key", data: `{"":"present"}`, schema: map[string]any{"required": []any{1}}},
		{name: "unexpected additional property", data: `{"extra":true}`, schema: map[string]any{"additionalProperties": false, "properties": map[string]any{}}, wantErr: `unexpected argument "extra"`},
		{name: "additional property allowed by default", data: `{"extra":true}`, schema: map[string]any{"properties": map[string]any{}}},
		{name: "additional property explicitly allowed", data: `{"extra":true}`, schema: map[string]any{"additionalProperties": true, "properties": map[string]any{}}},
		{name: "non object property definition ignored", data: `{"x":1}`, schema: map[string]any{"properties": map[string]any{"x": "string"}}},
		{name: "absent optional property ignored", data: `{}`, schema: map[string]any{"properties": map[string]any{"x": map[string]any{"type": "string"}}}},
		{name: "property type error", data: `{"x":1}`, schema: map[string]any{"properties": map[string]any{"x": map[string]any{"type": "string"}}}, wantErr: `argument "x": expected string`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateArguments([]byte(tt.data), tt.schema)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestProtocolCoverageValidateTypeSchemaTypes(t *testing.T) {
	valid := []struct {
		name    string
		value   any
		rawType any
	}{
		{name: "missing type", value: 1, rawType: nil},
		{name: "non string type", value: 1, rawType: 1},
		{name: "any", value: 1, rawType: "any"},
		{name: "string", value: "x", rawType: "string"},
		{name: "number", value: json.Number("1.5"), rawType: "number"},
		{name: "integer", value: json.Number("12"), rawType: "integer"},
		{name: "boolean", value: true, rawType: "boolean"},
		{name: "object", value: map[string]any{}, rawType: "object"},
		{name: "array", value: []any{}, rawType: "array"},
		{name: "null", value: nil, rawType: "null"},
	}
	for _, tt := range valid {
		t.Run("valid "+tt.name, func(t *testing.T) {
			if err := validateType(tt.value, tt.rawType); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}

	invalid := []struct {
		name    string
		value   any
		rawType any
		wantErr string
	}{
		{name: "string", value: 1, rawType: "string", wantErr: "expected string"},
		{name: "number", value: "1", rawType: "number", wantErr: "expected number"},
		{name: "integer type", value: "1", rawType: "integer", wantErr: "expected integer"},
		{name: "integer decimal", value: json.Number("1.0"), rawType: "integer", wantErr: "expected integer"},
		{name: "integer exponent", value: json.Number("1e3"), rawType: "integer", wantErr: "expected integer"},
		{name: "boolean", value: "true", rawType: "boolean", wantErr: "expected boolean"},
		{name: "object", value: []any{}, rawType: "object", wantErr: "expected object"},
		{name: "array", value: map[string]any{}, rawType: "array", wantErr: "expected array"},
		{name: "null", value: false, rawType: "null", wantErr: "expected null"},
		{name: "unsupported", value: nil, rawType: "tuple", wantErr: `unsupported schema type "tuple"`},
	}
	for _, tt := range invalid {
		t.Run("invalid "+tt.name, func(t *testing.T) {
			err := validateType(tt.value, tt.rawType)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
