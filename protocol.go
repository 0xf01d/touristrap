package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const toolPrompt = `You are connected to an external agent that executes tools on the user's computer. These tools ARE called directly by name in tool_calls; they are NOT Venice server tools.
Return ONLY one valid JSON object, without markdown fences and without any text outside JSON, with this exact shape:
{"content":"text for the user, or an empty string","status":"continue","tool_calls":[{"name":"exact tool name","arguments":{}}]}
"status" is required and is one of:
- "continue": the request needs more work from you. tool_calls must then contain the next tool call(s).
- "done": the whole request is finished; "content" is your final answer and tool_calls is [].
- "ask": you need a decision or information that only the user can give; "content" is the question and tool_calls is [].
To request a tool, put its name and arguments in tool_calls and STOP; the agent executes it and sends a tool result in the next user message. Never invent tool results.
"arguments" is always a JSON object. Close every object and properly escape strings.
Do not end a turn by describing what you are about to do: do it now with tool_calls and "status":"continue".`

const firstReminder = `Reply with exactly one JSON object and nothing else, with "status". If the task needs files, a command or a search, call those tools in tool_calls now with "status":"continue" - do not answer yet.`
const afterToolReminder = `Reply with exactly one JSON object and nothing else. If more work is needed, call the next tool now with "status":"continue". Only when the whole request is finished answer with "status":"done" and "tool_calls":[]; use "status":"ask" only for a question the user must answer.`

type ChatRequest struct {
	Model           string        `json:"model"`
	Messages        []ChatMessage `json:"messages"`
	Tools           []Tool        `json:"tools"`
	ToolChoice      any           `json:"tool_choice"`
	ReasoningEffort string        `json:"reasoning_effort"`
	Stream          bool          `json:"stream"`
	Temperature     *float64      `json:"temperature"`
	TopP            *float64      `json:"top_p"`
	MaxTokens       *int          `json:"max_tokens"`
}

type ChatMessage struct {
	Role       string     `json:"role"`
	Content    any        `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	Name       string     `json:"name,omitempty"`
}

type Tool struct {
	Type     string      `json:"type"`
	Function FunctionDef `json:"function"`
}

type FunctionDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Name     string `json:"name,omitempty"`
	Function *struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function,omitempty"`
	Arguments string `json:"arguments,omitempty"`
}

func (c ToolCall) CallName() string {
	if c.Function != nil {
		return c.Function.Name
	}
	return c.Name
}

func (c ToolCall) CallArguments() string {
	if c.Function != nil {
		return c.Function.Arguments
	}
	return c.Arguments
}

type UpstreamRequest struct {
	ModelID       string            `json:"modelId"`
	SystemPrompt  SystemPrompt      `json:"systemPrompt"`
	Messages      []UpstreamMessage `json:"messages"`
	Tools         []any             `json:"tools"`
	ClientTools   []any             `json:"clientTools"`
	ReasoningMode string            `json:"reasoningMode"`
}

type SystemPrompt struct {
	Instructions string `json:"instructions"`
}

type UpstreamMessage struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Status  string            `json:"status"`
	Role    string            `json:"role"`
	Content []UpstreamContent `json:"content"`
	rawText string
}

type UpstreamContent struct {
	Type        string `json:"type"`
	Text        string `json:"text"`
	Annotations []any  `json:"annotations"`
}

func (m UpstreamMessage) Text() string {
	if m.rawText != "" {
		return m.rawText
	}
	var b strings.Builder
	for _, part := range m.Content {
		b.WriteString(part.Text)
	}
	return b.String()
}

func BuildUpstreamRequest(req ChatRequest) (UpstreamRequest, error) {
	if req.Model == "" || len(req.Messages) == 0 {
		return UpstreamRequest{}, errors.New("model and messages are required")
	}
	if len(req.Messages) > 256 || len(req.Tools) > 64 {
		return UpstreamRequest{}, errors.New("too many messages or tools")
	}
	var out UpstreamRequest
	if err := ValidateToolChoice(req.ToolChoice, req.Tools); err != nil {
		return out, err
	}
	out.ModelID = req.Model
	out.Tools = []any{}
	out.ClientTools = []any{}
	out.ReasoningMode = reasoningMode(req.ReasoningEffort)
	var system []string
	if len(req.Tools) > 0 {
		schema, err := json.Marshal(req.Tools)
		if err != nil {
			return out, err
		}
		system = append(system, toolPrompt+"\nAvailable tools and JSON schemas:\n"+string(schema))
	}
	messages := make([]UpstreamMessage, 0, len(req.Messages)+1)
	lastRole := ""
	callNames := make(map[string]string)
	for _, msg := range req.Messages {
		text, err := messageText(msg.Content)
		if err != nil {
			return out, err
		}
		switch msg.Role {
		case "system", "developer":
			system = append(system, text)
			continue
		case "user":
			messages = append(messages, newUpstreamMessage("user", text))
		case "assistant":
			envelope := map[string]any{"content": text, "status": "done", "tool_calls": []any{}}
			if len(msg.ToolCalls) > 0 {
				envelope["status"] = "continue"
				calls := make([]map[string]any, 0, len(msg.ToolCalls))
				for _, call := range msg.ToolCalls {
					callNames[call.ID] = call.CallName()
					var args any
					if err := json.Unmarshal([]byte(call.CallArguments()), &args); err != nil {
						return out, fmt.Errorf("invalid assistant tool arguments: %w", err)
					}
					calls = append(calls, map[string]any{"id": call.ID, "name": call.CallName(), "arguments": args})
				}
				envelope["tool_calls"] = calls
			}
			encoded, _ := json.Marshal(envelope)
			messages = append(messages, newUpstreamMessage("assistant", string(encoded)))
		case "tool":
			if msg.ToolCallID == "" {
				return out, errors.New("tool result missing tool_call_id")
			}
			result := map[string]any{"tool_call_id": msg.ToolCallID, "content": text}
			if name := callNames[msg.ToolCallID]; name != "" {
				result["name"] = name
			}
			encoded, _ := json.Marshal(map[string]any{"tool_result": result})
			messages = append(messages, newUpstreamMessage("user", string(encoded)))
		default:
			return out, fmt.Errorf("unsupported role %q", msg.Role)
		}
		lastRole = msg.Role
	}
	if len(req.Tools) > 0 {
		reminder := firstReminder
		if lastRole == "tool" {
			reminder = afterToolReminder
		}
		messages = append(messages, newUpstreamMessage("user", reminder))
	}
	out.SystemPrompt.Instructions = strings.Join(system, "\n\n")
	out.Messages = messages
	return out, nil
}

func toolChoiceName(choice any) (mode, name string, err error) {
	switch value := choice.(type) {
	case nil:
		return "auto", "", nil
	case string:
		if value != "auto" && value != "none" && value != "required" {
			return "", "", fmt.Errorf("unsupported tool_choice %q", value)
		}
		return value, "", nil
	case map[string]any:
		typ, _ := value["type"].(string)
		if typ != "function" || len(value) != 2 {
			return "", "", errors.New("tool_choice object must contain only type:function and function")
		}
		function, ok := value["function"].(map[string]any)
		if !ok || len(function) != 1 {
			return "", "", errors.New("invalid named tool_choice")
		}
		name, ok = function["name"].(string)
		if !ok || name == "" {
			return "", "", errors.New("named tool_choice requires a function name")
		}
		return "named", name, nil
	default:
		return "", "", errors.New("tool_choice must be auto, none, required, or a named function")
	}
}

func ValidateToolChoice(choice any, tools []Tool) error {
	mode, name, err := toolChoiceName(choice)
	if err != nil {
		return err
	}
	if mode == "none" && len(tools) == 0 {
		return nil
	}
	if mode == "none" || mode == "auto" || mode == "required" {
		if mode == "required" && len(tools) == 0 {
			return errors.New("tool_choice required needs at least one tool")
		}
		return nil
	}
	for _, tool := range tools {
		if tool.Type == "function" && tool.Function.Name == name {
			return nil
		}
	}
	return fmt.Errorf("named tool_choice %q is not advertised", name)
}

func EnforceToolChoice(choice any, reply ToolReply) error {
	mode, name, err := toolChoiceName(choice)
	if err != nil {
		return err
	}
	calls := len(reply.ToolCalls)
	switch mode {
	case "none":
		if calls != 0 {
			return errors.New("model called a tool despite tool_choice none")
		}
	case "required":
		if calls == 0 {
			return errors.New("model returned no tool despite tool_choice required")
		}
	case "named":
		if calls == 0 {
			return fmt.Errorf("model returned no tool despite named tool_choice %q", name)
		}
		for _, call := range reply.ToolCalls {
			if call.Name != name {
				return fmt.Errorf("model called %q despite named tool_choice %q", call.Name, name)
			}
		}
	}
	return nil
}

func newUpstreamMessage(role, text string) UpstreamMessage {
	return UpstreamMessage{
		ID: rand.Text(), Type: "message", Status: "completed", Role: role,
		Content: []UpstreamContent{{Type: "output_text", Text: text, Annotations: []any{}}}, rawText: text,
	}
}

func messageText(content any) (string, error) {
	switch v := content.(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	case []any:
		var b strings.Builder
		for _, item := range v {
			part, ok := item.(map[string]any)
			if !ok {
				return "", errors.New("invalid content part")
			}
			typ, _ := part["type"].(string)
			switch typ {
			case "text", "input_text", "output_text":
				text, _ := part["text"].(string)
				b.WriteString(text)
			default:
				return "", fmt.Errorf("unsupported content part %q", typ)
			}
		}
		return b.String(), nil
	default:
		return "", errors.New("content must be a string or content-part array")
	}
}

func reasoningMode(effort string) string {
	switch effort {
	case "", "none", "minimal", "low", "disabled":
		return "disabled"
	case "medium", "auto", "adaptive":
		return "adaptive"
	default:
		return "enabled"
	}
}

type ToolReply struct {
	Content   string           `json:"content"`
	Status    string           `json:"status"`
	ToolCalls []ParsedToolCall `json:"tool_calls"`
}

type ParsedToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func ParseToolReply(data []byte, tools []Tool) (ToolReply, error) {
	var reply ToolReply
	if len(data) == 0 || len(data) > int(defaultMaxUpstream) {
		return reply, errors.New("empty or oversized tool reply")
	}
	if err := decodeStrictJSON(data, &reply, true); err != nil {
		return reply, fmt.Errorf("invalid complete JSON envelope: %w", err)
	}
	if reply.Status != "continue" && reply.Status != "done" && reply.Status != "ask" {
		return reply, errors.New("invalid status")
	}
	if len(reply.ToolCalls) > 16 {
		return reply, errors.New("too many tool calls")
	}
	definitions := make(map[string]FunctionDef, len(tools))
	for _, tool := range tools {
		if tool.Type != "function" || tool.Function.Name == "" {
			return reply, errors.New("invalid tool definition")
		}
		definitions[tool.Function.Name] = tool.Function
	}
	for i := range reply.ToolCalls {
		call := &reply.ToolCalls[i]
		def, ok := definitions[call.Name]
		if !ok {
			return reply, fmt.Errorf("unknown tool %q", call.Name)
		}
		if err := validateArguments(call.Arguments, def.Parameters); err != nil {
			return reply, fmt.Errorf("tool %s: %w", call.Name, err)
		}
		call.ID = "call_" + rand.Text()
	}
	if reply.Status == "continue" && len(reply.ToolCalls) == 0 {
		return reply, errors.New("continue status requires a tool call")
	}
	if reply.Status != "continue" && len(reply.ToolCalls) != 0 {
		return reply, errors.New("done/ask status cannot include tool calls")
	}
	return reply, nil
}

func validateArguments(data []byte, schema map[string]any) error {
	if len(schema) == 0 {
		schema = map[string]any{"type": "object"}
	}
	var args any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&args); err != nil {
		return fmt.Errorf("arguments are not complete JSON: %w", err)
	}
	obj, ok := args.(map[string]any)
	if !ok {
		return errors.New("arguments must be an object")
	}
	if typ, _ := schema["type"].(string); typ != "" && typ != "object" {
		return errors.New("only object argument schemas are supported")
	}
	props, _ := schema["properties"].(map[string]any)
	required, _ := schema["required"].([]any)
	for _, key := range required {
		name, _ := key.(string)
		if _, ok := obj[name]; !ok {
			return fmt.Errorf("missing required argument %q", name)
		}
	}
	additional, hasAdditional := schema["additionalProperties"]
	if hasAdditional && additional == false {
		for key := range obj {
			if _, ok := props[key]; !ok {
				return fmt.Errorf("unexpected argument %q", key)
			}
		}
	}
	for name, rawDef := range props {
		def, ok := rawDef.(map[string]any)
		if !ok {
			continue
		}
		value, exists := obj[name]
		if !exists {
			continue
		}
		if err := validateType(value, def["type"]); err != nil {
			return fmt.Errorf("argument %q: %w", name, err)
		}
	}
	return nil
}

func validateType(value any, rawType any) error {
	typ, _ := rawType.(string)
	valid := true
	switch typ {
	case "", "any":
		return nil
	case "string":
		_, valid = value.(string)
	case "number", "integer":
		_, valid = value.(json.Number)
		if typ == "integer" && valid {
			n := value.(json.Number).String()
			valid = !strings.ContainsAny(n, ".eE")
		}
	case "boolean":
		_, valid = value.(bool)
	case "object":
		_, valid = value.(map[string]any)
	case "array":
		_, valid = value.([]any)
	case "null":
		valid = value == nil
	default:
		return fmt.Errorf("unsupported schema type %q", typ)
	}
	if !valid {
		return fmt.Errorf("expected %s", typ)
	}
	return nil
}
