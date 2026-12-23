package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeUpstream struct {
	body     string
	err      error
	requests []UpstreamRequest
}

func (f *fakeUpstream) Chat(ctx context.Context, req UpstreamRequest) (io.ReadCloser, error) {
	f.requests = append(f.requests, req)
	if f.err != nil {
		return nil, f.err
	}
	return io.NopCloser(strings.NewReader(f.body)), nil
}

func testConfig(t *testing.T) Config {
	t.Helper()
	cfg, err := LoadConfig(Config{Listen: "127.0.0.1:0", APIKey: "secret-key-123456", SessionFile: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestChatCompletionsNonStreamingToolCall(t *testing.T) {
	up := &fakeUpstream{body: "event: response.output_item.added\n" +
		"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"output_index\":0,\"delta\":\"{\\\"content\\\":\\\"\\\",\\\"status\\\":\\\"continue\\\",\\\"tool_calls\\\":[{\\\"name\\\":\\\"read\\\",\\\"arguments\\\":{\\\"path\\\":\\\"a.txt\\\"}}]}\"}\n\n" +
		"event: response.completed\ndata: {}\n\ndata: [DONE]\n\n"}
	s := NewServer(testConfig(t), up)
	payload := `{"model":"deepseek-v4-1-flash-uncensored","messages":[{"role":"user","content":"read a.txt"}],"tools":[{"type":"function","function":{"name":"read","parameters":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}}]}`
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	r.Host = "127.0.0.1"
	r.Header.Set("Authorization", "Bearer secret-key-123456")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var response struct {
		Choices []struct {
			Message struct {
				ToolCalls []struct {
					ID       string                           `json:"id"`
					Function struct{ Name, Arguments string } `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Choices) != 1 || len(response.Choices[0].Message.ToolCalls) != 1 {
		t.Fatalf("missing tool call: %s", w.Body.String())
	}
	call := response.Choices[0].Message.ToolCalls[0]
	if call.Function.Name != "read" || call.Function.Arguments != `{"path":"a.txt"}` || response.Choices[0].FinishReason != "tool_calls" {
		t.Fatalf("wrong call: %+v", call)
	}
}

func TestChatCompletionsStreamingDone(t *testing.T) {
	up := &fakeUpstream{body: "event: response.output_item.added\n" +
		"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"output_index\":0,\"delta\":\"{\\\"content\\\":\\\"hello\\\",\\\"status\\\":\\\"done\\\",\\\"tool_calls\\\":[]}\"}\n\n" +
		"event: response.completed\ndata: {}\n\ndata: [DONE]\n\n"}
	s := NewServer(testConfig(t), up)
	payload := `{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true}`
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	r.Host = "127.0.0.1"
	r.Header.Set("Authorization", "Bearer secret-key-123456")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `"content":"hello"`) || !strings.Contains(body, `"finish_reason":"stop"`) || !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatalf("bad SSE response: %q", body)
	}
}

func TestChatCompletionsStreamingToolCallShape(t *testing.T) {
	up := &fakeUpstream{body: "event: response.output_item.added\n" +
		"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"output_index\":0,\"delta\":\"{\\\"content\\\":\\\"\\\",\\\"status\\\":\\\"continue\\\",\\\"tool_calls\\\":[{\\\"name\\\":\\\"read\\\",\\\"arguments\\\":{\\\"path\\\":\\\"a.txt\\\"}}]}\"}\n\n" +
		"event: response.completed\ndata: {}\n\ndata: [DONE]\n\n"}
	s := NewServer(testConfig(t), up)
	payload := `{"model":"m","messages":[{"role":"user","content":"read"}],"stream":true,"tools":[{"type":"function","function":{"name":"read","parameters":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}}]}`
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	r.Host = "127.0.0.1"
	r.Header.Set("Authorization", "Bearer secret-key-123456")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `"delta":{`) || !strings.Contains(body, `"index":0`) || !strings.Contains(body, `"finish_reason":null`) {
		t.Fatalf("missing streaming tool delta shape: %q", body)
	}
	if !strings.Contains(body, `"finish_reason":"tool_calls"`) || !strings.Contains(body, `"delta":{}`) {
		t.Fatalf("missing terminal finish chunk: %q", body)
	}
}

func TestToolResultIncludesMatchedName(t *testing.T) {
	var req ChatRequest
	payload := `{"model":"m","messages":[{"role":"user","content":"read"},{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"read","arguments":"{\"path\":\"a\"}"}}]},{"role":"tool","tool_call_id":"call_1","content":"contents"}]}`
	if err := json.Unmarshal([]byte(payload), &req); err != nil {
		t.Fatal(err)
	}
	up, err := BuildUpstreamRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, msg := range up.Messages {
		text := msg.Text()
		if strings.Contains(text, "tool_result") {
			found = true
			if !strings.Contains(text, `"name":"read"`) {
				t.Fatalf("tool result missing matched name: %s", text)
			}
		}
	}
	if !found {
		t.Fatal("tool result not found")
	}
}

func TestChatRejectsOversizedAndTruncated(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxBodyBytes = 32
	s := NewServer(cfg, &fakeUpstream{})
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(strings.Repeat("x", 33)))
	r.Host = "127.0.0.1"
	r.Header.Set("Authorization", "Bearer secret-key-123456")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d", w.Code)
	}

	up := &fakeUpstream{body: "event: response.output_text.delta\ndata: {\"delta\":\"partial\"}\n\n"}
	s = NewServer(testConfig(t), up)
	payload := `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	r = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	r.Host = "127.0.0.1"
	r.Header.Set("Authorization", "Bearer secret-key-123456")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("truncated status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestChatUpstreamErrorDoesNotLeakBody(t *testing.T) {
	s := NewServer(testConfig(t), &fakeUpstream{err: errors.New("secret upstream detail")})
	payload := `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	r.Host = "127.0.0.1"
	r.Header.Set("Authorization", "Bearer secret-key-123456")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status=%d", w.Code)
	}
	if strings.Contains(w.Body.String(), "secret upstream detail") {
		t.Fatalf("leaked upstream detail: %s", w.Body.String())
	}
}

func TestModelsAndHealthRequireAuth(t *testing.T) {
	s := NewServer(testConfig(t), &fakeUpstream{})
	for _, path := range []string{"/v1/models", "/health"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "127.0.0.1"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s status=%d", path, w.Code)
		}
	}
}

func TestServerConcurrentLimit(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxConcurrent = 1
	started := make(chan struct{})
	release := make(chan struct{})
	up := &blockingUpstream{started: started, release: release}
	s := NewServer(cfg, up)
	payload := `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	do := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
		r.Host = "127.0.0.1"
		r.Header.Set("Authorization", "Bearer secret-key-123456")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- do() }()
	<-started
	secondDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondDone <- do() }()
	select {
	case w := <-secondDone:
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("second status=%d", w.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("second request was not rejected promptly")
	}
	close(release)
	<-first
}

type blockingUpstream struct {
	started chan struct{}
	release chan struct{}
}

func (b *blockingUpstream) Chat(ctx context.Context, req UpstreamRequest) (io.ReadCloser, error) {
	close(b.started)
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return nil, fmt.Errorf("released")
}
