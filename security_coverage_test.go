package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigValidationAndLimits(t *testing.T) {
	valid := Config{Listen: "127.0.0.1:3456", APIKey: "sixteen-byte-key"}
	tests := []struct {
		name string
		in   Config
		want string
	}{
		{name: "malformed listen", in: Config{Listen: "127.0.0.1", APIKey: valid.APIKey}, want: "invalid listen address"},
		{name: "hostname listen", in: Config{Listen: "localhost:3456", APIKey: valid.APIKey}, want: "listen address must be loopback"},
		{name: "short key", in: Config{Listen: valid.Listen, APIKey: "short"}, want: "API key"},
		{name: "negative body", in: Config{Listen: valid.Listen, APIKey: valid.APIKey, MaxBodyBytes: -1}, want: "invalid resource limits"},
		{name: "body too large", in: Config{Listen: valid.Listen, APIKey: valid.APIKey, MaxBodyBytes: 16<<20 + 1}, want: "invalid resource limits"},
		{name: "negative upstream", in: Config{Listen: valid.Listen, APIKey: valid.APIKey, MaxUpstreamBytes: -1}, want: "invalid resource limits"},
		{name: "upstream too large", in: Config{Listen: valid.Listen, APIKey: valid.APIKey, MaxUpstreamBytes: 64<<20 + 1}, want: "invalid resource limits"},
		{name: "negative concurrency", in: Config{Listen: valid.Listen, APIKey: valid.APIKey, MaxConcurrent: -1}, want: "invalid resource limits"},
		{name: "concurrency too large", in: Config{Listen: valid.Listen, APIKey: valid.APIKey, MaxConcurrent: 65}, want: "invalid resource limits"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := LoadConfig(tt.in); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("LoadConfig() error = %v, want containing %q", err, tt.want)
			}
		})
	}

	for _, listen := range []string{"127.0.0.1:0", "[::1]:0"} {
		cfg, err := LoadConfig(Config{Listen: listen, APIKey: valid.APIKey})
		if err != nil {
			t.Fatalf("LoadConfig(%q): %v", listen, err)
		}
		if cfg.MaxBodyBytes != defaultMaxBody || cfg.MaxUpstreamBytes != defaultMaxUpstream || cfg.MaxConcurrent != defaultMaxConcurrent {
			t.Fatalf("defaults not applied for %q: %+v", listen, cfg)
		}
	}
	custom := Config{Listen: valid.Listen, APIKey: valid.APIKey, MaxBodyBytes: 1, MaxUpstreamBytes: 2, MaxConcurrent: 3}
	cfg, err := LoadConfig(custom)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxBodyBytes != 1 || cfg.MaxUpstreamBytes != 2 || cfg.MaxConcurrent != 3 {
		t.Fatalf("explicit limits overwritten: %+v", cfg)
	}
}

func TestServeHTTPRoutesMethodsAndSecurityHeaders(t *testing.T) {
	s := NewServer(testConfig(t), nil)
	tests := []struct {
		name, method, target, wantBody string
		wantStatus                     int
	}{
		{name: "models", method: http.MethodGet, target: "/v1/models", wantStatus: http.StatusOK, wantBody: `"object":"list"`},
		{name: "health", method: http.MethodGet, target: "/health", wantStatus: http.StatusOK, wantBody: `"ok":true`},
		{name: "unknown", method: http.MethodGet, target: "/unknown", wantStatus: http.StatusNotFound, wantBody: "404 page not found"},
		{name: "models wrong method", method: http.MethodPost, target: "/v1/models", wantStatus: http.StatusNotFound, wantBody: "404 page not found"},
		{name: "health wrong method", method: http.MethodPost, target: "/health", wantStatus: http.StatusNotFound, wantBody: "404 page not found"},
		{name: "chat wrong method", method: http.MethodGet, target: "/v1/chat/completions", wantStatus: http.StatusNotFound, wantBody: "404 page not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(tt.method, tt.target, nil)
			r.Host = "127.0.0.1:3456"
			r.Header.Set("Authorization", "Bearer "+s.cfg.APIKey)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != tt.wantStatus || !strings.Contains(w.Body.String(), tt.wantBody) {
				t.Fatalf("status/body = %d/%q, want %d containing %q", w.Code, w.Body.String(), tt.wantStatus, tt.wantBody)
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("security headers missing: %v", w.Header())
			}
		})
	}
}

func TestAuthorizedHostAndOriginVariants(t *testing.T) {
	s := NewServer(testConfig(t), nil)
	tests := []struct {
		name, host, origin string
		want               int
	}{
		{name: "IPv4 with port", host: "127.0.0.1:3456", want: http.StatusOK},
		{name: "IPv6 with port", host: "[::1]:3456", want: http.StatusOK},
		{name: "bare IPv6", host: "::1", want: http.StatusOK},
		{name: "matching HTTP origin", host: "127.0.0.1:3456", origin: "http://127.0.0.1:3456", want: http.StatusOK},
		{name: "matching HTTPS origin case insensitive", host: "127.0.0.1:3456", origin: "HTTPS://127.0.0.1:3456", want: http.StatusOK},
		{name: "origin omits port", host: "127.0.0.1:3456", origin: "http://127.0.0.1", want: http.StatusForbidden},
		{name: "non-loopback IPv6", host: "[2001:db8::1]:3456", want: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/health", nil)
			r.Host = tt.host
			r.Header.Set("Authorization", "Bearer "+s.cfg.APIKey)
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d; body=%q", w.Code, tt.want, w.Body.String())
			}
		})
	}

	for _, auth := range []string{"", "Basic " + s.cfg.APIKey, "Bearer wrong", "bearer " + s.cfg.APIKey, "Bearer " + s.cfg.APIKey + "x"} {
		r := httptest.NewRequest(http.MethodGet, "/health", nil)
		r.Host = "127.0.0.1"
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("Authorization %q: status/header = %d/%q", auth, w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
}

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

func authorizedChatRequest(body io.Reader) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", body)
	r.Host = "127.0.0.1"
	r.Header.Set("Authorization", "Bearer secret-key-123456")
	return r
}

func requireChatError(t *testing.T, s *Server, r *http.Request, status int, message string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != status || !strings.Contains(w.Body.String(), message) {
		t.Fatalf("status/body = %d/%s, want %d containing %q", w.Code, w.Body.String(), status, message)
	}
	if w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("Content-Type = %q", w.Header().Get("Content-Type"))
	}
}

func TestHandleChatRequestAndUpstreamErrors(t *testing.T) {
	valid := `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	requireChatError(t, NewServer(testConfig(t), nil), authorizedChatRequest(errorReader{errors.New("read failed")}), http.StatusBadRequest, "could not read request")
	requireChatError(t, NewServer(testConfig(t), nil), authorizedChatRequest(strings.NewReader(`{"model":`)), http.StatusBadRequest, "invalid JSON request")
	requireChatError(t, NewServer(testConfig(t), nil), authorizedChatRequest(strings.NewReader(`{"messages":[]}`)), http.StatusBadRequest, "model and messages are required")
	requireChatError(t, NewServer(testConfig(t), nil), authorizedChatRequest(strings.NewReader(valid)), http.StatusServiceUnavailable, "upstream is not configured")
	requireChatError(t, NewServer(testConfig(t), &fakeUpstream{err: errors.New("private detail")}), authorizedChatRequest(strings.NewReader(valid)), http.StatusBadGateway, "upstream request failed")
}

const completedTextStream = "event: response.output_item.added\n" +
	"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
	"event: response.output_text.delta\n" +
	"data: {\"output_index\":0,\"delta\":%s}\n\n" +
	"event: response.completed\ndata: {}\n\ndata: [DONE]\n\n"

func TestHandleChatToolEnvelopeFallback(t *testing.T) {
	tests := []struct {
		name, text, want string
	}{
		{name: "ordinary answer", text: `"hello"`, want: `"content":"hello"`},
		{name: "valid implicit done envelope", text: `"{\"content\":\"answer\",\"status\":\"done\",\"tool_calls\":[]}"`, want: `"content":"answer"`},
		{name: "invalid envelope falls back to text", text: `"{\"content\":\"\",\"status\":\"continue\",\"tool_calls\":[]}"`, want: `"content":"{\"content\":\"\",\"status\":\"continue\",\"tool_calls\":[]}"`},
		{name: "JSON with envelope keys but not object", text: `"[\"tool_calls\",\"status\"]"`, want: `"content":"[\"tool_calls\",\"status\"]"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := &fakeUpstream{body: "event: response.output_item.added\n" +
				"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
				"event: response.output_text.delta\n" +
				"data: {\"output_index\":0,\"delta\":" + tt.text + "}\n\n" +
				"event: response.completed\ndata: {}\n\ndata: [DONE]\n\n"}
			s := NewServer(testConfig(t), up)
			r := authorizedChatRequest(strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tt.want) {
				t.Fatalf("status/body = %d/%s, want 200 containing %s", w.Code, w.Body.String(), tt.want)
			}
		})
	}
}

func TestHandleChatRejectsInvalidDeclaredToolReply(t *testing.T) {
	text := `{"content":"","status":"continue","tool_calls":[]}`
	up := &fakeUpstream{body: "event: response.output_item.added\n" +
		"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"output_index\":0,\"delta\":" + strconvQuote(text) + "}\n\n" +
		"event: response.completed\ndata: {}\n\ndata: [DONE]\n\n"}
	s := NewServer(testConfig(t), up)
	payload := `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"read","parameters":{"type":"object"}}}]}`
	requireChatError(t, s, authorizedChatRequest(strings.NewReader(payload)), http.StatusBadGateway, "model returned an invalid tool response")
}

func strconvQuote(s string) string {
	// Keep stream fixtures readable without hand-escaping nested JSON.
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func TestWriteChatResultContentVariants(t *testing.T) {
	req := ChatRequest{Model: "m"}
	result := StreamResult{Text: "ignored"}
	t.Run("tool content remains string", func(t *testing.T) {
		w := httptest.NewRecorder()
		writeChatResult(w, req, result, &ToolReply{Content: "working", ToolCalls: []ParsedToolCall{{ID: "call", Name: "read", Arguments: json.RawMessage(`{"path":"a"}`)}}})
		if !strings.Contains(w.Body.String(), `"content":"working"`) || !strings.Contains(w.Body.String(), `"finish_reason":"tool_calls"`) {
			t.Fatalf("unexpected response: %s", w.Body.String())
		}
	})
	t.Run("empty tool content becomes null", func(t *testing.T) {
		w := httptest.NewRecorder()
		writeChatResult(w, req, result, &ToolReply{ToolCalls: []ParsedToolCall{{ID: "call", Name: "read", Arguments: json.RawMessage(`{}`)}}})
		if !strings.Contains(w.Body.String(), `"content":null`) {
			t.Fatalf("content was not null: %s", w.Body.String())
		}
	})
	t.Run("streaming final answer", func(t *testing.T) {
		req.Stream = true
		w := httptest.NewRecorder()
		writeChatResult(w, req, StreamResult{Text: "done"}, &ToolReply{Content: "done", Status: "done"})
		if w.Header().Get("Content-Type") != "text/event-stream" || w.Header().Get("Cache-Control") != "no-cache" || !strings.HasSuffix(w.Body.String(), "data: [DONE]\n\n") {
			t.Fatalf("headers/body = %v/%q", w.Header(), w.Body.String())
		}
	})
}

func TestLoadSessionValidationErrors(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	if _, err := LoadSession(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing session error = %v", err)
	}
	if _, err := LoadSession(dir); err == nil || !strings.Contains(err.Error(), "regular non-symlink") {
		t.Fatalf("directory session error = %v", err)
	}
	if _, err := LoadSession("/proc/self/mem"); err == nil {
		t.Fatal("expected session read failure from /proc/self/mem")
	}

	valid := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(valid, []byte(`{"client":"cookie","userAgent":"agent"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(valid, 0o600); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "large.json")
	if err := os.WriteFile(large, make([]byte, 1<<20+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(large); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("large session error = %v", err)
	}
	invalid := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalid, []byte(`{"client":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(invalid); err == nil || !strings.Contains(err.Error(), "invalid session") {
		t.Fatalf("invalid JSON error = %v", err)
	}
	for name, data := range map[string]string{
		"missing user agent":  `{"client":"cookie"}`,
		"missing credentials": `{"userAgent":"agent"}`,
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSession(path); err == nil || !strings.Contains(err.Error(), "incomplete") {
			t.Fatalf("%s error = %v", name, err)
		}
	}
	wallet := filepath.Join(dir, "wallet.json")
	if err := os.WriteFile(wallet, []byte(`{"veniceAuth":"token","userAgent":"agent"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSession(wallet)
	if err != nil || s.VeniceAuth != "token" {
		t.Fatalf("wallet-only session = %+v, %v", s, err)
	}
}

func TestSaveSessionSetupAndRenameErrors(t *testing.T) {
	dir := t.TempDir()
	parentFile := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(parentFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSession(filepath.Join(parentFile, "session.json"), Session{}); err == nil {
		t.Fatal("expected MkdirAll failure")
	}

	// MkdirAll succeeds on an existing directory, but chmod fails for a
	// directory the process does not own. /proc is read-only to this user.
	if err := SaveSession("/proc/session.json", Session{}); err == nil {
		t.Fatal("expected directory chmod failure")
	}

	// An overlong temporary name is exercised by the syscall fault-injection
	// test; an overlong target name alone does not affect CreateTemp.

	targetDir := filepath.Join(dir, "target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SaveSession(targetDir, Session{Client: "cookie", UserAgent: "agent"}); err == nil {
		t.Fatal("expected rename over directory to fail")
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".session-*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary files left after rename failure: %v", matches)
	}
}
