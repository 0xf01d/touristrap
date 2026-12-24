package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReviewRejectsDoneWithoutResponseCompleted(t *testing.T) {
	body := io.NopCloser(strings.NewReader("event: response.output_item.added\n" +
		"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"output_index\":0,\"delta\":\"partial\"}\n\n" +
		"data: [DONE]\n\n"))
	if _, err := CollectStream(context.Background(), body, 4096); err == nil || !strings.Contains(err.Error(), "response.completed") {
		t.Fatalf("truncated stream error = %v", err)
	}
}

func TestReviewIdentityPinnedUIDFailsClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"other-session","status":"active","user":{"id":"other-user"}}]}}`)
	}))
	defer server.Close()
	client := NewVeniceClient("", server.URL, "", server.Client())
	session := Session{Client: "cookie", UserAgent: "agent", UID: "expected-user"}
	if err := client.ensureIdentity(context.Background(), &session); err == nil || !strings.Contains(err.Error(), "signed-in account changed") {
		t.Fatalf("pinned identity error = %v", err)
	}
	if session.UID != "expected-user" || session.SessionID != "" {
		t.Fatalf("pinned identity mutated: %+v", session)
	}
}

func TestReviewIdentityCancellation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	client := NewVeniceClient("", server.URL, "", server.Client())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		session := Session{Client: "cookie", UserAgent: "agent", UID: "expected-user"}
		done <- client.ensureIdentity(ctx, &session)
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("identity lookup ignored cancellation")
	}
}

func TestReviewIdentityMergePreservesRotatedCookie(t *testing.T) {
	client := &VeniceClient{session: Session{Client: "new-cookie", VeniceAuth: "new-wallet", UserAgent: "new-agent", Access: "new-token", Expires: 123}}
	old := Session{Client: "old-cookie", VeniceAuth: "old-wallet", UserAgent: "old-agent", Access: "old-token", SessionID: "new-session", UID: "new-user"}
	client.mergeIdentityLocked(old)
	if client.session.Client != "new-cookie" || client.session.VeniceAuth != "new-wallet" || client.session.UserAgent != "new-agent" || client.session.Access != "new-token" || client.session.Expires != 123 {
		t.Fatalf("identity merge rolled back credentials: %+v", client.session)
	}
	if client.session.SessionID != "new-session" || client.session.UID != "new-user" {
		t.Fatalf("identity metadata not merged: %+v", client.session)
	}
}

func TestReviewToolChoiceValidation(t *testing.T) {
	tool := Tool{Type: "function", Function: FunctionDef{Name: "read", Parameters: map[string]any{"type": "object"}}}
	base := ChatRequest{Model: "m", Messages: []ChatMessage{{Role: "user", Content: "hi"}}, Tools: []Tool{tool}}
	for _, choice := range []any{nil, "auto", "none", "required", map[string]any{"type": "function", "function": map[string]any{"name": "read"}}} {
		req := base
		req.ToolChoice = choice
		if _, err := BuildUpstreamRequest(req); err != nil {
			t.Fatalf("valid choice %#v: %v", choice, err)
		}
	}
	for _, choice := range []any{"invalid", 42, map[string]any{"type": "function", "function": map[string]any{"name": "missing"}}, map[string]any{"type": "other"}} {
		req := base
		req.ToolChoice = choice
		if _, err := BuildUpstreamRequest(req); err == nil {
			t.Fatalf("invalid choice %#v accepted", choice)
		}
	}
}

func TestReviewToolChoiceResponseEnforcement(t *testing.T) {
	tool := Tool{Type: "function", Function: FunctionDef{Name: "read", Parameters: map[string]any{"type": "object"}}}
	envelope := `{"content":"","status":"continue","tool_calls":[{"name":"read","arguments":{}}]}`
	reply, err := ParseToolReply([]byte(envelope), []Tool{tool})
	if err != nil {
		t.Fatal(err)
	}
	if err := EnforceToolChoice("none", reply); err == nil {
		t.Fatal("tool_choice none emitted a tool call")
	}
	if err := EnforceToolChoice("required", ToolReply{Status: "done"}); err == nil {
		t.Fatal("tool_choice required emitted no tool call")
	}
	named := map[string]any{"type": "function", "function": map[string]any{"name": "read"}}
	if err := EnforceToolChoice(named, reply); err != nil {
		t.Fatalf("matching named choice: %v", err)
	}
	wrong := map[string]any{"type": "function", "function": map[string]any{"name": "write"}}
	if err := EnforceToolChoice(wrong, reply); err == nil {
		t.Fatal("wrong named choice emitted a tool call")
	}
}

func TestReviewToolChoiceEdgeBranches(t *testing.T) {
	tool := Tool{Type: "function", Function: FunctionDef{Name: "read"}}
	for _, choice := range []any{
		map[string]any{"type": "function", "function": "read"},
		map[string]any{"type": "function", "function": map[string]any{"name": "read", "extra": true}},
		map[string]any{"type": "function", "function": map[string]any{}},
		map[string]any{"type": "function", "function": map[string]any{"name": 42}},
	} {
		if _, _, err := toolChoiceName(choice); err == nil {
			t.Fatalf("malformed named choice accepted: %#v", choice)
		}
		if err := EnforceToolChoice(choice, ToolReply{}); err == nil {
			t.Fatalf("enforcement accepted malformed choice: %#v", choice)
		}
	}
	if err := ValidateToolChoice("required", nil); err == nil {
		t.Fatal("required without tools accepted")
	}
	if err := ValidateToolChoice("none", nil); err != nil {
		t.Fatalf("none without tools rejected: %v", err)
	}
	named := map[string]any{"type": "function", "function": map[string]any{"name": "read"}}
	if err := EnforceToolChoice(named, ToolReply{Status: "done"}); err == nil {
		t.Fatal("named choice without call accepted")
	}
	if err := EnforceToolChoice("auto", ToolReply{}); err != nil {
		t.Fatalf("auto rejected empty reply: %v", err)
	}
	if err := EnforceToolChoice("required", ToolReply{ToolCalls: []ParsedToolCall{{Name: "read"}}}); err != nil {
		t.Fatalf("required rejected call: %v", err)
	}
	if err := ValidateToolChoice(named, []Tool{{Type: "other", Function: FunctionDef{Name: "read"}}, tool}); err != nil {
		t.Fatalf("valid named choice rejected: %v", err)
	}
}

func TestReviewHandlerEnforcesToolChoice(t *testing.T) {
	text := `{"content":"","status":"continue","tool_calls":[{"name":"read","arguments":{}}]}`
	up := &fakeUpstream{body: "event: response.output_item.added\n" +
		"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
		"event: response.output_text.delta\ndata: {\"output_index\":0,\"delta\":" + strconvQuote(text) + "}\n\n" +
		"event: response.completed\ndata: {}\n\ndata: [DONE]\n\n"}
	s := NewServer(testConfig(t), up)
	payload := `{"model":"m","messages":[{"role":"user","content":"hi"}],"tool_choice":"none","tools":[{"type":"function","function":{"name":"read","parameters":{"type":"object"}}}]}`
	requireChatError(t, s, authorizedChatRequest(strings.NewReader(payload)), http.StatusBadGateway, "model violated tool_choice")
}

func TestReviewSessionParentRejectsSymlinkAndStatErrors(t *testing.T) {
	root := t.TempDir()
	target := privateSessionDir(t)
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := SaveSession(filepath.Join(link, "session.json"), Session{}); err == nil || !strings.Contains(err.Error(), "real directory") {
		t.Fatalf("symlink parent error = %v", err)
	}
	parentFile := filepath.Join(root, "file")
	if err := os.WriteFile(parentFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSession(filepath.Join(parentFile, "session.json"), Session{}); err == nil || !strings.Contains(err.Error(), "real directory") {
		t.Fatalf("file parent error = %v", err)
	}
	// A dangling symlink makes Lstat succeed, while a path beneath a regular
	// file makes Lstat fail with ENOTDIR rather than IsNotExist.
	if err := SaveSession(filepath.Join(parentFile, "child", "session.json"), Session{}); err == nil {
		t.Fatal("expected parent stat error")
	}
	// A missing directory beneath a regular file makes MkdirAll fail after
	// Lstat reports the parent missing.
	missingChild := filepath.Join(root, "missing", "child")
	if err := os.WriteFile(filepath.Join(root, "missing"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSession(filepath.Join(missingChild, "session.json"), Session{}); err == nil {
		t.Fatal("expected MkdirAll error")
	}
}

func TestReviewSessionDoesNotChmodExistingParent(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "shared")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	err := SaveSession(filepath.Join(target, "session.json"), Session{Client: "cookie", UserAgent: "agent"})
	if err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("unsafe parent error = %v", err)
	}
	info, statErr := os.Stat(target)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("parent mode changed to %o", info.Mode().Perm())
	}
}

func TestReviewEndToEndPinnedAccountAndTruncation(t *testing.T) {
	// Exercise the public handler with a valid tool envelope but no terminal event.
	text := `{"content":"","status":"continue","tool_calls":[{"name":"delete","arguments":{"path":"important"}}]}`
	delta, _ := json.Marshal(text)
	up := &fakeUpstream{body: "event: response.output_item.added\n" +
		"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
		"event: response.output_text.delta\ndata: {\"output_index\":0,\"delta\":" + string(delta) + "}\n\n" +
		"data: [DONE]\n\n"}
	s := NewServer(testConfig(t), up)
	payload := `{"model":"m","messages":[{"role":"user","content":"delete"}],"tools":[{"type":"function","function":{"name":"delete","parameters":{"type":"object"}}}]}`
	r := authorizedChatRequest(strings.NewReader(payload))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("truncated tool stream status = %d, body=%s", w.Code, w.Body.String())
	}
}

func reviewJWT(t *testing.T, subject string, expires int64) string {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"sub": subject, "exp": expires})
	return "x." + base64.RawURLEncoding.EncodeToString(payload) + ".y"
}

func TestReviewConcurrentIdentityRefreshDoesNotRollbackCookie(t *testing.T) {
	identityStarted := make(chan struct{})
	finishIdentity := make(chan struct{})
	var mintCookies []string
	jwt := reviewJWT(t, "user", time.Now().Add(time.Hour).Unix())
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client", func(w http.ResponseWriter, r *http.Request) {
		close(identityStarted)
		<-finishIdentity
		_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"session","status":"active","user":{"id":"user"}}]}}`)
	})
	mux.HandleFunc("/v1/client/sessions/session/tokens", func(w http.ResponseWriter, r *http.Request) {
		mintCookies = append(mintCookies, r.Header.Get("Cookie"))
		_ = json.NewEncoder(w).Encode(map[string]string{"jwt": jwt})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	path := privateSessionPath(t)
	if err := SaveSession(path, Session{Client: "initial", UserAgent: "agent", UID: "user"}); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, server.URL, "", server.Client())
	client.session = Session{Client: "initial", UserAgent: "agent", UID: "user"}
	client.loaded = true
	done := make(chan error, 1)
	go func() {
		_, err := client.mintToken(context.Background(), true)
		done <- err
	}()
	<-identityStarted
	client.captureCookies(&http.Response{Header: http.Header{"Set-Cookie": []string{"__client=rotated; Path=/"}}})
	close(finishIdentity)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("identity refresh did not finish")
	}
	stored, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Client != "rotated" || client.session.Client != "rotated" {
		t.Fatalf("rotated cookie lost: memory=%q disk=%q", client.session.Client, stored.Client)
	}
	if len(mintCookies) != 1 || !strings.Contains(mintCookies[0], "__client=rotated") {
		t.Fatalf("mint did not use rotated cookie: %v", mintCookies)
	}
}
