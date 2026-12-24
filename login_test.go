package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func loginTestJWT(t *testing.T, subject string, expires int64) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload, err := json.Marshal(map[string]any{"sub": subject, "exp": expires})
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".test-signature"
}

func TestClerkLoginSuccess(t *testing.T) {
	const (
		email     = "person@example.test"
		password  = "test-password-not-a-real-credential"
		userAgent = "login-test-agent"
		query     = "__clerk_api_version=2026-05-12&_clerk_js_version=6.39.0"
		sessionID = "sess_test_123"
		uid       = "user_test_123"
	)
	expires := time.Now().Add(time.Hour).Unix()
	jwt := loginTestJWT(t, uid, expires)

	var mu sync.Mutex
	var paths []string
	record := func(r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
	}
	writeJSON := func(w http.ResponseWriter, value any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}

	webMux := http.NewServeMux()
	webMux.HandleFunc("/sign-in", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if r.Method != http.MethodGet {
			t.Errorf("sign-in method = %s", r.Method)
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Add("Set-Cookie", "venice_device=web-device-cookie; Path=/; HttpOnly; Max-Age=3600")
		_, _ = io.WriteString(w, "<html>sign in</html>")
	})
	webMux.HandleFunc("/api/auth/session", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		writeJSON(w, map[string]any{"user": nil})
	})
	webMux.HandleFunc("/sign-in/continue", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if cookie, err := r.Cookie("venice_device"); err != nil || cookie.Value != "web-device-cookie" {
			t.Errorf("continue did not receive the web cookie: %v", err)
		}
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || string(body) != "[]" {
			t.Errorf("continue request = %s %q", r.Method, body)
		}
		if got := r.Header.Get("Content-Type"); got != "text/plain;charset=UTF-8" {
			t.Errorf("continue Content-Type = %q", got)
		}
		_, _ = io.WriteString(w, "continue-response")
	})
	web := httptest.NewServer(webMux)
	defer web.Close()

	clerkMux := http.NewServeMux()
	clerkMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if r.URL.RawQuery != query {
			t.Errorf("Clerk query = %q", r.URL.RawQuery)
		}
		if cookie, err := r.Cookie("__client"); r.URL.Path != "/v1/environment" && (err != nil || cookie.Value == "") {
			t.Errorf("%s did not receive the rotated __client cookie", r.URL.Path)
		}
		if r.URL.Path != "/v1/environment" {
			if cookie, err := r.Cookie("clerk_ancillary"); err != nil || cookie.Value != "keep-me" {
				t.Errorf("%s did not receive the ancillary cookie: %v", r.URL.Path, err)
			}
		}
		switch r.URL.Path {
		case "/v1/environment":
			w.Header().Add("Set-Cookie", "__client=cookie-bootstrap; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "clerk_ancillary=keep-me; Domain=127.0.0.1; Path=/v1; HttpOnly; Max-Age=7200")
			writeJSON(w, map[string]any{"environment": "test"})
		case "/v1/client":
			w.Header().Add("Set-Cookie", "__client=cookie-client; Path=/; HttpOnly")
			writeJSON(w, map[string]any{"client": "test"})
		case "/v1/client/sign_ins":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse sign-in form: %v", err)
			}
			if r.Method != http.MethodPost || r.Form.Get("locale") != "en-US" || r.Form.Get("identifier") != email {
				t.Errorf("unexpected sign-in request")
			}
			writeJSON(w, map[string]any{"response": map[string]any{"id": "sign_in_test_123"}})
		case "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse password form: %v", err)
			}
			if r.Form.Get("strategy") != "password" || r.Form.Get("password") != password {
				t.Errorf("unexpected first-factor request")
			}
			writeJSON(w, map[string]any{"response": map[string]any{
				"status": "complete", "created_session_id": sessionID, "created_user_id": uid,
			}})
		case "/v1/client/sessions/" + sessionID + "/touch":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse touch form: %v", err)
			}
			if r.Form.Get("intent") != "select_session" {
				t.Errorf("touch intent = %q", r.Form.Get("intent"))
			}
			if values, ok := r.Form["active_organization_id"]; !ok || len(values) != 1 || values[0] != "" {
				t.Errorf("touch active_organization_id was not explicitly empty")
			}
			writeJSON(w, map[string]any{"response": map[string]any{
				"last_active_token": map[string]any{"jwt": jwt},
			}})
		default:
			http.NotFound(w, r)
		}
	})
	clerk := httptest.NewServer(clerkMux)
	defer clerk.Close()

	sessionPath := filepath.Join(privateSessionDir(t), "session.json")
	client, err := NewClerkLogin(LoginConfig{
		HTTP:        web.Client(),
		WebOrigin:   web.URL,
		ClerkBase:   clerk.URL,
		ClerkQuery:  query,
		SessionPath: sessionPath,
		UserAgent:   userAgent,
		Browser:     "chrome_131",
		OS:          "macos",
	})
	if err != nil {
		t.Fatalf("NewClerkLogin: %v", err)
	}
	result, err := client.Login(context.Background(), email, password)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if result.Status != LoginStatusSuccess || result.PendingStatePath != "" || result.Strategy != "" || result.SafeIdentifier != "" {
		t.Fatalf("unexpected success result: %#v", result)
	}

	session, err := LoadSession(sessionPath)
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if session.Client != "cookie-client" || session.SessionID != sessionID || session.UID != uid || session.Email != email || session.Access != jwt || session.Expires != expires*1000 || session.UserAgent != userAgent {
		t.Fatalf("saved session did not match login response")
	}
	info, err := os.Stat(sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("session mode = %o", info.Mode().Perm())
	}
	jarPath := sessionPath + ".cookies.json"
	jarData, err := os.ReadFile(jarPath)
	if err != nil {
		t.Fatalf("read full cookie jar: %v", err)
	}
	var jar LoginCookieJar
	if err := json.Unmarshal(jarData, &jar); err != nil {
		t.Fatalf("decode cookie jar: %v", err)
	}
	if jar.Browser != "chrome_131" || jar.OS != "macos" || len(jar.Cookies) != 3 {
		t.Fatalf("cookie jar did not preserve profile and complete cookies")
	}
	cookies := make(map[string]LoginCookie)
	for _, cookie := range jar.Cookies {
		cookies[cookie.Name] = cookie
	}
	ancillary := cookies["clerk_ancillary"]
	if ancillary.Value != "keep-me" || ancillary.Path != "/v1" || ancillary.Secure || !ancillary.HTTPOnly || ancillary.HostOnly || ancillary.ExpiresAt <= 0 || ancillary.Domain == "" {
		t.Fatalf("ancillary cookie metadata was not preserved: %#v", ancillary)
	}
	device := cookies["venice_device"]
	if device.Value != "web-device-cookie" || !device.HostOnly || device.Secure || !device.HTTPOnly || device.ExpiresAt <= 0 {
		t.Fatalf("web cookie metadata was not preserved: %#v", device)
	}
	if !strings.Contains(string(jarData), "keep-me") || !strings.Contains(string(jarData), "cookie-client") {
		t.Fatalf("cookie jar omitted cookie values")
	}
	jarInfo, err := os.Stat(jarPath)
	if err != nil {
		t.Fatal(err)
	}
	if jarInfo.Mode().Perm() != 0o600 {
		t.Fatalf("cookie jar mode = %o", jarInfo.Mode().Perm())
	}

	mu.Lock()
	gotPaths := strings.Join(paths, "\n")
	mu.Unlock()
	wantPaths := strings.Join([]string{
		"GET /sign-in",
		"GET /api/auth/session",
		"GET /v1/environment",
		"GET /v1/client",
		"POST /v1/client/sign_ins",
		"POST /v1/client/sign_ins/sign_in_test_123/attempt_first_factor",
		"POST /sign-in/continue",
		"POST /v1/client/sessions/" + sessionID + "/touch",
	}, "\n")
	if gotPaths != wantPaths {
		t.Fatalf("request sequence:\n%s\nwant:\n%s", gotPaths, wantPaths)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(sessionPath), "login-2fa.json")); !os.IsNotExist(err) {
		t.Fatalf("unexpected pending state file: %v", err)
	}
}

func ExampleNewClerkLogin() {
	fmt.Println("configure WebOrigin, ClerkBase, ClerkQuery, SessionPath, and HTTPDoer")
	// Output: configure WebOrigin, ClerkBase, ClerkQuery, SessionPath, and HTTPDoer
}

type fakeLoginProtocol struct {
	t           *testing.T
	web         *httptest.Server
	clerk       *httptest.Server
	sessionPath string
	query       string
	jwt         string
	factors     []map[string]any

	mu              sync.Mutex
	requests        []string
	prepareForms    []url.Values
	secondFactForms []url.Values
	webHook         func(http.ResponseWriter, *http.Request) bool
	clerkHook       func(http.ResponseWriter, *http.Request) bool
	faultPath       string
	faultTarget     string
	faultStatus     int
	faultBody       string
	faultHeaders    http.Header
}

func newFakeLoginProtocol(t *testing.T) *fakeLoginProtocol {
	t.Helper()
	f := &fakeLoginProtocol{
		t: t, sessionPath: filepath.Join(privateSessionDir(t), "session.json"),
		query: "__clerk_api_version=2026-05-12&_clerk_js_version=6.39.0",
		jwt:   loginTestJWT(t, "user_test_123", time.Now().Add(time.Hour).Unix()),
	}
	webMux := http.NewServeMux()
	webMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.record(r)
		if f.faultLocked(w, r, "web") {
			return
		}
		if f.webHook != nil && f.webHook(w, r) {
			return
		}
		switch r.URL.Path {
		case "/sign-in":
			w.Header().Add("Set-Cookie", "venice_device=web-device-cookie; Path=/; HttpOnly; Max-Age=3600")
			_, _ = io.WriteString(w, "<html>sign in</html>")
		case "/api/auth/session":
			loginTestWriteJSON(w, map[string]any{"user": nil})
		case "/sign-in/continue":
			body, _ := io.ReadAll(r.Body)
			if r.Method != http.MethodPost || string(body) != "[]" {
				t.Errorf("continue request = %s %q", r.Method, body)
			}
			if cookie, err := r.Cookie("venice_device"); err != nil || cookie.Value != "web-device-cookie" {
				t.Errorf("continue did not receive web cookie: %v", err)
			}
			_, _ = io.WriteString(w, "continue-response")
		default:
			http.NotFound(w, r)
		}
	})
	f.web = httptest.NewServer(webMux)
	t.Cleanup(f.web.Close)

	clerkMux := http.NewServeMux()
	clerkMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.record(r)
		if f.faultLocked(w, r, "clerk") {
			return
		}
		if r.URL.RawQuery != f.query {
			t.Errorf("Clerk query = %q", r.URL.RawQuery)
		}
		if f.clerkHook != nil && f.clerkHook(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/environment":
			w.Header().Add("Set-Cookie", "__client=cookie-bootstrap; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "clerk_ancillary=keep-me; Domain=127.0.0.1; Path=/v1; HttpOnly; Max-Age=7200")
			loginTestWriteJSON(w, map[string]any{"environment": "test"})
		case "/v1/client":
			if !f.hasCookie(r, "__client", "cookie-bootstrap") || !f.hasCookie(r, "clerk_ancillary", "keep-me") {
				t.Errorf("client bootstrap did not replay complete Clerk cookies")
			}
			w.Header().Add("Set-Cookie", "__client=cookie-client; Path=/; HttpOnly")
			loginTestWriteJSON(w, map[string]any{"client": "test"})
		case "/v1/client/sign_ins":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse sign-in form: %v", err)
			}
			if r.Form.Get("locale") != "en-US" || r.Form.Get("identifier") != "person@example.test" {
				t.Errorf("unexpected sign-in form")
			}
			loginTestWriteJSON(w, map[string]any{"response": map[string]any{"id": "sign_in_test_123"}})
		case "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse first-factor form: %v", err)
			}
			if r.Form.Get("strategy") != "password" || r.Form.Get("password") != "test-password-not-a-real-credential" {
				t.Errorf("unexpected first-factor form")
			}
			response := map[string]any{"status": "complete", "created_session_id": "sess_test_123", "created_user_id": "user_test_123"}
			if f.factors != nil {
				response = map[string]any{"status": "needs_second_factor", "created_user_id": "user_test_123", "supported_second_factors": f.factors}
			}
			loginTestWriteJSON(w, map[string]any{"response": response})
		case "/v1/client/sign_ins/sign_in_test_123/prepare_second_factor":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse prepare form: %v", err)
			}
			f.mu.Lock()
			f.prepareForms = append(f.prepareForms, r.Form)
			f.mu.Unlock()
			loginTestWriteJSON(w, map[string]any{"response": map[string]any{"status": "needs_second_factor"}})
		case "/v1/client/sign_ins/sign_in_test_123/attempt_second_factor":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse second-factor form: %v", err)
			}
			if !f.hasCookie(r, "__client", "cookie-client") || !f.hasCookie(r, "clerk_ancillary", "keep-me") {
				t.Errorf("second factor did not restore complete Clerk cookies")
			}
			f.mu.Lock()
			f.secondFactForms = append(f.secondFactForms, r.Form)
			f.mu.Unlock()
			loginTestWriteJSON(w, map[string]any{"response": map[string]any{
				"status": "complete", "created_session_id": "sess_test_123", "created_user_id": "user_test_123",
			}})
		case "/v1/client/sessions/sess_test_123/touch":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse touch form: %v", err)
			}
			if r.Form.Get("intent") != "select_session" {
				t.Errorf("touch intent = %q", r.Form.Get("intent"))
			}
			if values, ok := r.Form["active_organization_id"]; !ok || len(values) != 1 || values[0] != "" {
				t.Errorf("touch active_organization_id was not explicitly empty")
			}
			loginTestWriteJSON(w, map[string]any{"response": map[string]any{
				"last_active_token": map[string]any{"jwt": f.jwt},
			}})
		default:
			http.NotFound(w, r)
		}
	})
	f.clerk = httptest.NewServer(clerkMux)
	t.Cleanup(f.clerk.Close)
	return f
}

func loginTestWriteJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (f *fakeLoginProtocol) faultLocked(w http.ResponseWriter, r *http.Request, target string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.faultPath == "" || f.faultPath != r.URL.Path || f.faultTarget != target {
		return false
	}
	for name, values := range f.faultHeaders {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(f.faultStatus)
	_, _ = io.WriteString(w, f.faultBody)
	return true
}

func (f *fakeLoginProtocol) record(r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
}

func (f *fakeLoginProtocol) hasCookie(r *http.Request, name, value string) bool {
	cookie, err := r.Cookie(name)
	return err == nil && cookie.Value == value
}

func (f *fakeLoginProtocol) config() LoginConfig {
	return LoginConfig{
		HTTP: f.web.Client(), WebOrigin: f.web.URL, ClerkBase: f.clerk.URL,
		ClerkQuery: f.query, SessionPath: f.sessionPath, UserAgent: "login-test-agent",
		Browser: "chrome_test", OS: "test-os",
	}
}

func (f *fakeLoginProtocol) client(t *testing.T) *ClerkLogin {
	t.Helper()
	client, err := NewClerkLogin(f.config())
	if err != nil {
		t.Fatalf("NewClerkLogin: %v", err)
	}
	return client
}

func TestClerkCompleteLoginRestoresPendingState(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.factors = []map[string]any{{
		"strategy": "email_code", "email_address_id": "email_123", "safe_identifier": "p***@example.test",
	}}
	firstClient := f.client(t)
	pending, err := firstClient.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if pending.Status != LoginStatusNeedsSecondFactor {
		t.Fatalf("pending status = %q", pending.Status)
	}

	// A new instance must reconstruct transport headers, endpoints, profile, and
	// every cookie from the pending file rather than rely on firstClient memory.
	secondClient := f.client(t)
	result, err := secondClient.CompleteLogin(context.Background(), " 123456 ")
	if err != nil {
		t.Fatalf("CompleteLogin: %v", err)
	}
	if result.Status != LoginStatusSuccess || result.PendingStatePath != "" || result.Strategy != "" || result.SafeIdentifier != "" {
		t.Fatalf("unexpected completion result: %#v", result)
	}
	f.mu.Lock()
	secondFactorCount := len(f.secondFactForms)
	var secondFactor url.Values
	if secondFactorCount > 0 {
		secondFactor = f.secondFactForms[0]
	}
	f.mu.Unlock()
	if secondFactorCount != 1 || secondFactor.Get("strategy") != "email_code" || secondFactor.Get("code") != "123456" {
		t.Fatalf("unexpected second-factor attempt")
	}
	session, err := LoadSession(f.sessionPath)
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if session.Client != "cookie-client" || session.SessionID != "sess_test_123" || session.UID != "user_test_123" || session.Email != "person@example.test" || session.Access != f.jwt || session.UserAgent != "login-test-agent" {
		t.Fatalf("completed session mismatch")
	}
	jarData, err := os.ReadFile(f.sessionPath + ".cookies.json")
	if err != nil {
		t.Fatal(err)
	}
	var jar LoginCookieJar
	if err := json.Unmarshal(jarData, &jar); err != nil {
		t.Fatal(err)
	}
	if jar.Browser != "chrome_test" || jar.OS != "test-os" || len(jar.Cookies) != 3 {
		t.Fatalf("completed cookie jar mismatch")
	}
	if _, err := os.Stat(pending.PendingStatePath); !os.IsNotExist(err) {
		t.Fatalf("pending state was not cleared: %v", err)
	}
	for _, secret := range []string{"123456", "cookie-client", f.jwt} {
		if strings.Contains(fmt.Sprintf("%#v %v", result, err), secret) {
			t.Fatalf("completion exposed sensitive material")
		}
	}
}

func TestClerkLoginRejectsBadResponsesWithoutLeakingSecrets(t *testing.T) {
	const (
		password = "test-password-not-a-real-credential"
		code     = "987654"
	)
	tests := []struct {
		name      string
		path      string
		target    string
		status    int
		body      string
		headers   http.Header
		secondFA  bool
		maxBytes  int64
		wantError string
	}{
		{name: "sign-in page HTTP error", path: "/sign-in", status: http.StatusBadGateway, body: password, wantError: "login HTTP status 502"},
		{name: "web response too large", path: "/sign-in", target: "web", status: http.StatusOK, body: "0123456789abcdef", maxBytes: 8, wantError: "could not read web response"},
		{name: "environment malformed JSON", path: "/v1/environment", target: "clerk", status: http.StatusOK, body: "{not-json" + password, wantError: "Clerk returned invalid JSON"},
		{name: "environment trailing JSON", path: "/v1/environment", target: "clerk", status: http.StatusOK, body: `{}` + `{}`, wantError: "Clerk returned invalid JSON"},
		{name: "environment duplicate key", path: "/v1/environment", target: "clerk", status: http.StatusOK, body: `{"response":{},"response":{}}`, wantError: "Clerk returned invalid JSON"},
		{name: "environment wrong JSON type", path: "/v1/environment", target: "clerk", status: http.StatusOK, body: `[]`, wantError: "Clerk returned invalid JSON"},
		{name: "client oversized JSON", path: "/v1/client", target: "clerk", status: http.StatusOK, body: `{"padding":"0123456789abcdef"}`, maxBytes: 32, wantError: "could not read Clerk response"},
		{name: "client HTTP error", path: "/v1/client", target: "clerk", status: http.StatusUnauthorized, body: password, wantError: "login HTTP status 401"},
		{name: "missing sign-in attempt ID", path: "/v1/client/sign_ins", target: "clerk", status: http.StatusOK, body: `{"response":{}}`, wantError: "no attempt ID"},
		{name: "missing created session ID", path: "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor", target: "clerk", status: http.StatusOK, body: `{"response":{"status":"complete"}}`, wantError: "did not create a session"},
		{name: "second factor without supported strategy", path: "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor", target: "clerk", status: http.StatusOK, body: `{"response":{"status":"needs_second_factor","supported_second_factors":[{"strategy":"backup_code"}]}}`, secondFA: true, wantError: "supported second factor"},
		{name: "prepare HTTP error", path: "/v1/client/sign_ins/sign_in_test_123/prepare_second_factor", target: "clerk", status: http.StatusBadRequest, body: code, secondFA: true, wantError: "login HTTP status 400"},
		{name: "continue redirect", path: "/sign-in/continue", target: "web", status: http.StatusFound, headers: http.Header{"Location": {"https://attacker.invalid/"}}, wantError: "redirect refused"},
		{name: "touch missing JWT", path: "/v1/client/sessions/sess_test_123/touch", target: "clerk", status: http.StatusOK, body: `{"response":{"last_active_token":{}}}`, wantError: "no session token"},
		{name: "touch malformed JWT", path: "/v1/client/sessions/sess_test_123/touch", target: "clerk", status: http.StatusOK, body: `{"response":{"last_active_token":{"jwt":"not-a-jwt"}}}`, wantError: "invalid session token"},
		{name: "touch JWT without expiry", path: "/v1/client/sessions/sess_test_123/touch", target: "clerk", status: http.StatusOK, body: `{"response":{"last_active_token":{"jwt":"e30.eyJzdWIiOiJ1c2VyIn0.signature"}}}`, wantError: "invalid session token"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newFakeLoginProtocol(t)
			if test.secondFA {
				f.factors = []map[string]any{{"strategy": "email_code", "email_address_id": "email_123", "safe_identifier": "p***@example.test"}}
			}
			f.faultPath = test.path
			f.faultTarget = test.target
			if f.faultTarget == "" {
				f.faultTarget = "web"
				if strings.HasPrefix(test.path, "/v1/") {
					f.faultTarget = "clerk"
				}
			}
			f.faultStatus = test.status
			f.faultBody = test.body
			f.faultHeaders = test.headers
			if test.secondFA && test.name == "second factor without supported strategy" {
				f.faultBody = `{"response":{"status":"needs_second_factor","created_user_id":"user_test_123","supported_second_factors":[{"strategy":"backup_code"}]}}`
			}
			cfg := f.config()
			cfg.MaxResponseBytes = test.maxBytes
			client, err := NewClerkLogin(cfg)
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.Login(context.Background(), "person@example.test", password)
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("Login error = %v, want substring %q", err, test.wantError)
			}
			if result != (LoginResult{}) {
				t.Fatalf("failed login returned result: %#v", result)
			}
			for _, secret := range []string{password, code, "cookie-bootstrap", "cookie-client", "keep-me", f.jwt, "attacker.invalid"} {
				if strings.Contains(err.Error(), secret) || strings.Contains(fmt.Sprintf("%#v", result), secret) {
					t.Fatalf("error or result leaked sensitive material: %v", err)
				}
			}
			if _, statErr := os.Stat(f.sessionPath); !os.IsNotExist(statErr) {
				t.Fatalf("failed login saved a session: %v", statErr)
			}
		})
	}
}

func TestClerkCompleteLoginBadSecondFactorResponse(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.factors = []map[string]any{{"strategy": "totp"}}
	client := f.client(t)
	pending, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err != nil {
		t.Fatal(err)
	}
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/client/sign_ins/sign_in_test_123/attempt_second_factor" {
			return false
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"response":{"status":"needs_second_factor"}}`)
		return true
	}
	_, err = client.CompleteLogin(context.Background(), "987654")
	if err == nil || !strings.Contains(err.Error(), "did not create a session") || strings.Contains(err.Error(), "987654") {
		t.Fatalf("CompleteLogin error = %v", err)
	}
	if _, statErr := os.Stat(pending.PendingStatePath); statErr != nil {
		t.Fatalf("failed attempt should preserve pending state for retry: %v", statErr)
	}
}

func TestClerkLoginRefusesRedirectBeforeFollowingIt(t *testing.T) {
	f := newFakeLoginProtocol(t)
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("redirect target was contacted")
	}))
	defer redirectTarget.Close()
	f.webHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/sign-in" {
			return false
		}
		w.Header().Set("Location", redirectTarget.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
		return true
	}
	_, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err == nil || !strings.Contains(err.Error(), "redirect refused") {
		t.Fatalf("Login error = %v", err)
	}
}

func TestClerkLoginHonorsCancellation(t *testing.T) {
	t.Run("already cancelled", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := f.client(t).Login(ctx, "person@example.test", "test-password-not-a-real-credential")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Login error = %v", err)
		}
		if len(f.requests) != 0 {
			t.Fatalf("cancelled login made requests")
		}
	})
	t.Run("cancel during request", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		started := make(chan struct{})
		f.webHook = func(w http.ResponseWriter, r *http.Request) bool {
			close(started)
			<-r.Context().Done()
			return true
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := f.client(t).Login(ctx, "person@example.test", "test-password-not-a-real-credential")
			done <- err
		}()
		<-started
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Login error = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Login did not stop after cancellation")
		}
	})
}

func TestClerkLoginTransportErrorIsSanitized(t *testing.T) {
	f := newFakeLoginProtocol(t)
	cfg := f.config()
	cfg.HTTP = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed with test-password-not-a-real-credential and cookie-client")
	})
	client, err := NewClerkLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err == nil || err.Error() != "login HTTP request failed" {
		t.Fatalf("Login error = %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestNewClerkLoginValidatesConfiguration(t *testing.T) {
	valid := LoginConfig{
		WebOrigin: "https://venice.ai", ClerkBase: "https://clerk.venice.ai",
		SessionPath: filepath.Join(privateSessionDir(t), "session.json"),
	}
	tests := []struct {
		name   string
		mutate func(*LoginConfig)
	}{
		{name: "plain HTTP non-loopback web", mutate: func(c *LoginConfig) { c.WebOrigin = "http://venice.ai" }},
		{name: "plain HTTP non-loopback Clerk", mutate: func(c *LoginConfig) { c.ClerkBase = "http://clerk.venice.ai" }},
		{name: "localhost HTTP is not literal loopback", mutate: func(c *LoginConfig) { c.WebOrigin = "http://localhost:8080" }},
		{name: "URL credentials", mutate: func(c *LoginConfig) { c.WebOrigin = "https://user:pass@venice.ai" }},
		{name: "URL query", mutate: func(c *LoginConfig) { c.ClerkBase = "https://clerk.venice.ai?admin=true" }},
		{name: "URL path", mutate: func(c *LoginConfig) { c.ClerkBase = "https://clerk.venice.ai/api" }},
		{name: "missing session path", mutate: func(c *LoginConfig) { c.SessionPath = "" }},
		{name: "state outside private directory", mutate: func(c *LoginConfig) { c.PendingStatePath = "/tmp/pending" }},
		{name: "jar outside private directory", mutate: func(c *LoginConfig) { c.CookieJarPath = "/tmp/cookies" }},
		{name: "negative response bound", mutate: func(c *LoginConfig) { c.MaxResponseBytes = -1 }},
		{name: "excessive response bound", mutate: func(c *LoginConfig) { c.MaxResponseBytes = 5 << 20 }},
		{name: "bad Clerk query", mutate: func(c *LoginConfig) { c.ClerkQuery = "bad=%zz" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := valid
			test.mutate(&cfg)
			if client, err := NewClerkLogin(cfg); err == nil {
				t.Fatalf("NewClerkLogin unexpectedly succeeded: %#v", client)
			}
		})
	}
	t.Run("loopback HTTP and configurable query accepted", func(t *testing.T) {
		cfg := valid
		cfg.WebOrigin = "http://127.0.0.1:8080"
		cfg.ClerkBase = "http://[::1]:8081"
		cfg.ClerkQuery = "?__clerk_api_version=2025-11-10&_clerk_js_version=5.125.10"
		client, err := NewClerkLogin(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if client.clerkQuery != strings.TrimPrefix(cfg.ClerkQuery, "?") {
			t.Fatalf("Clerk query = %q", client.clerkQuery)
		}
	})
	t.Run("default query and profile", func(t *testing.T) {
		client, err := NewClerkLogin(valid)
		if err != nil {
			t.Fatal(err)
		}
		if client.clerkQuery != strings.TrimPrefix(clerkVersion, "?") || client.browser == "" || client.os == "" || client.userAgent == "" || client.maxResponseBytes != defaultLoginMaxResponseBytes {
			t.Fatalf("defaults not applied")
		}
	})
}

func TestNewClerkLoginDisablesHiddenHTTPClientCookieJar(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://clerk.venice.ai/")
	jar.SetCookies(u, []*http.Cookie{{Name: "hidden", Value: "must-not-be-sent"}})
	httpClient := &http.Client{Jar: jar}
	cfg := LoginConfig{
		HTTP: httpClient, WebOrigin: "https://venice.ai", ClerkBase: "https://clerk.venice.ai",
		SessionPath: filepath.Join(privateSessionDir(t), "session.json"),
	}
	client, err := NewClerkLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cloned, ok := client.http.(*http.Client)
	if !ok {
		t.Fatalf("HTTP client type = %T", client.http)
	}
	if cloned.Jar != nil {
		t.Fatal("hidden HTTP cookie jar was not disabled")
	}
	if httpClient.Jar != jar {
		t.Fatal("caller-owned HTTP client was mutated")
	}
}

func TestClerkCompleteLoginRejectsUnsafePendingState(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*pendingLoginState)
		mode   os.FileMode
	}{
		{name: "world readable", mode: 0o644},
		{name: "unknown field", mutate: func(s *pendingLoginState) { s.Version = 2 }},
		{name: "unsupported strategy", mutate: func(s *pendingLoginState) { s.Strategy = "backup_code" }},
		{name: "different session target", mutate: func(s *pendingLoginState) { s.SessionPath = "/tmp/other-session" }},
		{name: "unrelated cookie domain", mutate: func(s *pendingLoginState) {
			s.CookieJar.Cookies[0].Domain = "attacker.invalid"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newFakeLoginProtocol(t)
			f.factors = []map[string]any{{"strategy": "totp"}}
			client := f.client(t)
			pending, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(pending.PendingStatePath)
			if err != nil {
				t.Fatal(err)
			}
			var state pendingLoginState
			if err := json.Unmarshal(data, &state); err != nil {
				t.Fatal(err)
			}
			if test.mutate != nil {
				test.mutate(&state)
				data, err = json.Marshal(state)
				if err != nil {
					t.Fatal(err)
				}
			}
			mode := test.mode
			if mode == 0 {
				mode = 0o600
			}
			if err := os.WriteFile(pending.PendingStatePath, data, mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(pending.PendingStatePath, mode); err != nil {
				t.Fatal(err)
			}
			_, err = client.CompleteLogin(context.Background(), "123456")
			if err == nil || strings.Contains(err.Error(), "123456") {
				t.Fatalf("CompleteLogin error = %v", err)
			}
			if len(f.secondFactForms) != 0 {
				t.Fatal("unsafe pending state caused a second-factor request")
			}
		})
	}
}

func TestClerkCookieJarMatchingAndRotation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := &ClerkLogin{now: func() time.Time { return now }}
	response := &http.Response{Header: http.Header{}}
	response.Header.Add("Set-Cookie", "root=one; Path=/; HttpOnly")
	response.Header.Add("Set-Cookie", "scoped=two; Path=/v1/client; Secure")
	response.Header.Add("Set-Cookie", "expired=gone; Path=/; Max-Age=0")
	u, _ := url.Parse("https://clerk.venice.ai/v1/environment")
	if err := client.captureCookies(u, response); err != nil {
		t.Fatal(err)
	}
	if got := client.cookieHeader(u); got != "root=one" {
		t.Fatalf("initial Cookie = %q", got)
	}
	clientPath, _ := url.Parse("https://clerk.venice.ai/v1/client")
	if got := client.cookieHeader(clientPath); got != "scoped=two; root=one" {
		t.Fatalf("path-sorted Cookie = %q", got)
	}
	webURL, _ := url.Parse("https://venice.ai/v1/client")
	if got := client.cookieHeader(webURL); got != "" {
		t.Fatalf("cookies crossed origins: %q", got)
	}
	insecureURL, _ := url.Parse("http://127.0.0.1/v1/client")
	secureOnly := &ClerkLogin{now: client.now, cookies: []LoginCookie{{Name: "secure", Value: "value", Domain: "127.0.0.1", Path: "/", HostOnly: true, Secure: true}}}
	if got := secureOnly.cookieHeader(insecureURL); got != "" {
		t.Fatalf("secure cookie sent over HTTP: %q", got)
	}

	rotation := &http.Response{Header: http.Header{}}
	rotation.Header.Add("Set-Cookie", "root=rotated; Path=/")
	rotation.Header.Add("Set-Cookie", "scoped=; Path=/v1/client; Max-Age=0")
	if err := client.captureCookies(clientPath, rotation); err != nil {
		t.Fatal(err)
	}
	if got := client.cookieHeader(clientPath); got != "root=rotated" {
		t.Fatalf("rotated Cookie = %q", got)
	}
	if got := client.cookieHeader(u); got != "root=rotated" {
		t.Fatalf("default-path Cookie = %q", got)
	}

	badDomain := &http.Response{Header: http.Header{"Set-Cookie": {"stolen=value; Domain=attacker.invalid; Path=/"}}}
	if err := client.captureCookies(u, badDomain); err == nil {
		t.Fatal("accepted unrelated cookie domain")
	}
}

func TestWritePrivateLoginJSONRequiresPrivateDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	if err := writePrivateLoginJSON(path, map[string]string{"key": "value"}); err == nil {
		t.Fatal("wrote state into a group-accessible directory")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unsafe write left a file: %v", err)
	}
}

type loginFailingStateFile struct {
	name     string
	chmodErr error
	writeErr error
	syncErr  error
	closeErr error
	closed   bool
}

func (f *loginFailingStateFile) Name() string            { return f.name }
func (f *loginFailingStateFile) Chmod(os.FileMode) error { return f.chmodErr }
func (f *loginFailingStateFile) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len(p), nil
}
func (f *loginFailingStateFile) Sync() error { return f.syncErr }
func (f *loginFailingStateFile) Close() error {
	f.closed = true
	return f.closeErr
}

func TestWritePrivateLoginJSONOperationFailures(t *testing.T) {
	injected := errors.New("injected state failure")
	for _, test := range []struct {
		name       string
		lstatErr   error
		marshalErr error
		createErr  error
		chmodErr   error
		writeErr   error
		syncErr    error
		closeErr   error
		renameErr  error
	}{
		{name: "lstat", lstatErr: injected},
		{name: "marshal", marshalErr: injected},
		{name: "create", createErr: injected},
		{name: "chmod", chmodErr: injected},
		{name: "write", writeErr: injected},
		{name: "sync", syncErr: injected},
		{name: "close", closeErr: injected},
		{name: "rename", renameErr: injected},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := privateSessionDir(t)
			file := &loginFailingStateFile{
				name: filepath.Join(dir, ".login-state-test.tmp"), chmodErr: test.chmodErr,
				writeErr: test.writeErr, syncErr: test.syncErr, closeErr: test.closeErr,
			}
			removed := false
			ops := loginStateOps{
				lstat: func(string) (os.FileInfo, error) {
					if test.lstatErr != nil {
						return nil, test.lstatErr
					}
					return os.Lstat(dir)
				},
				marshal: func(any) ([]byte, error) {
					if test.marshalErr != nil {
						return nil, test.marshalErr
					}
					return []byte(`{"ok":true}`), nil
				},
				createTemp: func(string, string) (loginStateFile, error) { return file, test.createErr },
				remove:     func(string) error { removed = true; return nil },
				rename:     func(string, string) error { return test.renameErr },
			}
			err := writePrivateLoginJSONWithOps(filepath.Join(dir, "state.json"), map[string]bool{"ok": true}, ops)
			if !errors.Is(err, injected) {
				t.Fatalf("error = %v", err)
			}
			if test.lstatErr == nil && test.marshalErr == nil && test.createErr == nil && !removed {
				t.Fatal("temporary file was not removed")
			}
			if (test.chmodErr != nil || test.writeErr != nil || test.syncErr != nil || test.closeErr != nil) && !file.closed {
				t.Fatal("file was not closed")
			}
		})
	}
}

func TestLoginBaseURLRejectsMalformedInputs(t *testing.T) {
	for _, raw := range []string{
		"", "ftp://venice.ai", "https://user@venice.ai", "https://venice.ai/?x=1",
		"https://venice.ai/#fragment", "https://venice.ai/path", "http://localhost:80", "://bad",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := loginBaseURL(raw); err == nil {
				t.Fatalf("loginBaseURL(%q) succeeded", raw)
			}
		})
	}
	for _, raw := range []string{"https://venice.ai", "https://venice.ai/", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		if _, err := loginBaseURL(raw); err != nil {
			t.Fatalf("loginBaseURL(%q): %v", raw, err)
		}
	}
}

func TestClerkLoginValidatesCredentialsAndRequestConstruction(t *testing.T) {
	f := newFakeLoginProtocol(t)
	client := f.client(t)
	for _, credentials := range [][2]string{{"", "password"}, {"person@example.test", ""}, {"", ""}} {
		if _, err := client.Login(context.Background(), credentials[0], credentials[1]); err == nil {
			t.Fatal("empty credentials accepted")
		}
	}
	if len(f.requests) != 0 {
		t.Fatal("invalid credentials caused requests")
	}
	client.clerkBase = "://bad"
	if err := client.clerkRequest(context.Background(), http.MethodGet, "/v1/client", nil, &map[string]any{}); err == nil {
		t.Fatal("invalid Clerk request URL accepted")
	}
	client.webOrigin = "://bad"
	if err := client.webRequest(context.Background(), http.MethodGet, "/sign-in", nil, ""); err == nil {
		t.Fatal("invalid web request URL accepted")
	}
}

func TestClerkLoginRejectsInvalidTransportResponses(t *testing.T) {
	for _, test := range []struct {
		name     string
		response *http.Response
	}{
		{name: "nil response"},
		{name: "nil body", response: &http.Response{StatusCode: http.StatusOK}},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &ClerkLogin{http: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return test.response, nil
			})}
			req := httptest.NewRequest(http.MethodGet, "https://venice.ai/sign-in", nil)
			if _, err := client.do(req); err == nil {
				t.Fatal("invalid transport response accepted")
			}
		})
	}
}

type loginErrorReadCloser struct{ closed bool }

func (r *loginErrorReadCloser) Read([]byte) (int, error) {
	return 0, errors.New("injected read failure")
}
func (r *loginErrorReadCloser) Close() error { r.closed = true; return nil }

func TestClerkLoginResponseReadFailure(t *testing.T) {
	body := &loginErrorReadCloser{}
	client := &ClerkLogin{maxResponseBytes: 1024, now: time.Now, webOrigin: "https://venice.ai"}
	if _, err := client.readBounded(body); err == nil {
		t.Fatal("response read error ignored")
	}
	client.http = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body}, nil
	})
	if err := client.webRequest(context.Background(), http.MethodGet, "/sign-in", nil, ""); err == nil {
		t.Fatal("web response read error ignored")
	}
	if !body.closed {
		t.Fatal("response body was not closed")
	}
}

func TestClerkCookieCaptureRejectsInvalidCookieAndUsesExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := &ClerkLogin{now: func() time.Time { return now }}
	u, _ := url.Parse("https://clerk.venice.ai/v1/client/sign_ins")
	for _, raw := range []string{"bad=value; Domain=attacker.invalid; Path=/"} {
		response := &http.Response{Header: http.Header{"Set-Cookie": {raw}}}
		if err := client.captureCookies(u, response); err == nil {
			t.Fatalf("invalid cookie accepted: %q", raw)
		}
	}
	client.cookies = []LoginCookie{{Name: "old", Value: "value", Domain: "clerk.venice.ai", Path: "/"}}
	emptyName := &http.Response{Header: http.Header{"Set-Cookie": {"=empty-name; Path=/"}}}
	if err := client.captureCookies(u, emptyName); err != nil {
		t.Fatalf("parser-discarded empty-name cookie should be ignored: %v", err)
	}
	response := &http.Response{Header: http.Header{}}
	client.cookies = nil
	response.Header.Add("Set-Cookie", "defaulted=value; Secure")
	response.Header.Add("Set-Cookie", "absolute=expiry; Path=/; Expires="+now.Add(time.Hour).UTC().Format(http.TimeFormat))
	if err := client.captureCookies(u, response); err != nil {
		t.Fatal(err)
	}
	if len(client.cookies) != 2 || client.cookies[0].Path != "/v1/client" || client.cookies[1].ExpiresAt != now.Add(time.Hour).UnixMilli() {
		t.Fatalf("cookie defaults/expiry not preserved: %#v", client.cookies)
	}
	for path, want := range map[string]string{"": "/", "/": "/", "relative": "/", "/sign-in": "/", "/v1/client": "/v1", "/v1/client/": "/v1/client"} {
		if got := loginDefaultCookiePath(path); got != want {
			t.Fatalf("loginDefaultCookiePath(%q) = %q, want %q", path, got, want)
		}
	}
	matches := []LoginCookie{
		{Name: "host", Domain: "clerk.venice.ai", Path: "/", HostOnly: true},
		{Name: "parent", Domain: "venice.ai", Path: "/", HostOnly: false},
		{Name: "empty-path", Domain: "clerk.venice.ai", Path: "", HostOnly: true},
	}
	for _, cookie := range matches {
		if !loginCookieMatches(cookie, u) {
			t.Fatalf("cookie should match: %#v", cookie)
		}
	}
	other, _ := url.Parse("https://other.venice.ai/")
	if loginCookieMatches(matches[0], other) {
		t.Fatal("host-only cookie matched another host")
	}
}

func TestValidateLoginCookiesBoundsAndDomains(t *testing.T) {
	valid := LoginCookie{Name: "name", Value: "value", Domain: "clerk.venice.ai", Path: "/", HostOnly: true}
	if err := validateLoginCookies([]LoginCookie{valid}, "https://clerk.venice.ai"); err != nil {
		t.Fatal(err)
	}
	parent := valid
	parent.Domain = "venice.ai"
	parent.HostOnly = false
	if err := validateLoginCookies([]LoginCookie{parent}, "https://clerk.venice.ai"); err == nil {
		t.Fatal("parent domain accepted")
	}
	if err := validateLoginCookies([]LoginCookie{valid, valid}, "https://clerk.venice.ai"); err == nil {
		t.Fatal("duplicate cookie accepted")
	}
	if err := validateLoginCookies(make([]LoginCookie, 257), "https://clerk.venice.ai"); err == nil {
		t.Fatal("unbounded cookie jar accepted")
	}
	invalid := valid
	invalid.Value = ""
	if err := validateLoginCookies([]LoginCookie{invalid}, "https://clerk.venice.ai"); err == nil {
		t.Fatal("empty cookie value accepted")
	}
	if err := validateLoginCookies([]LoginCookie{valid}, "://bad"); err == nil {
		t.Fatal("invalid origin accepted")
	}
}

func TestReadPendingLoginStateRejectsMalformedFiles(t *testing.T) {
	dir := privateSessionDir(t)
	sessionPath := filepath.Join(dir, "session.json")
	jarPath := sessionPath + ".cookies.json"
	path := sessionPath + ".2fa"
	valid := pendingLoginState{
		Version: 1, SignInAttemptID: "sign_in", Strategy: "totp", SessionPath: sessionPath,
		CookieJarPath: jarPath, Email: "person@example.test",
		CookieJar: LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux"},
	}
	data, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPendingLoginState(path, sessionPath, jarPath); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{name: "malformed JSON", data: []byte("{"), mode: 0o600},
		{name: "incomplete", data: []byte(`{"version":1}`), mode: 0o600},
		{name: "too large", data: make([]byte, defaultLoginMaxResponseBytes+1), mode: 0o600},
		{name: "unsafe mode", data: data, mode: 0o604},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(path, test.data, test.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, test.mode); err != nil {
				t.Fatal(err)
			}
			if _, err := readPendingLoginState(path, sessionPath, jarPath); err == nil {
				t.Fatal("invalid pending state accepted")
			}
		})
	}
	if _, err := readPendingLoginState(filepath.Join(dir, "missing"), sessionPath, jarPath); err == nil {
		t.Fatal("missing state accepted")
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	otherDir := t.TempDir()
	if _, err := readPendingLoginState(path, filepath.Join(otherDir, "session.json"), filepath.Join(otherDir, "cookies.json")); err == nil {
		t.Fatal("state outside session directory accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPendingLoginState(link, sessionPath, jarPath); err == nil {
		t.Fatal("symlink state accepted")
	}
}

func TestCompleteLoginValidationAndFinishFallbacks(t *testing.T) {
	t.Run("invalid cookie jar profile", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.factors = []map[string]any{{"strategy": "totp"}}
		client := f.client(t)
		pending, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
		if err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(pending.PendingStatePath)
		var state pendingLoginState
		_ = json.Unmarshal(data, &state)
		state.CookieJar.Browser = ""
		data, _ = json.Marshal(state)
		_ = os.WriteFile(pending.PendingStatePath, data, 0o600)
		if _, err := client.CompleteLogin(context.Background(), "123456"); err == nil {
			t.Fatal("invalid cookie jar profile accepted")
		}
	})
	t.Run("second factor transport error", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.factors = []map[string]any{{"strategy": "totp"}}
		client := f.client(t)
		if _, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err != nil {
			t.Fatal(err)
		}
		client.http = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("private transport detail") })
		if _, err := client.CompleteLogin(context.Background(), "123456"); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("UID and subject fallbacks", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.factors = []map[string]any{{"strategy": "totp"}}
		client := f.client(t)
		if _, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err != nil {
			t.Fatal(err)
		}
		f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/v1/client/sign_ins/sign_in_test_123/attempt_second_factor" {
				return false
			}
			loginTestWriteJSON(w, map[string]any{"response": map[string]any{"created_session_id": "sess_test_123"}})
			return true
		}
		if _, err := client.CompleteLogin(context.Background(), "123456"); err != nil {
			t.Fatal(err)
		}
		session, err := LoadSession(f.sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		if session.UID != "user_test_123" {
			t.Fatalf("UID fallback = %q", session.UID)
		}
	})
}

func TestFinishLoginPersistenceFailures(t *testing.T) {
	t.Run("missing client cookie", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.webHook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/sign-in/continue" {
				return false
			}
			_, _ = io.WriteString(w, "continue-response")
			return true
		}
		client := f.client(t)
		client.cookies = nil
		f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/v1/client/sessions/sess_test_123/touch" {
				return false
			}
			loginTestWriteJSON(w, map[string]any{"response": map[string]any{
				"last_active_token": map[string]any{"jwt": f.jwt},
			}})
			return true
		}
		err := client.finishLogin(context.Background(), "sess_test_123", "", "person@example.test")
		if err == nil || !strings.Contains(err.Error(), "client cookie") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("session directory becomes unsafe", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.webHook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/sign-in/continue" {
				return false
			}
			_, _ = io.WriteString(w, "continue-response")
			return true
		}
		client := f.client(t)
		client.cookies = []LoginCookie{{Name: "__client", Value: "cookie", Domain: "127.0.0.1", Path: "/"}}
		if err := os.Chmod(filepath.Dir(f.sessionPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := client.finishLogin(context.Background(), "sess_test_123", "user_test_123", "person@example.test"); err == nil || !strings.Contains(err.Error(), "save login cookie jar") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("cookie jar path is a directory", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.webHook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/sign-in/continue" {
				return false
			}
			_, _ = io.WriteString(w, "continue-response")
			return true
		}
		client := f.client(t)
		client.cookies = []LoginCookie{{Name: "__client", Value: "cookie", Domain: "127.0.0.1", Path: "/"}}
		if err := os.Mkdir(client.cookieJarPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := client.finishLogin(context.Background(), "sess_test_123", "user_test_123", "person@example.test"); err == nil || !strings.Contains(err.Error(), "preserve login cookie jar") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestPendingStateWriteFailureIsSanitized(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.factors = []map[string]any{{"strategy": "totp"}}
	cfg := f.config()
	cfg.PendingStatePath = f.sessionPath + ".2fa"
	client, err := NewClerkLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(client.pendingStatePath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err == nil || strings.Contains(err.Error(), "test-password") {
		t.Fatalf("error = %v", err)
	}
}

func TestClerkCompleteLoginRejectsBlankCode(t *testing.T) {
	f := newFakeLoginProtocol(t)
	client := f.client(t)
	_, err := client.CompleteLogin(context.Background(), " 	\n")
	if err == nil || strings.Contains(err.Error(), " 	\n") {
		t.Fatalf("blank code error = %v", err)
	}
	if len(f.requests) != 0 {
		t.Fatalf("blank code caused network requests")
	}
}

func TestClerkLoginSecondFactorSelectionAndPreparation(t *testing.T) {
	tests := []struct {
		name           string
		factors        []map[string]any
		wantStrategy   string
		wantSafeID     string
		wantPrepare    bool
		wantPrepareKey string
		wantPrepareID  string
	}{
		{
			name: "email code has priority and prepares",
			factors: []map[string]any{
				{"strategy": "totp"},
				{"strategy": "phone_code", "phone_number_id": "phone_123", "safe_identifier": "+1 XXX XXX 1234"},
				{"strategy": "email_code", "email_address_id": "email_123", "safe_identifier": "p***@example.test"},
			},
			wantStrategy: "email_code", wantSafeID: "p***@example.test", wantPrepare: true,
			wantPrepareKey: "email_address_id", wantPrepareID: "email_123",
		},
		{
			name: "totp has priority over phone and needs no prepare",
			factors: []map[string]any{
				{"strategy": "phone_code", "phone_number_id": "phone_123"},
				{"strategy": "totp", "safe_identifier": "authenticator"},
			},
			wantStrategy: "totp", wantSafeID: "authenticator", wantPrepare: false,
		},
		{
			name: "phone code prepares",
			factors: []map[string]any{
				{"strategy": "phone_code", "phone_number_id": "phone_123", "safe_identifier": "+1 XXX XXX 1234"},
			},
			wantStrategy: "phone_code", wantSafeID: "+1 XXX XXX 1234", wantPrepare: true,
			wantPrepareKey: "phone_number_id", wantPrepareID: "phone_123",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newFakeLoginProtocol(t)
			f.factors = test.factors
			client := f.client(t)
			result, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
			if err != nil {
				t.Fatalf("Login: %v", err)
			}
			if result.Status != LoginStatusNeedsSecondFactor || result.Strategy != test.wantStrategy || result.SafeIdentifier != test.wantSafeID || result.PendingStatePath != f.sessionPath+".2fa" {
				t.Fatalf("unexpected second-factor result: %#v", result)
			}
			f.mu.Lock()
			prepareCount := len(f.prepareForms)
			var prepare url.Values
			if prepareCount > 0 {
				prepare = f.prepareForms[0]
			}
			f.mu.Unlock()
			if test.wantPrepare && prepareCount != 1 || !test.wantPrepare && prepareCount != 0 {
				t.Fatalf("prepare call count = %d, want prepare %v", prepareCount, test.wantPrepare)
			}
			if test.wantPrepare {
				if prepare.Get("strategy") != test.wantStrategy || prepare.Get(test.wantPrepareKey) != test.wantPrepareID {
					t.Fatalf("unexpected prepare form")
				}
			}

			statePath := result.PendingStatePath
			info, err := os.Stat(statePath)
			if err != nil {
				t.Fatalf("stat pending state: %v", err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("pending state mode = %o", info.Mode().Perm())
			}
			data, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "test-password-not-a-real-credential") {
				t.Fatal("pending state contains password")
			}
			var state pendingLoginState
			if err := json.Unmarshal(data, &state); err != nil {
				t.Fatalf("decode pending state: %v", err)
			}
			if state.SignInAttemptID != "sign_in_test_123" || state.Strategy != test.wantStrategy || state.SessionPath != f.sessionPath || state.CookieJarPath != f.sessionPath+".cookies.json" {
				t.Fatalf("incomplete pending state")
			}
			if state.Browser != "chrome_test" || state.OS != "test-os" || state.CookieJar.Browser != "chrome_test" || state.CookieJar.OS != "test-os" || len(state.CookieJar.Cookies) != 3 {
				t.Fatalf("pending state did not preserve browser profile and complete cookie jar")
			}
			if !strings.Contains(string(data), "keep-me") || !strings.Contains(string(data), "web-device-cookie") || !strings.Contains(string(data), "cookie-client") {
				t.Fatalf("pending state omitted cookies")
			}
			if _, err := os.Stat(f.sessionPath); !os.IsNotExist(err) {
				t.Fatalf("session saved before second factor: %v", err)
			}
			renderedResult := fmt.Sprintf("%#v", result)
			for _, secret := range []string{"test-password-not-a-real-credential", "cookie-client", "keep-me", f.jwt} {
				if strings.Contains(renderedResult, secret) {
					t.Fatalf("result exposed sensitive material")
				}
			}
		})
	}
}

func TestClerkLoginRemainingErrorBranches(t *testing.T) {
	t.Run("first factor request failure", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.faultPath = "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor"
		f.faultTarget = "clerk"
		f.faultStatus = http.StatusBadRequest
		f.faultBody = "test-password-not-a-real-credential"
		_, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
		if err == nil || strings.Contains(err.Error(), "test-password") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("second factor finish failure", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.factors = []map[string]any{{"strategy": "totp"}}
		client := f.client(t)
		if _, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err != nil {
			t.Fatal(err)
		}
		f.faultPath = "/sign-in/continue"
		f.faultTarget = "web"
		f.faultStatus = http.StatusBadGateway
		if _, err := client.CompleteLogin(context.Background(), "123456"); err == nil {
			t.Fatal("finish failure ignored")
		}
	})
	t.Run("client bootstrap failure", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.faultPath = "/v1/client"
		f.faultTarget = "clerk"
		f.faultStatus = http.StatusBadGateway
		if _, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err == nil {
			t.Fatal("client bootstrap failure ignored")
		}
	})
	t.Run("invalid response cookie closes body", func(t *testing.T) {
		body := &loginErrorReadCloser{}
		client := &ClerkLogin{now: time.Now, http: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK, Body: body,
				Header: http.Header{"Set-Cookie": {"bad=value; Domain=attacker.invalid; Path=/"}},
			}, nil
		})}
		req := httptest.NewRequest(http.MethodGet, "https://clerk.venice.ai/v1/client", nil)
		if _, err := client.do(req); err == nil {
			t.Fatal("invalid response cookie accepted")
		}
		if !body.closed {
			t.Fatal("body not closed after cookie rejection")
		}
	})
}

func TestClerkCookieExpiryAndDomainSorting(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := &ClerkLogin{
		now: func() time.Time { return now },
		cookies: []LoginCookie{
			{Name: "expired", Value: "old", Domain: "clerk.venice.ai", Path: "/", ExpiresAt: now.UnixMilli()},
			{Name: "z", Value: "last", Domain: "z.venice.ai", Path: "/"},
			{Name: "a", Value: "first", Domain: "a.venice.ai", Path: "/"},
			{Name: "host", Value: "value", Domain: "other.invalid", Path: "/", HostOnly: true},
		},
	}
	u, _ := url.Parse("https://clerk.venice.ai/v1/client")
	if got := client.cookieHeader(u); got != "" {
		t.Fatalf("expired or mismatched cookies sent: %q", got)
	}
	jar := client.cookieJar()
	if len(jar.Cookies) != 4 || jar.Cookies[0].Domain != "a.venice.ai" || jar.Cookies[1].Domain != "clerk.venice.ai" || jar.Cookies[2].Domain != "other.invalid" || jar.Cookies[3].Domain != "z.venice.ai" {
		t.Fatalf("cookie jar not deterministically sorted: %#v", jar.Cookies)
	}
	hostOnly := LoginCookie{Name: "host", Domain: "clerk.venice.ai", Path: "/", HostOnly: true}
	other, _ := url.Parse("https://sub.clerk.venice.ai/")
	if loginCookieMatches(hostOnly, other) {
		t.Fatal("host-only cookie matched subdomain")
	}
	domain := hostOnly
	domain.HostOnly = false
	if !loginCookieMatches(domain, other) {
		t.Fatal("domain cookie did not match subdomain")
	}
}

func TestClerkLoginFinalErrorBranches(t *testing.T) {
	t.Run("web session bootstrap failure", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.faultPath = "/api/auth/session"
		f.faultTarget = "web"
		f.faultStatus = http.StatusBadGateway
		if _, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err == nil {
			t.Fatal("web session bootstrap failure ignored")
		}
	})
	t.Run("touch request failure", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.faultPath = "/v1/client/sessions/sess_test_123/touch"
		f.faultTarget = "clerk"
		f.faultStatus = http.StatusBadGateway
		if _, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err == nil {
			t.Fatal("touch failure ignored")
		}
	})
	t.Run("pending file read failure", func(t *testing.T) {
		dir := privateSessionDir(t)
		path := filepath.Join(dir, "session.json.2fa")
		sessionPath := filepath.Join(dir, "session.json")
		jarPath := sessionPath + ".cookies.json"
		if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		injected := errors.New("injected read failure")
		_, err := readPendingLoginStateWithOps(path, sessionPath, jarPath, os.Lstat, func(string) ([]byte, error) {
			return nil, injected
		})
		if !errors.Is(err, injected) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("pending cleanup failure", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.factors = []map[string]any{{"strategy": "totp"}}
		client := f.client(t)
		if _, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err != nil {
			t.Fatal(err)
		}
		client.removePending = func(string) error { return errors.New("injected remove failure") }
		if _, err := client.CompleteLogin(context.Background(), "123456"); err == nil || !strings.Contains(err.Error(), "clear pending") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("missing pending cleanup is success", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.factors = []map[string]any{{"strategy": "totp"}}
		client := f.client(t)
		if _, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err != nil {
			t.Fatal(err)
		}
		client.removePending = func(string) error { return os.ErrNotExist }
		if _, err := client.CompleteLogin(context.Background(), "123456"); err != nil {
			t.Fatalf("missing pending cleanup should be idempotent: %v", err)
		}
	})
	t.Run("nil removal defaults to os remove", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.factors = []map[string]any{{"strategy": "totp"}}
		client := f.client(t)
		pending, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
		if err != nil {
			t.Fatal(err)
		}
		client.removePending = nil
		if _, err := client.CompleteLogin(context.Background(), "123456"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(pending.PendingStatePath); !os.IsNotExist(err) {
			t.Fatalf("pending file remains: %v", err)
		}
	})
}

func TestCaptureCookieRejectsMalformedParsedCookies(t *testing.T) {
	client := &ClerkLogin{now: time.Now}
	u, _ := url.Parse("https://clerk.venice.ai/v1/client")
	for _, cookie := range []*http.Cookie{
		{Name: "", Value: "value"},
		{Name: "bad=name", Value: "value"},
		{Name: "bad\nname", Value: "value"},
		{Name: "name", Value: "bad;value"},
		{Name: "name", Value: "bad\r\nvalue"},
	} {
		if err := client.captureCookie(u, cookie); err == nil {
			t.Fatalf("malformed cookie accepted: %#v", cookie)
		}
	}
}
