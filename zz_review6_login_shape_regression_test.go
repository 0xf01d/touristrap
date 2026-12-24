package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Converted complete review6 login probe: ambiguous credentials must fail
// before finish requests and leave prior credential files byte/mode identical.
type review6LoginFileState struct {
	data []byte
	mode os.FileMode
}

func review6ReadLoginFileState(t *testing.T, path string) review6LoginFileState {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return review6LoginFileState{data: data, mode: info.Mode().Perm()}
}

func review6RequireLoginFileState(t *testing.T, path string, want review6LoginFileState) {
	t.Helper()
	got := review6ReadLoginFileState(t, path)
	if string(got.data) != string(want.data) || got.mode != want.mode {
		t.Fatalf("%s changed: bytes equal=%v mode=%o want %o", path, string(got.data) == string(want.data), got.mode, want.mode)
	}
}

func review6SeedPriorLoginFiles(t *testing.T, f *fakeLoginProtocol, mode os.FileMode) (review6LoginFileState, review6LoginFileState) {
	t.Helper()
	old := Session{Client: "prior-root", UserAgent: "prior-agent", SessionID: "prior-session", UID: "prior-user", Access: "prior-access", Expires: 1234}
	if err := SaveSession(f.sessionPath, old); err != nil {
		t.Fatal(err)
	}
	jarPath := f.sessionPath + ".cookies.json"
	if err := os.WriteFile(jarPath, []byte("prior-jar-noncanonical\n"), mode); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{f.sessionPath, jarPath} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	return review6ReadLoginFileState(t, f.sessionPath), review6ReadLoginFileState(t, jarPath)
}

func review6CountLoginPath(f *fakeLoginProtocol, path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, request := range f.requests {
		if strings.HasSuffix(request, " "+path) {
			count++
		}
	}
	return count
}

func TestReview6FixOriginalAdv4StrictSelectorRejectsRootAndNarrow(t *testing.T) {
	f := newFakeLoginProtocol(t)
	oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
	client := f.client(t)
	client.cookies = []LoginCookie{
		{Name: "__client", Value: "root", Domain: "127.0.0.1", Path: "/", HostOnly: true},
		{Name: "__client", Value: "narrow", Domain: "127.0.0.1", Path: "/v1/client/sessions", HostOnly: true},
	}
	if err := client.finishLogin(context.Background(), "sess_test_123", "user_test_123", "person@example.test"); err == nil {
		t.Fatal("original adv4 root+narrow shape reached successful finishLogin")
	}
	if len(f.requests) != 0 {
		t.Fatalf("original adv4 shape made requests: %v", f.requests)
	}
	review6RequireLoginFileState(t, f.sessionPath, oldSession)
	review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
}

func TestReview6FixContinueIntroducedAmbiguityFailsBeforeTouch(t *testing.T) {
	f := newFakeLoginProtocol(t)
	oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
	var touches atomic.Int32
	f.webHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/sign-in/continue" {
			return false
		}
		w.Header().Add("Set-Cookie", "__client=continue-narrow; Path=/v1/client/sessions; HttpOnly")
		_, _ = w.Write([]byte("continue-response"))
		return true
	}
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/client/sessions/sess_test_123/touch" {
			touches.Add(1)
		}
		return false
	}
	result, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err == nil || result.Status == LoginStatusSuccess {
		t.Fatalf("continue-introduced ambiguity succeeded: result=%q err=%v", result.Status, err)
	}
	if touches.Load() != 0 {
		t.Fatalf("touch sent after continue introduced ambiguity: count=%d", touches.Load())
	}
	review6RequireLoginFileState(t, f.sessionPath, oldSession)
	review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
}

func TestReview6FixDirectFinishRejectsAmbiguityBeforeAnyRequest(t *testing.T) {
	for _, test := range []struct {
		name    string
		cookies []LoginCookie
	}{
		{name: "duplicate", cookies: []LoginCookie{
			{Name: "__client", Value: "root", Domain: "127.0.0.1", Path: "/", HostOnly: true},
			{Name: "__client", Value: "root", Domain: "127.0.0.1", Path: "/", HostOnly: true},
		}},
		{name: "expired duplicate startup rejection", cookies: []LoginCookie{
			{Name: "__client", Value: "root", Domain: "127.0.0.1", Path: "/", HostOnly: true},
			{Name: "__client", Value: "root", Domain: "127.0.0.1", Path: "/", HostOnly: true, ExpiresAt: 1},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFakeLoginProtocol(t)
			oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
			client := f.client(t)
			client.cookies = test.cookies
			if err := client.finishLogin(context.Background(), "sess_test_123", "user_test_123", "person@example.test"); err == nil {
				t.Fatal("direct finishLogin accepted invalid credentials")
			}
			if len(f.requests) != 0 {
				t.Fatalf("direct finishLogin made requests before validation: %v", f.requests)
			}
			review6RequireLoginFileState(t, f.sessionPath, oldSession)
			review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
		})
	}
}

func TestReview6FixTouchIntroducedAmbiguityPreservesPriorFiles(t *testing.T) {
	for _, test := range []struct {
		name   string
		cookie string
	}{
		{name: "narrow credential", cookie: "__client=touch-narrow; Path=/v1/client/sessions; HttpOnly"},
		{name: "same value narrow credential", cookie: "__client=cookie-client; Path=/v1/client/sessions; HttpOnly"},
		{name: "mixed wallet", cookie: "__venice-auth.session-token=touch-wallet; Path=/; HttpOnly"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFakeLoginProtocol(t)
			oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o400)
			var touches atomic.Int32
			f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/v1/client/sessions/sess_test_123/touch" {
					return false
				}
				touches.Add(1)
				w.Header().Add("Set-Cookie", test.cookie)
				loginTestWriteJSON(w, map[string]any{"response": map[string]any{"last_active_token": map[string]any{"jwt": f.jwt}}})
				return true
			}
			result, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
			if err == nil || result.Status == LoginStatusSuccess {
				t.Fatalf("touch-introduced ambiguity succeeded: result=%q err=%v", result.Status, err)
			}
			if touches.Load() != 1 {
				t.Fatalf("touch count=%d, want one post-response validation opportunity", touches.Load())
			}
			review6RequireLoginFileState(t, f.sessionPath, oldSession)
			review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
		})
	}
}

func TestReview6FixTouchRootRotationFailsClosedAndPreservesPriorFiles(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := newFakeLoginProtocol(t)
	oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
	f.jwt = loginTestJWT(t, "user_test_123", now.Add(time.Hour).Unix())
	cfg := f.config()
	cfg.Now = func() time.Time { return now }
	client, err := NewClerkLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var touchCookie string
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/client/sessions/sess_test_123/touch" {
			return false
		}
		touchCookie = r.Header.Get("Cookie")
		w.Header().Add("Set-Cookie", "__client=cookie-final; Path=/; HttpOnly")
		loginTestWriteJSON(w, map[string]any{"response": map[string]any{"last_active_token": map[string]any{"jwt": f.jwt}}})
		return true
	}
	result, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err == nil || result.Status == LoginStatusSuccess {
		t.Fatalf("root rotation login succeeded: result=%q err=%v", result.Status, err)
	}
	if !strings.Contains(touchCookie, "__client=cookie-client") || strings.Contains(touchCookie, "__client=cookie-final") {
		t.Fatalf("touch did not use the pre-rotation root generation: %q", touchCookie)
	}
	review6RequireLoginFileState(t, f.sessionPath, oldSession)
	review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
}

func TestReview6FixValidRootRotationAndAncillaryCookiesSucceed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := newFakeLoginProtocol(t)
	f.jwt = loginTestJWT(t, "user_test_123", now.Add(time.Hour).Unix())
	cfg := f.config()
	cfg.Now = func() time.Time { return now }
	client, err := NewClerkLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var touchCookie string
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/client/sessions/sess_test_123/touch" {
			return false
		}
		touchCookie = r.Header.Get("Cookie")
		w.Header().Add("Set-Cookie", "path_ancillary=allowed; Path=/v1/client/sessions; HttpOnly")
		loginTestWriteJSON(w, map[string]any{"response": map[string]any{"last_active_token": map[string]any{"jwt": f.jwt}}})
		return true
	}
	result, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err != nil || result.Status != LoginStatusSuccess {
		t.Fatalf("valid root login failed: result=%q err=%v", result.Status, err)
	}
	saved, err := LoadSession(f.sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Client != "cookie-client" || saved.Access != f.jwt || !strings.Contains(touchCookie, "__client=cookie-client") || strings.Contains(touchCookie, "__client=cookie-final") {
		t.Fatalf("saved scalar/JWT do not match touch generation: saved=%+v touch=%q", saved, touchCookie)
	}
	data, err := os.ReadFile(f.sessionPath + ".cookies.json")
	if err != nil {
		t.Fatal(err)
	}
	var jar LoginCookieJar
	if err := json.Unmarshal(data, &jar); err != nil {
		t.Fatal(err)
	}
	if err := validateChatCredentialShape(saved, jar, true, f.clerk.URL, f.clerk.URL, now); err != nil {
		t.Fatalf("normal Chat rejects successful login output: %v", err)
	}
	foundAncillary := false
	for _, cookie := range jar.Cookies {
		if cookie.Name == "path_ancillary" && cookie.Path == "/v1/client/sessions" {
			foundAncillary = true
		}
	}
	if !foundAncillary {
		t.Fatal("path-scoped ancillary cookie was not preserved")
	}

	var chats atomic.Int32
	var chatCookie, chatAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sessions/sess_test_123/tokens":
			loginTestWriteJSON(w, map[string]any{"jwt": f.jwt})
		case "/api/app/user/client_attestation/mint":
			loginTestWriteJSON(w, map[string]any{"token": "synthetic-attestation"})
		case "/api/inference/chat/agents/ad-hoc":
			chats.Add(1)
			chatCookie, chatAuth = r.Header.Get("Cookie"), r.Header.Get("Authorization")
			_, _ = w.Write([]byte("ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	upstream := NewVeniceClient(f.sessionPath, api.URL, api.URL, api.Client())
	upstream.Now = func() time.Time { return now }
	if err := loadOptionalLoginJar(upstream, f.sessionPath, f.web.URL, api.URL); err != nil {
		t.Fatalf("normal startup rejected valid login output: %v", err)
	}
	body, err := upstream.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatalf("normal Chat rejected valid login output: %v", err)
	}
	body.Close()
	if chats.Load() != 1 || chatAuth != "Bearer "+f.jwt || !strings.Contains(chatCookie, "__client="+saved.Client) {
		t.Fatalf("Chat did not use one saved generation: chats=%d cookie=%q authMatch=%v", chats.Load(), chatCookie, chatAuth == "Bearer "+f.jwt)
	}
}

func TestReview6FixSecondFactorRejectsAmbiguityBeforePendingState(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.factors = []map[string]any{{"strategy": "totp"}}
	oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor" {
			w.Header().Add("Set-Cookie", "__client=pending-narrow; Path=/v1/client/sessions; HttpOnly")
		}
		return false
	}
	result, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err == nil || result.Status == LoginStatusNeedsSecondFactor {
		t.Fatalf("ambiguous pending login succeeded: result=%q err=%v", result.Status, err)
	}
	if _, statErr := os.Stat(f.sessionPath + ".2fa"); !os.IsNotExist(statErr) {
		t.Fatalf("ambiguous pending state was written: %v", statErr)
	}
	review6RequireLoginFileState(t, f.sessionPath, oldSession)
	review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
}

func TestReview6FixSecondFactorRejectsAmbiguityAndPreservesPendingState(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.factors = []map[string]any{{"strategy": "totp"}}
	client := f.client(t)
	pending, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err != nil || pending.Status != LoginStatusNeedsSecondFactor {
		t.Fatalf("valid pending login: result=%q err=%v", pending.Status, err)
	}
	pendingBefore := review6ReadLoginFileState(t, pending.PendingStatePath)
	oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/client/sign_ins/sign_in_test_123/attempt_second_factor" {
			w.Header().Add("Set-Cookie", "__client=second-narrow; Path=/v1/client/sessions; HttpOnly")
		}
		return false
	}
	result, err := client.CompleteLogin(context.Background(), "123456")
	if err == nil || result.Status == LoginStatusSuccess {
		t.Fatalf("ambiguous second factor succeeded: result=%q err=%v", result.Status, err)
	}
	if review6CountLoginPath(f, "/sign-in/continue") != 0 || review6CountLoginPath(f, "/v1/client/sessions/sess_test_123/touch") != 0 {
		t.Fatal("ambiguous second factor reached finish requests")
	}
	review6RequireLoginFileState(t, pending.PendingStatePath, pendingBefore)
	review6RequireLoginFileState(t, f.sessionPath, oldSession)
	review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
}

func TestReview6FixValidSecondFactorLoginSucceeds(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.factors = []map[string]any{{"strategy": "totp"}}
	first := f.client(t)
	pending, err := first.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err != nil {
		t.Fatal(err)
	}
	second := f.client(t)
	result, err := second.CompleteLogin(context.Background(), "123456")
	if err != nil || result.Status != LoginStatusSuccess {
		t.Fatalf("valid second factor failed: result=%q err=%v", result.Status, err)
	}
	if _, err := os.Stat(pending.PendingStatePath); !os.IsNotExist(err) {
		t.Fatalf("pending state not cleared: %v", err)
	}
	saved, err := LoadSession(f.sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Client != "cookie-client" || saved.Access != f.jwt {
		t.Fatalf("valid second-factor session mismatch: %+v", saved)
	}
}

func TestReview6FixFailedLoginDoesNotReplacePriorFilesWhenPersistenceFails(t *testing.T) {
	f := newFakeLoginProtocol(t)
	oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o600)
	client := f.client(t)
	client.saveSession = func(string, Session) error { return errors.New("injected session failure") }
	if _, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err == nil {
		t.Fatal("injected persistence failure succeeded")
	}
	review6RequireLoginFileState(t, f.sessionPath, oldSession)
	review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
}

func TestReview6FixCompleteLoginRejectsNarrowAndRootBeforeFinish(t *testing.T) {
	for _, test := range []struct {
		name      string
		duplicate string
		path      string
	}{
		{name: "different narrow and root", duplicate: "narrow", path: "/v1/client/sessions"},
		{name: "same value narrow and root", duplicate: "cookie-client", path: "/v1/client/sessions"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFakeLoginProtocol(t)
			oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
			var touches atomic.Int32
			f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path == "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor" {
					w.Header().Add("Set-Cookie", "__client="+test.duplicate+"; Path="+test.path+"; HttpOnly")
				}
				if r.URL.Path == "/v1/client/sessions/sess_test_123/touch" {
					touches.Add(1)
				}
				return false
			}
			result, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
			if err == nil || result.Status == LoginStatusSuccess {
				t.Fatalf("ambiguous login succeeded: result=%q err=%v", result.Status, err)
			}
			if touches.Load() != 0 || review6CountLoginPath(f, "/sign-in/continue") != 0 {
				t.Fatalf("ambiguous shape reached finish requests: touches=%d continue=%d", touches.Load(), review6CountLoginPath(f, "/sign-in/continue"))
			}
			review6RequireLoginFileState(t, f.sessionPath, oldSession)
			review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
		})
	}
}
