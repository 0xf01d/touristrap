package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReverifyFixFailedReloginPreservesPriorCredentials(t *testing.T) {
	f := newFakeLoginProtocol(t)
	oldSession := Session{Client: "old-client", UserAgent: "old-agent", SessionID: "old-session", UID: "old-user", Email: "old@example.test", Access: loginTestJWT(t, "old-user", time.Now().Add(time.Hour).Unix()), Expires: time.Now().Add(time.Hour).UnixMilli()}
	if err := SaveSession(f.sessionPath, oldSession); err != nil {
		t.Fatal(err)
	}
	oldJar := LoginCookieJar{Version: 1, Browser: "old-browser", OS: "old-os", Cookies: []LoginCookie{{Name: "__client", Value: "old-client", Domain: "127.0.0.1", Path: "/", HostOnly: true}}}
	oldData, _ := json.Marshal(oldJar)
	oldData = append(oldData, '\n')
	jarPath := f.sessionPath + ".cookies.json"
	if err := os.WriteFile(jarPath, oldData, 0o600); err != nil {
		t.Fatal(err)
	}
	oldSessionData, err := os.ReadFile(f.sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	client := f.client(t)
	client.saveSession = func(string, Session) error { return errors.New("injected session failure") }
	if _, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err == nil {
		t.Fatal("failed login unexpectedly succeeded")
	}
	gotSession, err := LoadSession(f.sessionPath)
	if err != nil || gotSession != oldSession {
		t.Fatalf("prior session changed: %+v, %v", gotSession, err)
	}
	gotSessionData, err := os.ReadFile(f.sessionPath)
	if err != nil || string(gotSessionData) != string(oldSessionData) {
		t.Fatalf("prior session bytes changed: %q, %v", gotSessionData, err)
	}
	gotJar, err := os.ReadFile(jarPath)
	if err != nil || string(gotJar) != string(oldData) {
		t.Fatalf("prior jar changed: %q, %v", gotJar, err)
	}
	for _, path := range []string{f.sessionPath, jarPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("credential mode for %s = %v, %v", path, info.Mode(), err)
		}
	}
}

func TestReverifyFixPendingEmptyUIDCannotSwitchAccount(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.factors = []map[string]any{{"strategy": "totp"}}
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor":
			loginTestWriteJSON(w, map[string]any{"response": map[string]any{"status": "needs_second_factor", "supported_second_factors": f.factors}})
			return true
		case "/v1/client/sign_ins/sign_in_test_123/attempt_second_factor":
			loginTestWriteJSON(w, map[string]any{"response": map[string]any{"status": "complete", "created_session_id": "sess_test_123", "created_user_id": "user-victim-B"}})
			return true
		}
		return false
	}
	f.jwt = loginTestJWT(t, "user-victim-B", time.Now().Add(time.Hour).Unix())
	if _, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err == nil || !strings.Contains(err.Error(), "identify the account") {
		t.Fatalf("empty pending UID error = %v", err)
	}
}

func TestReverifyFixRotationInvalidatesCachedJWT(t *testing.T) {
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	jwtA := loginTestJWT(t, "user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "__client=cookie-B; Path=/")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/client/sessions/session-A/tokens" {
			_, _ = w.Write([]byte(`{"jwt":"` + loginTestJWT(t, "user-A", time.Now().Add(time.Hour).Unix()) + `"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: u.Hostname(), Path: "/", HostOnly: true}}}
	data, _ := json.Marshal(jar)
	if err := os.WriteFile(path+".cookies.json", data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	if err := client.LoadLoginCookieJar(path+".cookies.json", server.URL); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/client", nil)
	resp, err := client.do(req, client.currentSession())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if client.currentSession().Access != "" || client.currentSession().Expires != 0 {
		t.Fatalf("cached JWT survived rotation: %+v", client.currentSession())
	}
	if _, err := client.mintToken(context.Background(), false); err != nil {
		t.Fatalf("pinned re-mint after rotation error = %v", err)
	}
}
