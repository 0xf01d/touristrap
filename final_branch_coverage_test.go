package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestCoverageLoginBackupAndPendingBranches(t *testing.T) {
	t.Run("lstat failure", func(t *testing.T) {
		login := &ClerkLogin{lstatFile: func(string) (os.FileInfo, error) { return nil, errors.New("lstat failure") }}
		if err := login.finishLoginPersistence(Session{}); err == nil || !strings.Contains(err.Error(), "preserve login cookie jar") {
			t.Fatalf("lstat error = %v", err)
		}
	})

	t.Run("nil hooks use defaults and backup errors fail closed", func(t *testing.T) {
		dir := privateSessionDir(t)
		login := &ClerkLogin{sessionPath: dir + "/session.json", cookieJarPath: dir + "/cookies.json"}
		login.saveJar = func(string) error { return nil }
		login.saveSession = func(string, Session) error { return nil }
		if err := login.finishLoginPersistence(Session{Client: "new", UserAgent: "agent"}); err != nil {
			t.Fatal(err)
		}

		login.readFile = func(string) ([]byte, error) { return nil, errors.New("read failure") }
		if err := os.WriteFile(login.cookieJarPath, []byte("old-jar"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(login.sessionPath, []byte("old-session"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := login.finishLoginPersistence(Session{}); err == nil || !strings.Contains(err.Error(), "preserve login cookie jar") {
			t.Fatalf("jar backup error = %v", err)
		}
		login.readFile = func(path string) ([]byte, error) {
			if path == login.sessionPath {
				return nil, errors.New("read failure")
			}
			return os.ReadFile(path)
		}
		if err := login.finishLoginPersistence(Session{}); err == nil || !strings.Contains(err.Error(), "preserve login session") {
			t.Fatalf("session backup error = %v", err)
		}
	})

	t.Run("nonregular session backup and restore failures", func(t *testing.T) {
		dir := privateSessionDir(t)
		login := &ClerkLogin{sessionPath: dir + "/session.json", cookieJarPath: dir + "/cookies.json", saveJar: func(string) error { return nil }}
		if err := os.WriteFile(login.cookieJarPath, []byte("old-jar"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(login.sessionPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := login.finishLoginPersistence(Session{}); err == nil || !strings.Contains(err.Error(), "preserve login session") {
			t.Fatalf("nonregular backup error = %v", err)
		}
		if err := os.Remove(login.sessionPath); err != nil {
			t.Fatal(err)
		}
		login.saveSession = func(string, Session) error { return errors.New("save failure") }
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if err := login.finishLoginPersistence(Session{}); err == nil || !strings.Contains(err.Error(), "restore prior credentials") {
			t.Fatalf("restore failure error = %v", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}

		login.removeFile = func(string) error { return errors.New("remove failure") }
		if err := login.finishLoginPersistence(Session{}); err == nil || !strings.Contains(err.Error(), "save login session") {
			t.Fatalf("remove restore error = %v", err)
		}
	})

	t.Run("empty pending UID rejected before request", func(t *testing.T) {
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
		state.UserID = ""
		data, _ = json.Marshal(state)
		if err := os.WriteFile(pending.PendingStatePath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := client.CompleteLogin(context.Background(), "123456"); err == nil || !strings.Contains(err.Error(), "no pinned account") {
			t.Fatalf("empty UID error = %v", err)
		}
		if len(f.secondFactForms) != 0 {
			t.Fatal("empty UID caused second-factor request")
		}
	})
}

func TestCoverageRotationAndIdentityBranches(t *testing.T) {
	t.Run("jar session save failure latches", func(t *testing.T) {
		dir := privateSessionDir(t)
		path := dir + "/session.json"
		if err := SaveSession(path, Session{Client: "old", UserAgent: "agent"}); err != nil {
			t.Fatal(err)
		}
		jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "old", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true}}}
		data, _ := json.Marshal(jar)
		jarPath := path + ".cookies.json"
		if err := os.WriteFile(jarPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", nil)
		if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test"); err != nil {
			t.Fatal(err)
		}
		client.writeLoginJar = func(string, any) error { return nil }
		client.saveSession = func(string, Session) error { return errors.New("save failure") }
		client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=new; Path=/"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
		})}
		req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
		if _, err := client.do(req, client.currentSession()); err == nil {
			t.Fatal("session save failure accepted")
		}
	})

	t.Run("ambiguous duplicate accounts", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"same","status":"active","user":{"id":"user-A"}},{"id":"same","status":"active","user":{"id":"user-B"}}]}}`)
		}))
		defer server.Close()
		client := NewVeniceClient("", server.URL, "", server.Client())
		session := Session{Client: "cookie", SessionID: "same"}
		if err := client.ensureIdentity(context.Background(), &session); err == nil || !strings.Contains(err.Error(), "ambiguous active session") {
			t.Fatalf("ambiguity error = %v", err)
		}
	})

	t.Run("duplicate equivalent identities and unpinned rejection", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"same","status":"active","user":{"id":"user"}}]},"client":{"sessions":[{"id":"same","status":"active","user":{"id":"user"}}]}}`)
		}))
		defer server.Close()
		client := NewVeniceClient("", server.URL, "", server.Client())
		session := Session{Client: "cookie", UID: "user"}
		if err := client.ensureIdentity(context.Background(), &session); err != nil {
			t.Fatalf("equivalent duplicate rejected: %v", err)
		}

		client = NewVeniceClient("", server.URL, "", server.Client())
		session = Session{Client: "cookie"}
		if err := client.ensureIdentity(context.Background(), &session); err == nil || !strings.Contains(err.Error(), "not pinned") {
			t.Fatalf("unpinned error = %v", err)
		}
	})
}
