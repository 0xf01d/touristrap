package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFocusedCoveragePersistenceAndLegacyBranches(t *testing.T) {
	t.Run("jar load requires scalar session", func(t *testing.T) {
		dir := privateSessionDir(t)
		path := dir + "/session.json"
		jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux"}
		data, _ := json.Marshal(jar)
		if err := os.WriteFile(path+".cookies.json", data, 0o600); err != nil {
			t.Fatal(err)
		}
		client := NewVeniceClient(path, "https://clerk.test", "https://outerface.venice.ai", nil)
		if err := client.LoadLoginCookieJar(path+".cookies.json", "https://clerk.test"); !os.IsNotExist(err) {
			t.Fatalf("missing scalar error = %v", err)
		}
	})

	t.Run("legacy malformed origins and invalid cookies", func(t *testing.T) {
		u, _ := url.Parse("https://clerk.test/")
		client := NewVeniceClient("", "%", "%", nil)
		if client.captureLegacyCookie(u, &http.Cookie{Name: "__client", Value: "x"}) {
			t.Fatal("malformed Clerk origin accepted")
		}
		if client.captureLegacyCookie(u, &http.Cookie{Name: "__venice-auth.session-token", Value: "x"}) {
			t.Fatal("malformed API origin accepted")
		}
		client = NewVeniceClient("", "https://clerk.test", "https://outerface.venice.ai", nil)
		for _, cookie := range []*http.Cookie{
			{Name: "other", Value: "x"},
			{Name: "__client", Value: "x", Domain: "evil.example"},
			{Name: "__client", Value: "x", Secure: true},
			{Name: "__client", Value: "x", Path: "/v1"},
			{Name: "__client", Value: "", MaxAge: -1},
			{Name: "__client", Value: ""},
		} {
			requestURL := u
			if cookie.Secure {
				requestURL, _ = url.Parse("http://clerk.test/")
			}
			if client.captureLegacyCookie(requestURL, cookie) {
				t.Fatalf("invalid legacy cookie accepted: %+v", cookie)
			}
		}
		client.session.Client = "old"
		if !client.captureLegacyCookie(u, &http.Cookie{Name: "__client", Value: "", MaxAge: -1}) || client.session.Client != "" {
			t.Fatal("valid legacy deletion failed")
		}
	})

	t.Run("scalar header malformed origins", func(t *testing.T) {
		client := NewVeniceClient("", "%", "%", nil)
		u, _ := url.Parse("https://clerk.test/")
		if got := client.scalarCookieHeader(u, Session{Client: "x", VeniceAuth: "y"}); got != "" {
			t.Fatalf("malformed scalar header = %q", got)
		}
	})

	t.Run("save defaults and latched errors", func(t *testing.T) {
		client := NewVeniceClient(privateSessionDir(t)+"/session.json", "https://clerk.test", "", nil)
		client.saveSession = nil
		client.session = Session{Client: "cookie", UserAgent: "agent"}
		if err := client.saveSessionLocked(); err != nil {
			t.Fatal(err)
		}
		client.persistenceErr = errors.New("latched")
		if err := client.saveSessionLocked(); err == nil {
			t.Fatal("latched save succeeded")
		}
		login := &ClerkLogin{sessionPath: "session.json", cookieJarPath: "cookies.json", saveSession: nil, saveJar: func(string) error { return nil }, removeFile: func(string) error { return nil }}
		login.saveSession = func(string, Session) error { return errors.New("fail") }
		if err := login.finishLoginPersistence(Session{}); err == nil {
			t.Fatal("session failure not returned")
		}
		login.saveSession = nil
		login.sessionPath = privateSessionDir(t) + "/session.json"
		login.cookieJarPath = login.sessionPath + ".cookies.json"
		if err := login.finishLoginPersistence(Session{Client: "cookie", UserAgent: "agent"}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("capture compatibility helper errors and rollback", func(t *testing.T) {
		client := NewVeniceClient("", "%", "", nil)
		client.captureCookies(&http.Response{Header: make(http.Header)})
		if client.persistenceErr == nil {
			t.Fatal("malformed capture origin did not latch")
		}
		client = NewVeniceClient(privateSessionDir(t)+"/session.json", "https://clerk.test", "", nil)
		client.session = Session{Client: "old", UserAgent: "agent"}
		client.loaded = true
		client.saveSession = func(string, Session) error { return errors.New("fail") }
		client.captureCookies(&http.Response{Header: http.Header{"Set-Cookie": []string{"__client=new; Path=/"}}})
		if client.session.Client != "old" {
			t.Fatalf("failed capture was not rolled back: %+v", client.session)
		}
	})
}

func TestFocusedCoverageIdentityAndRefreshBranches(t *testing.T) {
	t.Run("primary email found and missing", func(t *testing.T) {
		var session clerkSession
		session.User.PrimaryEmailAddressID = "primary"
		session.User.EmailAddresses = []struct {
			ID           string `json:"id"`
			EmailAddress string `json:"email_address"`
		}{{ID: "other", EmailAddress: "other@example.test"}, {ID: "primary", EmailAddress: "primary@example.test"}}
		if got := session.primaryEmail(); got != "primary@example.test" {
			t.Fatalf("primary email = %q", got)
		}
		session.User.PrimaryEmailAddressID = "missing"
		if got := session.primaryEmail(); got != "" {
			t.Fatalf("missing primary email = %q", got)
		}
	})

	t.Run("identity filters and email population", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"other","status":"active","user":{"id":"other"}},{"id":"session","status":"active","user":{"id":"user","primary_email_address_id":"p","email_addresses":[{"id":"p","email_address":"user@example.test"}]}},{"id":"session","status":"active","user":{"id":"user","primary_email_address_id":"p","email_addresses":[{"id":"p","email_address":"user@example.test"}]}}]}}`)
		}))
		defer server.Close()
		client := NewVeniceClient("", server.URL, "", server.Client())
		session := Session{Client: "cookie", SessionID: "session", UID: "user"}
		if err := client.ensureIdentity(context.Background(), &session); err != nil {
			t.Fatal(err)
		}
		if session.Email != "user@example.test" {
			t.Fatalf("populated email = %q", session.Email)
		}
		session.SessionID = "missing"
		if err := client.ensureIdentity(context.Background(), &session); err == nil {
			t.Fatal("session mismatch accepted")
		}
		session.SessionID = "session"
		session.UID = "missing"
		if err := client.ensureIdentity(context.Background(), &session); err == nil {
			t.Fatal("UID mismatch accepted")
		}
		session.UID = "user"
		session.Email = "missing@example.test"
		if err := client.ensureIdentity(context.Background(), &session); err == nil {
			t.Fatal("email mismatch accepted")
		}
	})

	t.Run("refresh rejects same session and changed UID", func(t *testing.T) {
		for _, test := range []struct {
			name string
			uid  string
			body string
		}{
			{name: "same session", uid: "user", body: `{"response":{"sessions":[{"id":"session","status":"active","user":{"id":"user"}}]}}`},
			{name: "changed UID", uid: "user", body: `{"response":{"sessions":[{"id":"new","status":"active","user":{"id":"other"}}]}}`},
		} {
			t.Run(test.name, func(t *testing.T) {
				mux := http.NewServeMux()
				mux.HandleFunc("/v1/client", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, test.body) })
				mux.HandleFunc("/v1/client/sessions/session/tokens", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
				server := httptest.NewServer(mux)
				defer server.Close()
				client := NewVeniceClient(privateSessionDir(t)+"/session.json", server.URL, "", server.Client())
				client.session = Session{Client: "cookie", UserAgent: "agent", SessionID: "session", UID: test.uid}
				client.loaded = true
				if _, err := client.mintToken(context.Background(), true); err == nil || !strings.Contains(err.Error(), "account") {
					t.Fatalf("refresh error = %v", err)
				}
			})
		}
	})

	t.Run("mint request construction and transport errors", func(t *testing.T) {
		client := NewVeniceClient("", "%", "", nil)
		client.session = Session{Client: "cookie", SessionID: "session", UID: "user"}
		client.loaded = true
		if _, err := client.mintTokenUncached(context.Background(), true); err == nil {
			t.Fatal("malformed mint URL accepted")
		}
		want := errors.New("transport")
		client = NewVeniceClient("", "https://clerk.test", "", &http.Client{Transport: coverageRoundTripFunc(func(*http.Request) (*http.Response, error) { return nil, want })})
		client.session = Session{Client: "cookie", SessionID: "session", UID: "user"}
		client.loaded = true
		if _, err := client.mintTokenUncached(context.Background(), true); !errors.Is(err, want) {
			t.Fatalf("mint transport error = %v", err)
		}
	})
}

func TestFocusedCoverageStrictReaderErrors(t *testing.T) {
	want := errors.New("read failure")
	failing := errorReader{err: want}
	var target any
	if err := readBoundedStrictJSON(failing, 100, &target); !errors.Is(err, want) {
		t.Fatalf("reader error = %v", err)
	}
}

func TestFocusedCoverageFinalBranches(t *testing.T) {
	u, _ := url.Parse("https://clerk.test/v1/client")
	client := NewVeniceClient("", "https://clerk.test", "https://outerface.venice.ai", nil)
	client.loginJarLoaded = true
	client.mu.Lock()
	if client.captureLoginCookie(u, &http.Cookie{Name: "empty", Value: ""}) {
		t.Fatal("empty jar cookie accepted")
	}
	if !client.captureLoginCookie(u, &http.Cookie{Name: "absolute", Value: "yes", Expires: time.Now().Add(time.Hour)}) {
		t.Fatal("absolute-expiry jar cookie rejected")
	}
	client.mu.Unlock()

	login := &ClerkLogin{browser: "chrome", os: "linux"}
	path := privateSessionDir(t) + "/cookies.json"
	if err := login.saveCookieJar(path); err != nil {
		t.Fatal(err)
	}

	dir := privateSessionDir(t)
	path = dir + "/session.json"
	if err := SaveSession(path, Session{Client: "old", UserAgent: "agent"}); err != nil {
		t.Fatal(err)
	}
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "old", Domain: "clerk.test", Path: "/", HostOnly: true}}}
	data, _ := json.Marshal(jar)
	if err := os.WriteFile(path+".cookies.json", data, 0o600); err != nil {
		t.Fatal(err)
	}
	client = NewVeniceClient(path, "https://clerk.test", "https://outerface.venice.ai", nil)
	if err := client.LoadLoginCookieJar(path+".cookies.json", "https://clerk.test", "https://outerface.venice.ai"); err != nil {
		t.Fatal(err)
	}
	client.writeLoginJar = func(string, any) error { return nil }
	client.loginJar.Cookies = append(client.loginJar.Cookies,
		LoginCookie{Name: "__venice-auth.session-token", Value: "wallet", Domain: "outerface.venice.ai", Path: "/", HostOnly: true},
		LoginCookie{Name: "expired", Value: "old", Domain: "clerk.test", Path: "/", HostOnly: true, ExpiresAt: 1},
	)
	rt := coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=new; Path=/", "__venice-auth.session-token=wallet; Path=/"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})
	client.HTTP = &http.Client{Transport: rt}
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	resp, err := client.do(req, client.currentSession())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if client.session.Client != "new" || client.session.VeniceAuth != "wallet" {
		t.Fatalf("jar rotation session = %+v", client.session)
	}

	legacy := NewVeniceClient(path, "https://clerk.test", "", nil)
	legacy.session = Session{Client: "old", UserAgent: "agent"}
	legacy.loaded = true
	legacy.saveSession = func(string, Session) error { return errors.New("fail") }
	rt = coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=new; Path=/"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})
	legacy.HTTP = &http.Client{Transport: rt}
	req, _ = http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	if _, err := legacy.do(req, legacy.currentSession()); err == nil {
		t.Fatal("legacy save failure accepted")
	}
	if legacy.session.Client != "old" {
		t.Fatalf("legacy rollback = %+v", legacy.session)
	}
	if _, err := legacy.mintToken(context.Background(), false); err == nil || !strings.Contains(err.Error(), "persistence") {
		t.Fatalf("latched mint error = %v", err)
	}
}
