package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIntegrationLoadsLoginCookieJarForUpstreamRequests(t *testing.T) {
	dir := privateSessionDir(t)
	sessionPath := filepath.Join(dir, "session.json")
	jarPath := sessionPath + ".cookies.json"
	jar := LoginCookieJar{Version: 1, Browser: "chrome_test", OS: "test-os", Cookies: []LoginCookie{
		{Name: "__client", Value: "fresh-client", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true, HTTPOnly: true},
		{Name: "ancillary", Value: "keep-me", Domain: "clerk.test", Path: "/v1", HostOnly: true, Secure: true},
		{Name: "expired", Value: "do-not-send", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true, ExpiresAt: time.Now().Add(-time.Hour).UnixMilli()},
	}}
	data, err := json.Marshal(jar)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(jarPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSession(sessionPath, Session{Client: "stale-client", UserAgent: "agent", SessionID: "session", UID: "user"}); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(sessionPath, "https://clerk.test", "https://outerface.venice.ai", nil)
	if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test", "https://venice.ai"); err != nil {
		t.Fatal(err)
	}
	session := client.currentSession()
	if session.Client != "fresh-client" {
		t.Fatalf("client cookie = %q, want fresh-client", session.Client)
	}
	req := httptest.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	if got := client.cookieHeaderForRequest(req.URL, session); !strings.Contains(got, "__client=fresh-client") || !strings.Contains(got, "ancillary=keep-me") || strings.Contains(got, "expired") {
		t.Fatalf("cookie header = %q", got)
	}
}

func TestIntegrationRejectsInvalidLoginCookieJar(t *testing.T) {
	dir := privateSessionDir(t)
	path := filepath.Join(dir, "session.json.cookies.json")
	for _, contents := range []string{
		`{"version":1,"browser":"chrome","os":"linux","cookies":[{"name":"x","value":"y","domain":"evil.example","path":"/"}]}`,
		`{"version":1,"browser":"chrome","os":"linux","cookies":[{"name":"x","value":"bad\r\nInjected: yes","domain":"clerk.test","path":"/"}]}`,
	} {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		client := NewVeniceClient(filepath.Join(dir, "session.json"), "https://clerk.test", "https://outerface.venice.ai", nil)
		if err := client.LoadLoginCookieJar(path, "https://clerk.test", "https://venice.ai"); err == nil {
			t.Fatalf("invalid jar accepted: %s", contents)
		}
	}
}

func TestIntegrationCookieJarRotationAndFallback(t *testing.T) {
	dir := privateSessionDir(t)
	sessionPath := filepath.Join(dir, "session.json")
	jarPath := sessionPath + ".cookies.json"
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{
		{Name: "__client", Value: "old", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true},
		{Name: "__venice-auth.session-token", Value: "wallet-new", Domain: "outerface.venice.ai", Path: "/", HostOnly: true, Secure: true},
	}}
	data, _ := json.Marshal(jar)
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(sessionPath, "https://clerk.test", "https://outerface.venice.ai", nil)
	client.session = Session{Client: "scalar", VeniceAuth: "wallet", UserAgent: "agent"}
	client.loaded = true
	u, _ := url.Parse("https://clerk.test/v1/client")
	if got := client.cookieHeaderForRequest(u, client.currentSession()); got != "__client=scalar" {
		t.Fatalf("scalar Clerk fallback = %q", got)
	}
	apiURL, _ := url.Parse("https://outerface.venice.ai/api")
	if got := client.cookieHeaderForRequest(apiURL, client.currentSession()); got != "__venice-auth.session-token=wallet" {
		t.Fatalf("scalar API fallback = %q", got)
	}
	if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test", "https://outerface.venice.ai"); err != nil {
		t.Fatal(err)
	}
	if client.currentSession().VeniceAuth != "wallet-new" {
		t.Fatalf("wallet cookie not loaded: %+v", client.currentSession())
	}
	client.captureLoginCookie(u, &http.Cookie{Name: "__client", Value: "new", Path: "/", Secure: true})
	client.captureLoginCookie(u, &http.Cookie{Name: "ancillary", Value: "yes", Domain: ".clerk.test", Path: "/v1", MaxAge: 60, Secure: true})
	client.captureLoginCookie(u, &http.Cookie{Name: "bad", Value: "x", Domain: "evil.example", Path: "/"})
	client.captureLoginCookie(u, &http.Cookie{Name: "", Value: "ignored"})
	client.captureLoginCookie(u, &http.Cookie{Name: "bad", Value: "x\r\nInjected: yes"})
	client.captureLoginCookie(u, &http.Cookie{Name: "absolute", Value: "yes", Path: "relative", MaxAge: 60, Secure: true})
	client.captureLoginCookie(u, &http.Cookie{Name: "absolute", Value: "yes", Expires: time.Now().Add(time.Hour), MaxAge: 60, Secure: true})
	client.captureLoginCookie(u, &http.Cookie{Name: "expired-absolute", Value: "no", Expires: time.Now().Add(-time.Hour), Secure: true})
	client.captureLoginCookie(u, &http.Cookie{Name: "insecure-ok", Value: "yes", Path: "/"})
	got := client.cookieHeaderForRequest(u, client.currentSession())
	if !strings.Contains(got, "__client=new") || strings.Contains(got, "bad") {
		t.Fatalf("rotated jar header = %q", got)
	}
	v1, _ := url.Parse("https://clerk.test/v1/client")
	got = client.cookieHeaderForRequest(v1, client.currentSession())
	if !strings.Contains(got, "ancillary=yes") {
		t.Fatalf("path-scoped cookie missing: %q", got)
	}
	client.captureLoginCookie(u, &http.Cookie{Name: "ancillary", Value: "gone", Domain: "clerk.test", Path: "/v1", MaxAge: -1})
	if got := client.cookieHeaderForRequest(v1, client.currentSession()); strings.Contains(got, "ancillary") {
		t.Fatalf("deleted cookie still sent: %q", got)
	}
	client.captureLoginCookie(u, &http.Cookie{Name: "ancillary", Value: "yes", Domain: ".clerk.test", Path: "/v1", MaxAge: 60, Secure: true})
	root, _ := url.Parse("https://clerk.test/")
	got = client.cookieHeaderForRequest(root, client.currentSession())
	if strings.Contains(got, "ancillary") {
		t.Fatalf("path-scoped cookie leaked to root: %q", got)
	}
	insecure, _ := url.Parse("http://clerk.test/v1/client")
	if got := client.cookieHeaderForRequest(insecure, client.currentSession()); got != "insecure-ok=yes" {
		t.Fatalf("secure cookie filtering over HTTP = %q", got)
	}
}

func TestIntegrationLoginCookieJarReadError(t *testing.T) {
	dir := privateSessionDir(t)
	path := filepath.Join(dir, "session.json.cookies.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(filepath.Join(dir, "session.json"), "https://clerk.test", "https://outerface.venice.ai", nil)
	want := errors.New("injected read failure")
	if err := client.loadLoginCookieJarWithReadFile(path, func(string) ([]byte, error) { return nil, want }, "https://clerk.test"); !errors.Is(err, want) {
		t.Fatalf("read error = %v, want %v", err, want)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	client = NewVeniceClient(filepath.Join(dir, "session.json"), "https://clerk.test", "https://outerface.venice.ai", nil)
	if err := client.LoadLoginCookieJar(path, "https://clerk.test"); err == nil || !strings.Contains(err.Error(), "private regular file") {
		t.Fatalf("directory jar error = %v", err)
	}
}

func TestIntegrationLoginCookieJarFileValidation(t *testing.T) {
	dir := privateSessionDir(t)
	client := NewVeniceClient(filepath.Join(dir, "session.json"), "https://clerk.test", "https://outerface.venice.ai", nil)
	missing := filepath.Join(dir, "missing.json")
	if err := client.LoadLoginCookieJar(missing, "https://clerk.test"); !os.IsNotExist(err) {
		t.Fatalf("missing jar error = %v", err)
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.LoadLoginCookieJar(outside, "https://clerk.test"); err == nil || !strings.Contains(err.Error(), "session directory") {
		t.Fatalf("outside jar error = %v", err)
	}
	path := filepath.Join(dir, "session.json.cookies.json")
	for name, contents := range map[string]string{
		"invalid-json": `{`,
		"large":        `{"version":1,"browser":"chrome","os":"linux","cookies":[]`,
		"version":      `{"version":2,"browser":"chrome","os":"linux","cookies":[]}`,
		"profile":      `{"version":1,"browser":"","os":"linux","cookies":[]}`,
	} {
		if name == "large" {
			contents = strings.Repeat(" ", int(defaultLoginMaxResponseBytes)+1)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := client.LoadLoginCookieJar(path, "https://clerk.test"); err == nil {
			t.Fatalf("%s jar accepted", name)
		}
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := client.LoadLoginCookieJar(path, "https://clerk.test"); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("permissive jar error = %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := client.LoadLoginCookieJar(link, "https://clerk.test"); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("symlink jar error = %v", err)
	}
}

func TestIntegrationUpstreamPersistsRotatedLoginCookieJar(t *testing.T) {
	dir := privateSessionDir(t)
	sessionPath := filepath.Join(dir, "session.json")
	if err := SaveSession(sessionPath, Session{Client: "old", UserAgent: "agent", SessionID: "sess", UID: "user"}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "__client=rotated; Path=/; Secure; HttpOnly")
		w.Header().Add("Set-Cookie", "ancillary=preserved; Path=/; Secure")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	client := NewVeniceClient(sessionPath, server.URL, "https://outerface.invalid", server.Client())
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "old", Domain: u.Hostname(), Path: "/", HostOnly: true, Secure: true}}}
	data, _ := json.Marshal(jar)
	jarPath := sessionPath + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.LoadLoginCookieJar(jarPath, server.URL); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/client", nil)
	resp, err := client.do(req, client.currentSession())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	persisted, err := os.ReadFile(jarPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved LoginCookieJar
	if err := json.Unmarshal(persisted, &saved); err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	for _, cookie := range saved.Cookies {
		values[cookie.Name] = cookie.Value
	}
	if values["__client"] != "rotated" || values["ancillary"] != "preserved" {
		t.Fatalf("persisted cookies = %+v", saved.Cookies)
	}
	info, _ := os.Stat(jarPath)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("jar mode = %o", info.Mode().Perm())
	}
}

func TestIntegrationUpstreamFailsClosedWhenCookieJarPersistenceFails(t *testing.T) {
	dir := privateSessionDir(t)
	sessionPath := filepath.Join(dir, "session.json")
	if err := SaveSession(sessionPath, Session{Client: "old", UserAgent: "agent"}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Add("Set-Cookie", "__client=rotated; Path=/; Secure")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	client := NewVeniceClient(sessionPath, server.URL, "https://outerface.invalid", server.Client())
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "old", Domain: u.Hostname(), Path: "/", HostOnly: true, Secure: true}}}
	data, _ := json.Marshal(jar)
	jarPath := sessionPath + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.LoadLoginCookieJar(jarPath, server.URL); err != nil {
		t.Fatal(err)
	}
	client.writeLoginJar = func(string, any) error { return errors.New("injected jar write failure") }
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/client", nil)
	if _, err := client.do(req, client.currentSession()); err == nil || !strings.Contains(err.Error(), "persist rotated") {
		t.Fatalf("rotation persistence error = %v", err)
	}
	req, _ = http.NewRequest(http.MethodGet, server.URL+"/v1/client", nil)
	if _, err := client.do(req, client.currentSession()); err == nil || !strings.Contains(err.Error(), "persist rotated") {
		t.Fatalf("post-failure request error = %v", err)
	}
	if calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
}

func TestIntegrationLoginHTTPClientDisablesRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("redirect target must not be requested")
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	cfg := LoginConfig{HTTP: &http.Client{}, WebOrigin: server.URL, ClerkBase: server.URL, SessionPath: filepath.Join(privateSessionDir(t), "session.json")}
	login, err := NewClerkLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/sign-in", nil)
	req.URL = u
	_, err = login.do(req)
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect error = %v", err)
	}
}
