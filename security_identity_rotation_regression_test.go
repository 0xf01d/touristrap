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

func TestSecurityRegressionJarScalarsUseConfiguredOrigins(t *testing.T) {
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	jwtA := loginTestJWT(t, "user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-B", Domain: u.Hostname(), Path: "/", HostOnly: true},
		{Name: "__client", Value: "cookie-A", Domain: "venice.ai", Path: "/", HostOnly: true, Secure: true},
		{Name: "__venice-auth.session-token", Value: "wallet-B", Domain: u.Hostname(), Path: "/", HostOnly: true},
		{Name: "__venice-auth.session-token", Value: "wallet-A", Domain: "venice.ai", Path: "/", HostOnly: true, Secure: true},
	}}
	data, _ := json.Marshal(jar)
	jarPath := path + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	if err := client.LoadLoginCookieJar(jarPath, server.URL, "https://venice.ai"); err != nil {
		t.Fatal(err)
	}
	got := client.currentSession()
	if got.Client != "cookie-B" || got.VeniceAuth != "wallet-B" {
		t.Fatalf("cross-origin scalars selected: %+v", got)
	}
	if got.Access != "" || got.Expires != 0 {
		t.Fatalf("cached JWT survived relevant rotation: %+v", got)
	}
}

func TestSecurityRegressionUnpinnedDiscoveryFailsClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"attacker-session","status":"active","user":{"id":"attacker-user"}}]}}`)
	}))
	defer server.Close()
	client := NewVeniceClient("", server.URL, "", server.Client())
	session := Session{Client: "cookie", UserAgent: "agent"}
	if err := client.ensureIdentity(context.Background(), &session); err == nil {
		t.Fatal("UID-less discovery selected an arbitrary account")
	}
	if session.UID != "" || session.SessionID != "" {
		t.Fatalf("failed discovery mutated identity: %+v", session)
	}
}

func TestSecurityRegressionStartupPersistsClearedJWT(t *testing.T) {
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	jwtA := loginTestJWT(t, "user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-B", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true}}}
	data, _ := json.Marshal(jar)
	jarPath := path + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", nil)
	if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test"); err != nil {
		t.Fatal(err)
	}
	stored, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Client != "cookie-B" || stored.Access != "" || stored.Expires != 0 {
		t.Fatalf("startup left mixed credentials on disk: %+v", stored)
	}
}

func TestSecurityRegressionStartupSaveFailureLatchesClient(t *testing.T) {
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: "old-token", Expires: time.Now().Add(time.Hour).UnixMilli()}
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-B", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true}}}
	data, _ := json.Marshal(jar)
	jarPath := path + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", nil)
	client.saveSession = func(string, Session) error { return errors.New("injected startup save failure") }
	if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test"); err == nil {
		t.Fatal("startup save failure accepted")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	if _, err := client.do(req, client.currentSession()); err == nil {
		t.Fatal("client served request after startup persistence failure")
	}
}

func TestSecurityRegressionLegacyCapturePersistsClearedJWT(t *testing.T) {
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	jwtA := loginTestJWT(t, "user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", nil)
	client.session = initial
	client.loaded = true
	client.captureCookies(&http.Response{Header: http.Header{"Set-Cookie": []string{"__client=cookie-B; Path=/"}}})
	stored, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Client != "cookie-B" || stored.Access != "" || stored.Expires != 0 {
		t.Fatalf("capture left mixed credentials on disk: %+v", stored)
	}
}

func TestSecurityRegressionMintRotationRejectsTokenForOldCookieSnapshot(t *testing.T) {
	for _, jarMode := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "jar"}[jarMode], func(t *testing.T) {
			dir := privateSessionDir(t)
			path := dir + "/session.json"
			jwtA := loginTestJWT(t, "user-A", time.Now().Add(time.Hour).Unix())
			initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
			if err := SaveSession(path, initial); err != nil {
				t.Fatal(err)
			}
			client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", nil)
			client.session = initial
			client.loaded = true
			if jarMode {
				jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true}}}
				data, _ := json.Marshal(jar)
				jarPath := path + ".cookies.json"
				if err := os.WriteFile(jarPath, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test"); err != nil {
					t.Fatal(err)
				}
				client.writeLoginJar = func(string, any) error { return nil }
			}
			client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=cookie-B; Path=/"}}, Body: io.NopCloser(strings.NewReader(`{"jwt":"` + jwtA + `"}`)), Request: req}, nil
			})}
			if token, err := client.mintToken(context.Background(), true); err == nil || token != "" {
				t.Fatalf("mint accepted token across credential rotation: token=%q err=%v", token, err)
			}
			stored, err := LoadSession(path)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Access != "" || stored.Expires != 0 {
				t.Fatalf("mixed JWT persisted: %+v", stored)
			}
		})
	}
}

func TestSecurityRegressionRotationPersistsClearedJWT(t *testing.T) {
	for _, jarMode := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "jar"}[jarMode], func(t *testing.T) {
			dir := privateSessionDir(t)
			path := dir + "/session.json"
			jwtA := loginTestJWT(t, "user-A", time.Now().Add(time.Hour).Unix())
			initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
			if err := SaveSession(path, initial); err != nil {
				t.Fatal(err)
			}
			client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", nil)
			client.session = initial
			client.loaded = true
			if jarMode {
				jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true}}}
				data, _ := json.Marshal(jar)
				jarPath := path + ".cookies.json"
				if err := os.WriteFile(jarPath, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test"); err != nil {
					t.Fatal(err)
				}
				client.writeLoginJar = func(string, any) error { return nil }
			}
			client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=cookie-B; Path=/"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
			})}
			req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
			resp, err := client.do(req, client.currentSession())
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			stored, err := LoadSession(path)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Client != "cookie-B" || stored.Access != "" || stored.Expires != 0 {
				t.Fatalf("mixed credentials persisted: %+v", stored)
			}
			if got := client.currentSession(); got != stored {
				t.Fatalf("memory/disk diverged: memory=%+v disk=%+v", got, stored)
			}
		})
	}
}
