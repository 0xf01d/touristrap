package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestFocusedReviewStartupDoesNotMixJarCookieWithCachedJWT(t *testing.T) {
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	jwtA := loginTestJWT(t, "user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/client/sessions/session-A/tokens" {
			t.Errorf("unexpected upstream path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jwt":"` + loginTestJWT(t, "user-A", time.Now().Add(time.Hour).Unix()) + `"}`))
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-B", Domain: u.Hostname(), Path: "/", HostOnly: true}}}
	data, _ := json.Marshal(jar)
	if err := os.WriteFile(path+".cookies.json", data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	if err := loadOptionalLoginJar(client, path, server.URL); err != nil {
		t.Fatal(err)
	}
	loaded, err := client.loadSession()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Client != "cookie-B" || loaded.UID != "user-A" || loaded.SessionID != "session-A" || loaded.Access != "" {
		t.Fatalf("inconsistent merged session = %+v", loaded)
	}
	if _, err := client.mintToken(context.Background(), false); err != nil {
		t.Fatalf("pinned re-mint error = %v", err)
	}
}
