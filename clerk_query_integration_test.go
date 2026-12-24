package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIntegrationConfiguredClerkQueryUsedForDiscoveryAndMint(t *testing.T) {
	const query = "__clerk_api_version=2025-11-10&_clerk_js_version=5.125.10"
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != strings.TrimPrefix(query, "?") {
			t.Errorf("query = %q", r.URL.RawQuery)
		}
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/client":
			_, _ = w.Write([]byte(`{"response":{"sessions":[{"id":"session","status":"active","user":{"id":"user"}}]}}`))
		case "/v1/client/sessions/session/tokens":
			_, _ = w.Write([]byte(`{"jwt":"` + loginTestJWT(t, "user", time.Now().Add(time.Hour).Unix()) + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := NewVeniceClient(privateSessionDir(t)+"/session.json", server.URL, "", server.Client())
	client.session = Session{Client: "cookie", UserAgent: "agent", UID: "user"}
	client.loaded = true
	client.SetClerkQuery(query)
	if _, err := client.mintToken(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 || paths[0] != "/v1/client" || paths[1] != "/v1/client/sessions/session/tokens" {
		t.Fatalf("paths = %v", paths)
	}
}
