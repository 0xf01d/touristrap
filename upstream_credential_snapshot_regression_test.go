package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type snapshotObservedChat struct {
	cookie        string
	authorization string
	attestation   string
}

func newSnapshotTestClient(t *testing.T, initial Session, handler http.Handler) (*VeniceClient, *httptest.Server, string) {
	t.Helper()
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{
		{Name: "__client", Value: initial.Client, Domain: u.Hostname(), Path: "/", HostOnly: true},
	}}
	data, err := json.Marshal(jar)
	if err != nil {
		t.Fatal(err)
	}
	jarPath := path + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	if err := client.LoadLoginCookieJar(jarPath, server.URL); err != nil {
		t.Fatal(err)
	}
	return client, server, jarPath
}

func TestSnapshotAttestationResponseRotationRetriesWithFreshCredentials(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	jwtB := coverageJWT("user-A", time.Now().Add(2*time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	var mints, attestations atomic.Int32
	var mu sync.Mutex
	var chats []snapshotObservedChat
	client, _, _ := newSnapshotTestClient(t, initial, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			mints.Add(1)
			jwt := jwtA
			if r.Header.Get("Cookie") == "__client=cookie-B" {
				jwt = jwtB
			} else if r.Header.Get("Cookie") != "__client=cookie-A" {
				t.Errorf("mint cookie = %q", r.Header.Get("Cookie"))
			}
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			call := attestations.Add(1)
			if call == 1 {
				w.Header().Add("Set-Cookie", "__client=cookie-B; Path=/")
				_, _ = io.WriteString(w, `{"token":"attestation-A"}`)
				return
			}
			_, _ = io.WriteString(w, `{"token":"attestation-B"}`)
		case "/api/inference/chat/agents/ad-hoc":
			mu.Lock()
			chats = append(chats, snapshotObservedChat{cookie: r.Header.Get("Cookie"), authorization: r.Header.Get("Authorization"), attestation: r.Header.Get("X-Venice-Client-Attestation")})
			mu.Unlock()
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))

	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatalf("Chat after one attestation rotation: %v", err)
	}
	body.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(chats) != 1 {
		t.Fatalf("chat requests = %d, want exactly one fresh-snapshot request: %+v", len(chats), chats)
	}
	got := chats[0]
	if !strings.Contains(got.cookie, "__client=cookie-B") || strings.Contains(got.cookie, "cookie-A") {
		t.Errorf("chat cookie = %q, want only cookie-B", got.cookie)
	}
	if got.authorization != "Bearer "+jwtB {
		t.Errorf("chat authorization = %q, want fresh JWT-B (JWT-A=%q JWT-B=%q)", got.authorization, jwtA, jwtB)
	}
	if got.attestation != "attestation-B" {
		t.Errorf("chat attestation = %q, want attestation-B", got.attestation)
	}
	if mints.Load() != 2 || attestations.Load() != 2 {
		t.Errorf("mints=%d attestations=%d, want 2 and 2", mints.Load(), attestations.Load())
	}
}

func TestSnapshotConcurrentRotationDuringAttestationRetriesFresh(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	jwtB := coverageJWT("user-A", time.Now().Add(2*time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var mints, attestations atomic.Int32
	var mu sync.Mutex
	var chats []snapshotObservedChat
	client, server, _ := newSnapshotTestClient(t, initial, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			mints.Add(1)
			jwt := jwtA
			if r.Header.Get("Cookie") == "__client=cookie-B" {
				jwt = jwtB
			} else if r.Header.Get("Cookie") != "__client=cookie-A" {
				t.Errorf("mint cookie = %q", r.Header.Get("Cookie"))
			}
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			call := attestations.Add(1)
			if call == 1 {
				once.Do(func() { close(entered) })
				<-release
				_, _ = io.WriteString(w, `{"token":"attestation-A"}`)
				return
			}
			_, _ = io.WriteString(w, `{"token":"attestation-B"}`)
		case "/rotate":
			w.Header().Add("Set-Cookie", "__client=cookie-B; Path=/")
			_, _ = io.WriteString(w, "ok")
		case "/api/inference/chat/agents/ad-hoc":
			mu.Lock()
			chats = append(chats, snapshotObservedChat{cookie: r.Header.Get("Cookie"), authorization: r.Header.Get("Authorization"), attestation: r.Header.Get("X-Venice-Client-Attestation")})
			mu.Unlock()
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))

	done := make(chan error, 1)
	go func() {
		body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if err == nil {
			body.Close()
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("attestation did not start")
	}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/rotate", nil)
	resp, err := client.do(req, client.currentSession())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Chat after concurrent rotation: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Chat did not finish")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(chats) != 1 {
		t.Fatalf("chat requests = %d, want one fresh request: %+v", len(chats), chats)
	}
	got := chats[0]
	if !strings.Contains(got.cookie, "__client=cookie-B") || strings.Contains(got.cookie, "cookie-A") || got.authorization != "Bearer "+jwtB || got.attestation != "attestation-B" {
		t.Errorf("mixed chat snapshot: cookieB=%v cookieA=%v authA=%v authB=%v attestation=%q mints=%d attestations=%d", strings.Contains(got.cookie, "cookie-B"), strings.Contains(got.cookie, "cookie-A"), got.authorization == "Bearer "+jwtA, got.authorization == "Bearer "+jwtB, got.attestation, mints.Load(), attestations.Load())
	}
	if mints.Load() < 1 || attestations.Load() != 2 {
		t.Errorf("mints=%d attestations=%d, want at least one mint and two attestations", mints.Load(), attestations.Load())
	}
}

func TestSnapshotAttestationCacheInvalidatedByRotation(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	jwtB := coverageJWT("user-A", time.Now().Add(2*time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
	var attestations atomic.Int32
	var mu sync.Mutex
	var chats []snapshotObservedChat
	client, server, _ := newSnapshotTestClient(t, initial, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			jwt := jwtA
			if r.Header.Get("Cookie") == "__client=cookie-B" {
				jwt = jwtB
			}
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			call := attestations.Add(1)
			token := "attestation-A"
			if r.Header.Get("Cookie") == "__client=cookie-B" {
				token = "attestation-B"
			}
			_, _ = io.WriteString(w, `{"token":"`+token+`"}`)
			_ = call
		case "/rotate":
			w.Header().Add("Set-Cookie", "__client=cookie-B; Path=/")
			_, _ = io.WriteString(w, "ok")
		case "/api/inference/chat/agents/ad-hoc":
			mu.Lock()
			chats = append(chats, snapshotObservedChat{cookie: r.Header.Get("Cookie"), authorization: r.Header.Get("Authorization"), attestation: r.Header.Get("X-Venice-Client-Attestation")})
			mu.Unlock()
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))

	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/rotate", nil)
	resp, err := client.do(req, client.currentSession())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	body, err = client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatalf("second Chat after rotation: %v", err)
	}
	body.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(chats) != 2 {
		t.Fatalf("chat requests = %d, want 2", len(chats))
	}
	second := chats[1]
	if !strings.Contains(second.cookie, "cookie-B") || strings.Contains(second.cookie, "cookie-A") || second.authorization != "Bearer "+jwtB || second.attestation != "attestation-B" {
		t.Errorf("second chat mixed credentials: cookieB=%v authA=%v authB=%v attestation=%q", strings.Contains(second.cookie, "cookie-B"), second.authorization == "Bearer "+jwtA, second.authorization == "Bearer "+jwtB, second.attestation)
	}
	if attestations.Load() != 2 {
		t.Errorf("attestation requests = %d, want cache invalidation and a second mint", attestations.Load())
	}
	memory := client.currentSession()
	stored, err := LoadSession(client.SessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if memory != stored || stored.Client != "cookie-B" || stored.Access != jwtB {
		t.Errorf("memory/disk credential mismatch: memory=%+v disk=%+v", memory, stored)
	}
}

func TestSnapshotCookieDeletionClearsJWTMemoryAndDisk(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
	var chats atomic.Int32
	client, server, _ := newSnapshotTestClient(t, initial, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/delete":
			w.Header().Add("Set-Cookie", "__client=; Path=/; Max-Age=0")
			_, _ = io.WriteString(w, "ok")
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{}`)
		case "/api/inference/chat/agents/ad-hoc":
			chats.Add(1)
			if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
				t.Errorf("chat after deletion sent stale credentials: Cookie=%q Authorization=%q", r.Header.Get("Cookie"), r.Header.Get("Authorization"))
			}
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/delete", nil)
	resp, err := client.do(req, client.currentSession())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	memory := client.currentSession()
	if memory.Client != "" || memory.Access != "" || memory.Expires != 0 {
		t.Fatalf("deletion left stale in-memory credentials: %+v", memory)
	}
	_, err = LoadSession(client.SessionPath)
	if err == nil || !strings.Contains(err.Error(), "session is incomplete") {
		t.Fatalf("deleted session on disk error = %v, want incomplete-session rejection", err)
	}
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err == nil {
		body.Close()
		t.Fatal("Chat after complete credential deletion unexpectedly succeeded")
	}
	if chats.Load() != 0 {
		t.Fatalf("chat requests after deletion = %d, want 0", chats.Load())
	}
}

func TestSnapshotSameOriginCookieOrderingInvalidatesJWT(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: time.Now().Add(time.Hour).UnixMilli()}
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true},
		{Name: "__client", Value: "cookie-B", Domain: "clerk.test", Path: "/v1", HostOnly: true, Secure: true},
	}}
	data, err := json.Marshal(jar)
	if err != nil {
		t.Fatal(err)
	}
	jarPath := path + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", nil)
	if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test"); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://clerk.test/v1/client")
	header := client.cookieHeaderForRequest(u, client.currentSession())
	if !strings.Contains(header, "__client=cookie-B") {
		t.Fatalf("test fixture did not select path-scoped cookie-B: %q", header)
	}
	memory := client.currentSession()
	if memory.Access != "" || memory.Expires != 0 {
		t.Fatalf("path ordering retained JWT for a different cookie: %+v header=%q", memory, header)
	}
	stored, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Access != "" || stored.Expires != 0 || stored != memory {
		t.Fatalf("path ordering left disk JWT/state inconsistent: memory=%+v disk=%+v", memory, stored)
	}
}

func (c snapshotObservedChat) String() string {
	return fmt.Sprintf("Cookie=%q Authorization=%q Attestation=%q", c.cookie, c.authorization, c.attestation)
}
