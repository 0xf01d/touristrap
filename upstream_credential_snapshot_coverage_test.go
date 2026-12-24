package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSnapshotCredentialGuardBranches(t *testing.T) {
	t.Run("malformed configured origins clear reconciled scalars", func(t *testing.T) {
		client := NewVeniceClient("", "%", "%", nil)
		client.loginJar.Cookies = []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true}}
		got := client.reconcileSessionCookiesLocked(Session{Client: "cookie-A", VeniceAuth: "wallet-A"})
		if got.Client != "" || got.VeniceAuth != "" {
			t.Fatalf("reconciled session = %+v", got)
		}
	})

	t.Run("stale revision is rejected before mint", func(t *testing.T) {
		client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
		client.session = Session{Client: "cookie-A", UserAgent: "agent"}
		client.loaded = true
		client.credentialRev = 2
		_, err := client.mintTokenSnapshot(context.Background(), false, credentialSnapshot{revision: 1, session: client.session})
		if !errors.Is(err, errCredentialSnapshotRotated) {
			t.Fatalf("mintTokenSnapshot error = %v", err)
		}
	})

	t.Run("token mismatch fails shared snapshot validation", func(t *testing.T) {
		client := NewVeniceClient("", "https://clerk.test", "https://api.test", nil)
		client.session = Session{Client: "cookie-A", Access: "token-A"}
		client.credentialRev = 2
		snapshot := credentialSnapshot{revision: 2, session: client.session}
		client.mu.Lock()
		defer client.mu.Unlock()
		if client.snapshotTokenCurrentLocked(snapshot, "token-B") {
			t.Fatal("token mismatch accepted")
		}
		client.credentialRev++
		if client.snapshotTokenCurrentLocked(snapshot, "token-A") {
			t.Fatal("revision mismatch accepted")
		}
		if !client.snapshotTokenCurrentLocked(credentialSnapshot{revision: 3, session: client.session}, "token-A") {
			t.Fatal("current token rejected")
		}
	})

	t.Run("different revision cannot join attestation flight", func(t *testing.T) {
		client := NewVeniceClient("", "https://clerk.test", "https://api.test", nil)
		client.attFlight = &tokenCall{done: make(chan struct{}), revision: 1}
		_, err := client.attestationTokenSnapshot(context.Background(), credentialSnapshot{revision: 2})
		if !errors.Is(err, errCredentialSnapshotRotated) {
			t.Fatalf("attestationTokenSnapshot error = %v", err)
		}
	})

	t.Run("empty selection", func(t *testing.T) {
		u, _ := url.Parse("https://clerk.test/v1/client")
		if got := selectedLoginCookie(nil, "__client", u, time.Now()); got != "" {
			t.Fatalf("selected cookie = %q", got)
		}
	})
}

func TestSnapshotChatRetryExhaustionFailsClosed(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	if err := SaveSession(client.SessionPath, initial); err != nil {
		t.Fatal(err)
	}
	client.session = initial
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true}}}
	client.loginJarPath = client.SessionPath + ".cookies.json"
	client.writeLoginJar = func(string, any) error { return nil }
	client.saveSession = func(string, Session) error { return nil }
	var attestations atomic.Int32
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"jwt":"` + jwtA + `"}`)), Request: r}, nil
		case "/api/app/user/client_attestation/mint":
			call := attestations.Add(1)
			return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{fmt.Sprintf("__client=cookie-%d; Path=/", call)}}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
		default:
			return nil, errors.New("unexpected request")
		}
	})}
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
		t.Fatal("Chat succeeded despite continuous credential rotation")
	}
	if !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("Chat error = %v, want snapshot rotation", err)
	}
	if attestations.Load() != 3 {
		t.Fatalf("attestation requests = %d, want bounded 3", attestations.Load())
	}
}

// TestSnapshotPostMintRotationRetriesWithFreshSnapshot covers the two branches
// that rotate credentials *during* the token mint HTTP call:
//   - upstream.go mintTokenSnapshot post-mint rejection (snapshotTokenCurrentLocked fails)
//   - upstream.go Chat mint-error retry (errors.Is(err, errCredentialSnapshotRotated))
//
// The transport increments credentialRev and clears session.Access on the first
// mint request, so the token returned by mintToken is stale by the time the
// post-mint snapshot check runs. Chat must discard it and retry with a fresh
// snapshot instead of sending a mixed-generation request.
func TestSnapshotPostMintRotationRetriesWithFreshSnapshot(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	jwtB := coverageJWT("user-A", time.Now().Add(2*time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	if err := SaveSession(client.SessionPath, initial); err != nil {
		t.Fatal(err)
	}
	client.session = initial
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true},
	}}
	client.writeLoginJar = func(string, any) error { return nil }

	var mints atomic.Int32
	var chats atomic.Int32
	var rotated atomic.Bool
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			call := mints.Add(1)
			if call == 1 && rotated.CompareAndSwap(false, true) {
				// Rotate credentials while the first mint is in flight. The mint
				// itself succeeds, but the post-mint snapshot check must reject
				// the result because the revision no longer matches.
				client.mu.Lock()
				client.credentialRev++
				client.session.Access = ""
				client.session.Expires = 0
				client.mu.Unlock()
			}
			jwt := jwtA
			if call > 1 {
				jwt = jwtB
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"jwt":"` + jwt + `"}`)), Request: r}, nil
		case "/api/app/user/client_attestation/mint":
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
		case "/api/inference/chat/agents/ad-hoc":
			chats.Add(1)
			auth := r.Header.Get("Authorization")
			if auth != "Bearer "+jwtB {
				t.Errorf("chat authorization = %q, want fresh JWT-B only (stale JWT-A must not be sent)", auth)
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
		default:
			return nil, errors.New("unexpected request: " + r.URL.Path)
		}
	})}

	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatalf("Chat after post-mint rotation: %v", err)
	}
	body.Close()
	if mints.Load() != 2 {
		t.Fatalf("mint requests = %d, want 2 (first rejected post-mint, second fresh)", mints.Load())
	}
	if chats.Load() != 1 {
		t.Fatalf("chat requests = %d, want exactly 1 (no mixed-generation request)", chats.Load())
	}
	if got := client.currentSession().Access; got != jwtB {
		t.Fatalf("stored access token = %q, want JWT-B", got)
	}
}
