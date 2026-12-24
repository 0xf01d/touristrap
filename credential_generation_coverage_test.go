package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func review5ExpiryTestClient(t *testing.T, now time.Time) *VeniceClient {
	t.Helper()
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", VeniceAuth: "wallet-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: "jwt-A", Expires: now.Add(time.Hour).UnixMilli()}
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJarPath = client.SessionPath + ".cookies.json"
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true, ExpiresAt: now.Add(-time.Second).UnixMilli()},
		{Name: "__venice-auth.session-token", Value: "wallet-A", Domain: "clerk.test", Path: "/", HostOnly: true, ExpiresAt: now.Add(-time.Second).UnixMilli()},
	}}
	return client
}

func TestReview5ExpiryPersistenceBranches(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	t.Run("jar write failure restores jar and latches", func(t *testing.T) {
		client := review5ExpiryTestClient(t, now)
		before := cloneLoginCookieJar(client.loginJar)
		injected := errors.New("injected expiry jar failure")
		client.writeLoginJar = func(string, any) error { return injected }
		client.mu.Lock()
		err := client.reconcileExpiringCredentialsLocked()
		client.mu.Unlock()
		if err == nil || !strings.Contains(err.Error(), "expired login cookies") {
			t.Fatalf("expiry error = %v", err)
		}
		if !errors.Is(client.loginJarErr, injected) {
			t.Fatalf("latch = %v, want injected error", client.loginJarErr)
		}
		if len(client.loginJar.Cookies) != len(before.Cookies) {
			t.Fatalf("jar was not restored: %+v", client.loginJar.Cookies)
		}
	})

	t.Run("session write failure restores jar and latches", func(t *testing.T) {
		client := review5ExpiryTestClient(t, now)
		client.writeLoginJar = func(string, any) error { return nil }
		client.saveSession = func(string, Session) error { return errors.New("injected expiry session failure") }
		client.mu.Lock()
		err := client.reconcileExpiringCredentialsLocked()
		client.mu.Unlock()
		if err == nil || !strings.Contains(err.Error(), "could not persist session") {
			t.Fatalf("expiry error = %v", err)
		}
		if client.persistenceErr == nil || len(client.loginJar.Cookies) != 2 {
			t.Fatalf("failure was not latched/restored: persistence=%v jar=%+v", client.persistenceErr, client.loginJar.Cookies)
		}
	})

	t.Run("nil jar writer uses private default", func(t *testing.T) {
		client := review5ExpiryTestClient(t, now)
		client.writeLoginJar = nil
		client.saveSession = func(string, Session) error { return nil }
		client.loginJarPath = privateSessionDir(t) + "/cookies.json"
		client.mu.Lock()
		err := client.reconcileExpiringCredentialsLocked()
		client.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		info, statErr := os.Stat(client.loginJarPath)
		if statErr != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("default jar write = info %v, error %v", info, statErr)
		}
	})

	t.Run("expiry with unchanged scalar still persists jar", func(t *testing.T) {
		client := review5ExpiryTestClient(t, now)
		client.loginJar.Cookies = append(client.loginJar.Cookies, LoginCookie{Name: "ancillary", Value: "old", Domain: "clerk.test", Path: "/", HostOnly: true, ExpiresAt: now.Add(-time.Second).UnixMilli()})
		client.session.Client = ""
		client.session.VeniceAuth = ""
		client.writeLoginJar = func(string, any) error { return nil }
		client.saveSession = func(string, Session) error { return nil }
		client.mu.Lock()
		err := client.reconcileExpiringCredentialsLocked()
		client.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if len(client.loginJar.Cookies) != 0 {
			t.Fatalf("expired cookies remain: %+v", client.loginJar.Cookies)
		}
	})
}

func TestReview5ExpirySessionFailureRestoresDiskAndMemory(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := review5ExpiryTestClient(t, now)
	if err := SaveSession(client.SessionPath, client.session); err != nil {
		t.Fatal(err)
	}
	jarData, err := json.Marshal(client.loginJar)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.loginJarPath, jarData, 0o600); err != nil {
		t.Fatal(err)
	}
	sessionBefore, err := os.ReadFile(client.SessionPath)
	if err != nil {
		t.Fatal(err)
	}
	client.saveSession = func(string, Session) error { return errors.New("injected expiry session failure") }
	client.mu.Lock()
	err = client.reconcileExpiringCredentialsLocked()
	client.mu.Unlock()
	if err == nil {
		t.Fatal("expiry session failure was accepted")
	}
	jarAfter, readErr := os.ReadFile(client.loginJarPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(jarAfter) != string(jarData) {
		t.Fatalf("disk jar changed after failed session save:\nbefore=%s\nafter=%s", jarData, jarAfter)
	}
	sessionAfter, readErr := os.ReadFile(client.SessionPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(sessionAfter) != string(sessionBefore) {
		t.Fatalf("disk session changed after failed save:\nbefore=%s\nafter=%s", sessionBefore, sessionAfter)
	}
	if len(client.loginJar.Cookies) != 2 {
		t.Fatalf("memory jar not restored: %+v", client.loginJar.Cookies)
	}
}

func TestReview5ExpiryJarFailureRestoresPriorSessionAndLatches(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := review5ExpiryTestClient(t, now)
	if err := SaveSession(client.SessionPath, client.session); err != nil {
		t.Fatal(err)
	}
	jarData, err := json.Marshal(client.loginJar)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.loginJarPath, jarData, 0o600); err != nil {
		t.Fatal(err)
	}
	sessionBefore, err := os.ReadFile(client.SessionPath)
	if err != nil {
		t.Fatal(err)
	}
	client.writeLoginJar = func(string, any) error { return errors.New("injected expiry jar failure") }
	client.mu.Lock()
	err = client.reconcileExpiringCredentialsLocked()
	client.mu.Unlock()
	if err == nil {
		t.Fatal("expiry jar failure was accepted")
	}
	sessionAfter, readErr := os.ReadFile(client.SessionPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(sessionAfter) != string(sessionBefore) {
		t.Fatalf("prior session not restored:\nbefore=%s\nafter=%s", sessionBefore, sessionAfter)
	}
	jarAfter, readErr := os.ReadFile(client.loginJarPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(jarAfter) != string(jarData) {
		t.Fatalf("prior jar changed:\nbefore=%s\nafter=%s", jarData, jarAfter)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	if _, err := client.do(req, client.currentSession()); err == nil {
		t.Fatal("request succeeded after expiry persistence failure")
	}
}

func TestReview5ExpiryJarFailureRestoresMemorySession(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := review5ExpiryTestClient(t, now)
	before := client.session
	client.writeLoginJar = func(string, any) error { return errors.New("injected jar failure") }
	client.saveSession = func(string, Session) error { return nil }
	client.mu.Lock()
	err := client.reconcileExpiringCredentialsLocked()
	client.mu.Unlock()
	if err == nil {
		t.Fatal("expiry jar failure was accepted")
	}
	if got := client.currentSession(); got != before {
		t.Fatalf("memory session not restored after jar failure: before=%+v after=%+v", before, got)
	}
}

func TestReview5ExpiryRestoreFailureIsExplicitAndLatched(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := review5ExpiryTestClient(t, now)
	var saves atomic.Int32
	client.saveSession = func(string, Session) error {
		if saves.Add(1) == 1 {
			return nil
		}
		return errors.New("injected restore failure")
	}
	client.writeLoginJar = func(string, any) error { return errors.New("injected jar failure") }
	client.mu.Lock()
	err := client.reconcileExpiringCredentialsLocked()
	client.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "or restore prior session") {
		t.Fatalf("restore failure error = %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	if _, err := client.do(req, client.currentSession()); err == nil {
		t.Fatal("request succeeded after restore failure")
	}
}

func TestReview5SnapshotAndRequestErrorBranches(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	newClient := func() *VeniceClient {
		client := review5ExpiryTestClient(t, now)
		client.writeLoginJar = func(string, any) error { return errors.New("injected") }
		return client
	}
	t.Run("snapshot returns expiry error", func(t *testing.T) {
		client := newClient()
		client.mu.Lock()
		_, err := client.credentialSnapshotLocked()
		client.mu.Unlock()
		if err == nil {
			t.Fatal("snapshot ignored expiry persistence failure")
		}
	})
	t.Run("do returns snapshot error", func(t *testing.T) {
		client := newClient()
		req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
		if _, err := client.do(req, client.session); err == nil {
			t.Fatal("do ignored expiry persistence failure")
		}
	})
	t.Run("doSnapshot returns expiry error", func(t *testing.T) {
		client := newClient()
		req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
		_, err := client.doSnapshot(req, credentialSnapshot{jarLoaded: true})
		if err == nil {
			t.Fatal("doSnapshot ignored expiry persistence failure")
		}
	})
	t.Run("doSnapshot rejects stale revision", func(t *testing.T) {
		client := NewVeniceClient("", "https://clerk.test", "https://clerk.test", nil)
		client.credentialRev = 1
		req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
		_, err := client.doSnapshot(req, credentialSnapshot{})
		if !errors.Is(err, errCredentialSnapshotRotated) {
			t.Fatalf("stale request error = %v", err)
		}
	})
	t.Run("doSnapshot rejects ambiguous jar", func(t *testing.T) {
		client := NewVeniceClient("", "https://clerk.test", "https://clerk.test", nil)
		jar := LoginCookieJar{Cookies: []LoginCookie{
			{Name: "__client", Value: "root", Domain: "clerk.test", Path: "/", HostOnly: true},
			{Name: "__client", Value: "narrow", Domain: "clerk.test", Path: "/v1", HostOnly: true},
		}}
		req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
		_, err := client.doSnapshot(req, credentialSnapshot{jar: jar, jarLoaded: true})
		if !errors.Is(err, errAmbiguousCredentialPaths) {
			t.Fatalf("ambiguous request error = %v", err)
		}
	})
}

func TestReview5MintAndAttestationRevalidationBranches(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	newExpiryClient := func() *VeniceClient {
		client := review5ExpiryTestClient(t, now)
		client.writeLoginJar = func(string, any) error { return errors.New("injected") }
		return client
	}
	t.Run("mint snapshot expiry before mint", func(t *testing.T) {
		client := newExpiryClient()
		_, err := client.mintTokenSnapshot(context.Background(), false, credentialSnapshot{})
		if err == nil {
			t.Fatal("mint snapshot ignored expiry failure")
		}
	})
	t.Run("mint snapshot revision changed by expiry", func(t *testing.T) {
		client := review5ExpiryTestClient(t, now)
		client.writeLoginJar = func(string, any) error { return nil }
		client.saveSession = func(string, Session) error { return nil }
		_, err := client.mintTokenSnapshot(context.Background(), false, credentialSnapshot{})
		if !errors.Is(err, errCredentialSnapshotRotated) {
			t.Fatalf("mint snapshot error = %v", err)
		}
	})
	t.Run("mint snapshot rejects ambiguous jar", func(t *testing.T) {
		client := NewVeniceClient("", "https://clerk.test", "https://clerk.test", nil)
		jar := LoginCookieJar{Cookies: []LoginCookie{
			{Name: "__client", Value: "root", Domain: "clerk.test", Path: "/", HostOnly: true},
			{Name: "__client", Value: "narrow", Domain: "clerk.test", Path: "/v1", HostOnly: true},
		}}
		_, err := client.mintTokenSnapshot(context.Background(), false, credentialSnapshot{jar: jar, jarLoaded: true})
		if !errors.Is(err, errAmbiguousCredentialPaths) {
			t.Fatalf("mint snapshot error = %v", err)
		}
	})
	t.Run("mint direct expiry failure", func(t *testing.T) {
		client := newExpiryClient()
		_, err := client.mintToken(context.Background(), false)
		if err == nil {
			t.Fatal("mint ignored expiry failure")
		}
	})
	t.Run("mint rejects different flight revision", func(t *testing.T) {
		client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
		client.session = Session{Client: "cookie-A", UserAgent: "agent"}
		client.loaded = true
		client.tokenFlight = &tokenCall{done: make(chan struct{}), revision: 1}
		_, err := client.mintToken(context.Background(), false)
		if !errors.Is(err, errCredentialSnapshotRotated) {
			t.Fatalf("mint flight error = %v", err)
		}
	})
	t.Run("attestation direct expiry failure", func(t *testing.T) {
		client := newExpiryClient()
		_, err := client.attestationToken(context.Background(), Session{})
		if err == nil {
			t.Fatal("attestation ignored expiry failure")
		}
	})
	t.Run("attestation snapshot expiry failure", func(t *testing.T) {
		client := newExpiryClient()
		_, err := client.attestationTokenSnapshot(context.Background(), credentialSnapshot{})
		if err == nil {
			t.Fatal("attestation snapshot ignored expiry failure")
		}
	})
	t.Run("attestation snapshot stale revision", func(t *testing.T) {
		client := NewVeniceClient("", "https://clerk.test", "https://clerk.test", nil)
		client.credentialRev = 1
		_, err := client.attestationTokenSnapshot(context.Background(), credentialSnapshot{})
		if !errors.Is(err, errCredentialSnapshotRotated) {
			t.Fatalf("attestation snapshot error = %v", err)
		}
	})
	t.Run("attestation snapshot ambiguous jar", func(t *testing.T) {
		client := NewVeniceClient("", "https://clerk.test", "https://clerk.test", nil)
		jar := LoginCookieJar{Cookies: []LoginCookie{
			{Name: "__client", Value: "root", Domain: "clerk.test", Path: "/", HostOnly: true},
			{Name: "__client", Value: "narrow", Domain: "clerk.test", Path: "/v1", HostOnly: true},
		}}
		_, err := client.attestationTokenSnapshot(context.Background(), credentialSnapshot{jar: jar, jarLoaded: true})
		if !errors.Is(err, errAmbiguousCredentialPaths) {
			t.Fatalf("attestation snapshot error = %v", err)
		}
	})
	t.Run("attestation rejects different flight revision", func(t *testing.T) {
		client := NewVeniceClient("", "https://clerk.test", "https://clerk.test", nil)
		client.attFlight = &tokenCall{done: make(chan struct{}), revision: 1}
		_, err := client.attestationTokenSnapshot(context.Background(), credentialSnapshot{})
		if !errors.Is(err, errCredentialSnapshotRotated) {
			t.Fatalf("attestation flight error = %v", err)
		}
	})
	t.Run("attestation waiter rechecks revision", func(t *testing.T) {
		client := NewVeniceClient("", "https://clerk.test", "https://clerk.test", nil)
		flight := &tokenCall{done: make(chan struct{}), value: "old", revision: 0}
		client.attFlight = flight
		ctx := newCoverageObservedContext(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := client.attestationTokenSnapshot(ctx, credentialSnapshot{})
			done <- err
		}()
		<-ctx.observed
		client.mu.Lock()
		client.credentialRev = 1
		close(flight.done)
		client.attFlight = nil
		client.mu.Unlock()
		if err := <-done; !errors.Is(err, errCredentialSnapshotRotated) {
			t.Fatalf("attestation waiter error = %v", err)
		}
	})
}

type review5AdvanceClockReader struct {
	reader  io.Reader
	advance func()
}

func (r review5AdvanceClockReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		r.advance()
	}
	return n, err
}

type review5HookBody struct {
	io.Reader
	hook func()
}

func (b review5HookBody) Close() error {
	b.hook()
	return nil
}

func TestReview5MintSnapshotRechecksExpiryAfterMint(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJarPath = client.SessionPath + ".cookies.json"
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{
		Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true,
		ExpiresAt: now.Add(time.Minute).UnixMilli(),
	}}}
	var jarWrites atomic.Int32
	client.writeLoginJar = func(string, any) error {
		jarWrites.Add(1)
		return nil
	}
	client.saveSession = func(string, Session) error { return nil }
	current := now
	client.Now = func() time.Time { return current }
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := review5AdvanceClockReader{reader: strings.NewReader(`{"jwt":"` + jwt + `"}`), advance: func() {
			current = now.Add(2 * time.Minute)
		}}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(body), Request: r}, nil
	})}
	snapshot := credentialSnapshot{revision: 0, session: client.session, jar: cloneLoginCookieJar(client.loginJar), jarLoaded: true}
	token, err := client.mintTokenSnapshot(context.Background(), true, snapshot)
	if token != "" || !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("post-mint expiry returned token %q, error %v", token, err)
	}
	if client.currentSession().Access != "" || client.attestation != "" {
		t.Fatalf("post-mint expiry retained derived credentials: %+v attestation=%q", client.currentSession(), client.attestation)
	}
}

func TestReview5MintSnapshotPostMintExpiryPersistenceError(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJarPath = client.SessionPath + ".cookies.json"
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{
		Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true,
		ExpiresAt: now.Add(time.Minute).UnixMilli(),
	}}}
	client.saveSession = func(string, Session) error { return nil }
	current := now
	client.Now = func() time.Time { return current }
	client.writeLoginJar = func(string, any) error { return errors.New("injected post-inner expiry failure") }
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := review5HookBody{Reader: strings.NewReader(`{"jwt":"` + jwt + `"}`), hook: func() {
			current = now.Add(2 * time.Minute)
		}}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: body, Request: r}, nil
	})}
	snapshot := credentialSnapshot{revision: 0, session: client.session, jar: cloneLoginCookieJar(client.loginJar), jarLoaded: true}
	token, err := client.mintTokenSnapshot(context.Background(), true, snapshot)
	if token != "" || err == nil || !strings.Contains(err.Error(), "expired login cookies") {
		t.Fatalf("post-mint persistence error = token %q, error %v", token, err)
	}
}

func TestReview5ChatRetriesStaleEmission(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwtA := coverageJWT("user-A", now.Add(time.Hour).Unix())
	jwtB := coverageJWT("user-A", now.Add(2*time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	if err := SaveSession(client.SessionPath, initial); err != nil {
		t.Fatal(err)
	}
	client.session = initial
	client.loaded = true
	var mints, chats atomic.Int32
	var clocks atomic.Int32
	client.Now = func() time.Time {
		if clocks.Add(1) == 2 {
			client.mu.Lock()
			client.credentialRev++
			client.session.Access = ""
			client.session.Expires = 0
			client.mu.Unlock()
		}
		return now
	}
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			call := mints.Add(1)
			jwt := jwtA
			if call > 1 {
				jwt = jwtB
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"jwt":"` + jwt + `"}`)), Request: r}, nil
		case "/api/app/user/client_attestation/mint":
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"token":"attestation-A"}`)), Request: r}, nil
		case "/api/inference/chat/agents/ad-hoc":
			chats.Add(1)
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
		default:
			return nil, errors.New("unexpected path")
		}
	})}
	// The second clock read is the timestamp after the consistency check and
	// immediately before doSnapshot; rotation there must trigger a fresh retry.
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	if chats.Load() == 0 {
		t.Fatal("test did not exercise chat emission")
	}
}

func TestReview5FlightExpiryPersistenceFailures(t *testing.T) {
	for _, attestation := range []bool{false, true} {
		t.Run(map[bool]string{false: "token", true: "attestation"}[attestation], func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
			current := now
			client.Now = func() time.Time { return current }
			client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
			client.loaded = true
			client.loginJarLoaded = true
			client.loginJarPath = client.SessionPath + ".cookies.json"
			client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{
				Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true,
				ExpiresAt: now.Add(time.Minute).UnixMilli(),
			}}}
			client.writeLoginJar = func(string, any) error { return errors.New("injected flight expiry write failure") }
			client.saveSession = func(string, Session) error { return nil }
			flight := &tokenCall{done: make(chan struct{}), value: "cached", revision: 0}
			if attestation {
				client.attFlight = flight
			} else {
				client.tokenFlight = flight
			}
			ctx := newCoverageObservedContext(context.Background())
			done := make(chan error, 1)
			go func() {
				var err error
				if attestation {
					_, err = client.attestationTokenSnapshot(ctx, credentialSnapshot{})
				} else {
					_, err = client.mintToken(ctx, false)
				}
				done <- err
			}()
			<-ctx.observed
			current = now.Add(2 * time.Minute)
			close(flight.done)
			if err := <-done; err == nil || !strings.Contains(err.Error(), "expired login cookies") {
				t.Fatalf("flight expiry persistence error = %v", err)
			}
			req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
			if _, err := client.do(req, client.currentSession()); err == nil {
				t.Fatal("request succeeded after flight expiry persistence failure")
			}
		})
	}
}

func TestReview5DifferentHostDifferentValuesRemainIsolated(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cookies := []LoginCookie{
		{Name: "__client", Value: "clerk-value", Domain: "clerk.test", Path: "/", HostOnly: true},
		{Name: "__client", Value: "api-value", Domain: "api.test", Path: "/", HostOnly: true},
	}
	if err := validateCredentialCookieScope(cookies, "https://clerk.test", "https://api.test", "session-A", now); err != nil {
		t.Fatalf("independent exact-host values rejected: %v", err)
	}
}

func TestReview5ScopeRejectsSameHostValueChange(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cookies := []LoginCookie{
		{Name: "__venice-auth.session-token", Value: "chat", Domain: "api.test", Path: "/api/inference", HostOnly: true},
		{Name: "__venice-auth.session-token", Value: "attestation", Domain: "api.test", Path: "/api/app", HostOnly: true},
	}
	if err := validateCredentialCookieScope(cookies, "https://clerk.test", "https://api.test", "session-A", now); !errors.Is(err, errAmbiguousCredentialPaths) {
		t.Fatalf("same-host value change error = %v", err)
	}
}

func TestReview5ScopeMalformedOriginBranch(t *testing.T) {
	if err := validateCredentialCookieScope(nil, "%", "%", "", time.Now()); err != nil {
		t.Fatalf("malformed origin changed existing validation ownership: %v", err)
	}
}
