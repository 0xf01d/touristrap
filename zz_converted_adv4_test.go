package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Converted review4 adversarial probes. Security assertions are preserved or
// strengthened; only invalid fixtures are repaired. Probes whose scenario is
// now an intentional compatibility rejection are converted to assert the
// rejection happens before transport.

// Was: TestAdv4NaturalCookieExpiryCachedJWT. Already passed as a guard.
// Strengthened: assert the exact fail-closed behavior (no chat request with a
// cached JWT and no cookie).
func TestConvAdv4NaturalExpiryNoPartialTuple(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	var chats atomic.Int32
	var gotCookie, gotAuth string
	client, _ := adv4ClientConv(t, initial, []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true, ExpiresAt: now.Add(50 * time.Millisecond).UnixMilli()}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/inference/chat/agents/ad-hoc" {
			chats.Add(1)
			gotCookie = r.Header.Get("Cookie")
			gotAuth = r.Header.Get("Authorization")
			_, _ = io.WriteString(w, "ok")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	client.Now = func() time.Time { return now.Add(time.Second) } // cookie already expired
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err == nil && chats.Load() > 0 && gotCookie == "" && gotAuth == "Bearer "+jwt {
		t.Fatal("expired cookie omitted while cached JWT was sent")
	}
	// Fail-closed is also acceptable: no request at all.
	if chats.Load() > 0 && gotCookie == "" && gotAuth != "" {
		t.Fatalf("partial tuple: Cookie=%q Auth=%q", gotCookie, gotAuth)
	}
}

// Was: TestAdv4CrossRevisionTokenFlight. Already passed. Strengthened to
// assert both leader and waiter fail with rotation and no stale install.
func TestConvAdv4CrossRevisionFlightFailsClosed(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.session = initial
	client.loaded = true
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/client/sessions/session-A/tokens" {
			once.Do(func() { close(entered) })
			<-release
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"jwt":"` + jwtA + `"}`)), Request: r}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=cookie-B; Path=/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
	var leaderErr, waiterErr error
	leaderDone := make(chan struct{})
	go func() {
		_, leaderErr = client.mintTokenSnapshot(context.Background(), true, credentialSnapshot{revision: 0, session: initial})
		close(leaderDone)
	}()
	<-entered
	waiterDone := make(chan struct{})
	go func() {
		_, waiterErr = client.mintTokenSnapshot(context.Background(), false, credentialSnapshot{revision: 1, session: initial})
		close(waiterDone)
	}()
	time.Sleep(50 * time.Millisecond)
	req, _ := http.NewRequest("GET", "https://clerk.test/rotate", nil)
	resp, rotErr := client.do(req, client.currentSession())
	if resp != nil {
		resp.Body.Close()
	}
	close(release)
	<-waiterDone
	<-leaderDone
	if rotErr != nil {
		t.Fatalf("rotation request failed: %v", rotErr)
	}
	if !errors.Is(leaderErr, errCredentialSnapshotRotated) {
		t.Fatalf("leader error = %v, want rotation", leaderErr)
	}
	if !errors.Is(waiterErr, errCredentialSnapshotRotated) {
		t.Fatalf("waiter error = %v, want rotation", waiterErr)
	}
	if got := client.currentSession(); got.Access != "" {
		t.Fatalf("stale flight installed access token %q", got.Access)
	}
}

// Was: TestAdv4OlderResponseCanOverwriteNewerRotation. Already passed.
// Strengthened: older response must fail with rotation and must not commit.
func TestConvAdv4OlderResponseCannotCommit(t *testing.T) {
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.session = initial
	client.loaded = true
	client.writeLoginJar = func(string, any) error { return nil }
	client.saveSession = func(string, Session) error { return nil }
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		cookie := "new"
		if r.URL.Path == "/old" {
			cookie = "old-response"
			close(oldStarted)
			<-releaseOld
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=" + cookie + "; Path=/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true}}}
	oldDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest("GET", "https://clerk.test/old", nil)
		resp, err := client.do(req, client.currentSession())
		if resp != nil {
			resp.Body.Close()
		}
		oldDone <- err
	}()
	<-oldStarted
	req, _ := http.NewRequest("GET", "https://clerk.test/new", nil)
	resp, newErr := client.do(req, client.currentSession())
	if resp != nil {
		resp.Body.Close()
	}
	if newErr != nil {
		t.Fatal(newErr)
	}
	if got := client.currentSession().Client; got != "new" {
		t.Fatalf("new response credential = %q, want new", got)
	}
	close(releaseOld)
	if err := <-oldDone; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("older response error = %v, want rotation", err)
	}
	if got := client.currentSession().Client; got != "new" {
		t.Fatalf("older response overwrote newer credential: %q", got)
	}
}

// Was: TestAdv4PathScopedMintChatGeneration and TestAdv4PathScopedSameSubjectGeneration.
// Intentional compatibility rejection: two __client cookies (root + narrow
// path) are an ambiguous path-scoped shape. Chat must reject before transport.
func TestConvAdv4PathScopedShapeRejectedBeforeTransport(t *testing.T) {
	initial := Session{Client: "root", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	var requests atomic.Int32
	client, _ := adv4ClientConv(t, initial, []LoginCookie{
		{Name: "__client", Value: "root", Domain: "LOOPBACK", Path: "/", HostOnly: true},
		{Name: "__client", Value: "narrow", Domain: "LOOPBACK", Path: "/v1", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err == nil {
		t.Fatal("Chat accepted an ambiguous path-scoped credential shape")
	}
	if requests.Load() != 0 {
		t.Fatalf("transport requests = %d, want zero before rejection", requests.Load())
	}
}

// Was: TestAdv4CachedRootJWTStartupNarrowSelection (print-only).
// Converted: startup with an ambiguous path shape must not retain the cached
// access token, and Chat must reject before transport.
func TestConvAdv4StartupAmbiguousShapeDropsCachedAccess(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwtRoot := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "root", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtRoot, Expires: now.Add(time.Hour).UnixMilli()}
	var requests atomic.Int32
	client, _ := adv4ClientConv(t, initial, []LoginCookie{
		{Name: "__client", Value: "root", Domain: "LOOPBACK", Path: "/", HostOnly: true},
		{Name: "__client", Value: "narrow", Domain: "LOOPBACK", Path: "/v1", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	client.Now = func() time.Time { return now }
	if got := client.currentSession().Access; got != "" {
		t.Fatalf("startup retained derived access token %q for ambiguous shape", got)
	}
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err == nil {
		t.Fatal("Chat accepted ambiguous startup shape")
	}
	if requests.Load() != 0 {
		t.Fatalf("transport requests = %d, want zero", requests.Load())
	}
}

// Was: TestAdv4ExpiryAfterPrimedAttestationCache. Already passed as a guard.
// Strengthened: after natural cookie expiry, no request may carry the cached
// JWT or attestation without its source cookie.
func TestConvAdv4PrimedExpiryNoPartialTuple(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	var mu sync.Mutex
	var chats []string
	client, _ := adv4ClientConv(t, initial, []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true, ExpiresAt: now.Add(time.Minute).UnixMilli()}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{"token":"attestation-A"}`)
		case "/api/inference/chat/agents/ad-hoc":
			mu.Lock()
			chats = append(chats, r.Header.Get("Cookie")+"|"+r.Header.Get("Authorization")+"|"+r.Header.Get("X-Venice-Client-Attestation"))
			mu.Unlock()
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	current := now
	client.Now = func() time.Time { return current }
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	current = now.Add(2 * time.Minute) // cookie expired; JWT/attestation would still be valid
	body, err = client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	for i, c := range chats {
		parts := strings.Split(c, "|")
		if len(parts) == 3 && parts[0] == "" && (parts[1] != "" || parts[2] != "") {
			t.Fatalf("chat %d emitted derived credentials without source cookie: %q", i, c)
		}
	}
	_ = err // fail-closed error is acceptable; partial tuple is not
}

// Was: TestAdv4DeterministicCrossRevisionFlightWaiter. Fixture repair: the
// original installed a bare tokenCall with no source and a snapshot with no
// complete source fields, so the waiter took the direct-helper compatibility
// path (which intentionally returns the flight result when the revision is
// unchanged). Repaired fixture uses a complete source-tagged snapshot and
// rotates the ancillary jar without changing the revision, which is the
// actual hazard: same revision, different source.
func TestConvAdv4FlightWaiterRevalidatesCompleteSource(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwtA := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session = initial
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	snapshot, err := client.currentCredentialSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		once.Do(func() { close(entered) })
		<-release
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"jwt":"` + jwtA + `"}`)), Request: r}, nil
	})}
	leaderDone := make(chan error, 1)
	go func() {
		_, err := client.mintTokenSnapshot(context.Background(), true, snapshot)
		leaderDone <- err
	}()
	<-entered
	waiterCtx := newCoverageObservedContext(context.Background())
	waiterDone := make(chan error, 1)
	go func() {
		token, err := client.mintTokenSnapshot(waiterCtx, false, snapshot)
		if err == nil && token == jwtA {
			err = errors.New("waiter accepted stale flight result")
		}
		waiterDone <- err
	}()
	<-waiterCtx.observed
	// Rotate the ancillary source without changing the revision: the waiter
	// must revalidate the complete source after the flight completes.
	client.mu.Lock()
	client.loginJar.Cookies = append(client.loginJar.Cookies, LoginCookie{Name: "ancillary", Value: "changed", Domain: "api.test", Path: "/", HostOnly: true})
	client.mu.Unlock()
	close(release)
	if err := <-leaderDone; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("leader error = %v, want rotation", err)
	}
	if err := <-waiterDone; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("waiter error = %v, want rotation", err)
	}
}

// Was: TestAdv4CurlCloseInducedErrorVsRealError. Already passed; unchanged
// behavior control retained as-is via the existing curl transport tests.
// Was: TestAdv4LoginPathSelectionMatchesTouchAndScalar. Out of scope: targets
// login.go selectFinishedClientCookie, which this candidate does not modify.

// adv4ClientConv is the review4 adv4Client helper, renamed to avoid collision.
func adv4ClientConv(t *testing.T, initial Session, cookies []LoginCookie, handler http.Handler) (*VeniceClient, string) {
	t.Helper()
	client, server, jarPath := review5Client(t, initial, cookies, handler)
	_ = server
	return client, jarPath
}
