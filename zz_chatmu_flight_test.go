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

func TestChatMuCompleteSourceMismatchRejectsCachedDerivedTokens(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwtA := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: now.Add(time.Hour).UnixMilli()}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session, client.loaded = initial, true
	snapshot, err := client.currentCredentialSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	client.accessSource = snapshot
	client.accessSourceOK = true
	client.attestation = "attestation-A"
	client.attExpires = now.Add(time.Hour)
	client.attRevision = snapshot.revision
	client.attSource = snapshot
	client.attSourceOK = true
	// Same revision and scalar credential, different complete ancillary source.
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
		{Name: "ancillary", Value: "changed", Domain: "api.test", Path: "/", HostOnly: true},
	}}
	snapshot.jar = cloneLoginCookieJar(client.loginJar)
	snapshot.session = client.session
	req, _ := http.NewRequest(http.MethodPost, "https://api.test/api/inference/chat/agents/ad-hoc", nil)
	if _, err := client.prepareEmission(req, snapshot, jwtA, "attestation-A", true); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("complete-source mismatch error = %v, want rotation", err)
	}
}

func TestChatMuSourceTaggedMintFlightWaiter(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwtA := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session, client.loaded = initial, true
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
		token, err := client.mintTokenSnapshot(context.Background(), true, snapshot)
		if err == nil && token != jwtA {
			err = errors.New("wrong leader token")
		}
		leaderDone <- err
	}()
	<-entered
	waiterCtx := newCoverageObservedContext(context.Background())
	waiterDone := make(chan error, 1)
	go func() {
		token, err := client.mintTokenSnapshot(waiterCtx, false, snapshot)
		if err == nil && token != jwtA {
			err = errors.New("wrong waiter token")
		}
		waiterDone <- err
	}()
	<-waiterCtx.observed
	client.mu.Lock()
	client.session.Client = "cookie-B"
	client.markCredentialsChangedLocked()
	client.mu.Unlock()
	close(release)
	if err := <-leaderDone; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("leader error = %v, want rotation", err)
	}
	if err := <-waiterDone; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("waiter error = %v, want rotation", err)
	}
	if got := client.currentSession(); got.Client != "cookie-B" || got.Access != "" {
		t.Fatalf("stale flight installed credentials: %+v", got)
	}
}

func TestChatMuSourceTaggedAttestationFlightWaiter(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session, client.loaded = initial, true
	snapshot, err := client.currentCredentialSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"token":"attestation-A"}`)), Request: r}, nil
	})}
	leaderDone := make(chan error, 1)
	go func() {
		_, err := client.attestationTokenSnapshot(context.Background(), snapshot)
		leaderDone <- err
	}()
	<-entered
	waiterCtx := newCoverageObservedContext(context.Background())
	waiterDone := make(chan error, 1)
	go func() {
		_, err := client.attestationTokenSnapshot(waiterCtx, snapshot)
		waiterDone <- err
	}()
	<-waiterCtx.observed
	client.mu.Lock()
	client.session.Client = "cookie-B"
	client.markCredentialsChangedLocked()
	client.mu.Unlock()
	close(release)
	if err := <-leaderDone; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("leader error = %v, want rotation", err)
	}
	if err := <-waiterDone; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("waiter error = %v, want rotation", err)
	}
	if client.attestation != "" {
		t.Fatalf("stale attestation flight installed %q", client.attestation)
	}
}

func TestChatMuDirectFlightsRemainSingleFlight(t *testing.T) {
	// This is a compatibility control for the unchanged direct empty-session
	// attestation helper, not a Chat source-tagged flight.
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	client := NewVeniceClient("", "https://clerk.test", "https://api.test", &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		close(entered)
		<-release
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"token":"shared"}`)), Request: r}, nil
	})})
	leaderDone := make(chan error, 1)
	go func() {
		token, err := client.attestationToken(context.Background(), Session{})
		if err == nil && token != "shared" {
			err = errors.New("wrong leader token")
		}
		leaderDone <- err
	}()
	<-entered
	waiterCtx := newCoverageObservedContext(context.Background())
	waiterDone := make(chan error, 1)
	go func() {
		token, err := client.attestationToken(waiterCtx, Session{})
		if err == nil && token != "shared" {
			err = errors.New("wrong waiter token")
		}
		waiterDone <- err
	}()
	<-waiterCtx.observed
	close(release)
	if err := <-leaderDone; err != nil {
		t.Fatal(err)
	}
	if err := <-waiterDone; err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("direct attestation calls = %d, want 1", calls.Load())
	}
}

func TestChatMuOlderResponseCannotCommitCookies(t *testing.T) {
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	client.session, client.loaded = initial, true
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true}}}
	client.writeLoginJar = func(string, any) error { return nil }
	client.saveSession = func(string, Session) error { return nil }
	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		cookie := "new"
		if r.URL.Path == "/old" {
			cookie = "old-response"
			close(oldStarted)
			<-releaseOld
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=" + cookie + "; Path=/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
	oldDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/old", nil)
		resp, err := client.do(req, client.currentSession())
		if resp != nil {
			resp.Body.Close()
		}
		oldDone <- err
	}()
	<-oldStarted
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/new", nil)
	resp, newErr := client.do(req, client.currentSession())
	if resp != nil {
		resp.Body.Close()
	}
	if newErr != nil {
		t.Fatal(newErr)
	}
	if got := client.currentSession().Client; got != "new" {
		t.Fatalf("new response credential = %q", got)
	}
	close(releaseOld)
	if err := <-oldDone; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("older response error = %v, want rotation", err)
	}
	if got := client.currentSession().Client; got != "new" {
		t.Fatalf("older response overwrote newer credential: %q", got)
	}
}

func TestChatMuMintResponseRevalidatesSourceBeforeInstall(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwtA := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	client.Now = func() time.Time { return now }
	client.session, client.loaded = initial, true
	snapshot, err := client.currentCredentialSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	responseRead := make(chan struct{})
	allowPersist := make(chan struct{})
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := review5HookBody{Reader: strings.NewReader(`{"jwt":"` + jwtA + `"}`), hook: func() {
			close(responseRead)
			<-allowPersist
		}}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: body, Request: r}, nil
	})}
	done := make(chan error, 1)
	go func() {
		token, err := client.mintTokenSnapshot(context.Background(), true, snapshot)
		if err == nil && token == jwtA {
			err = errors.New("stale mint response installed")
		}
		done <- err
	}()
	<-responseRead
	client.mu.Lock()
	client.session.Client = "cookie-B"
	client.markCredentialsChangedLocked()
	client.mu.Unlock()
	close(allowPersist)
	if err := <-done; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("mint response error = %v, want rotation", err)
	}
	if got := client.currentSession(); got.Client != "cookie-B" || got.Access != "" {
		t.Fatalf("stale mint response changed current source: %+v", got)
	}
}
