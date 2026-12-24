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

// Fix the two fixture issues found in the first converted run.

// TestConvAdv4ChatCrossRevisionWaiterDoesNotEmit: the second Chat blocks on
// chatMu (not the token flight), so it starts after rotation and correctly
// mints fresh credentials. The security property is: no chat request may
// carry a tuple minted for the PRE-rotation source. Assert that instead.
func TestConvAdv4ChatCrossRevisionNoStaleTuple(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	jwtB := coverageJWT("user-A", time.Now().Add(2*time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var mints atomic.Int32
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	if err := SaveSession(client.SessionPath, initial); err != nil {
		t.Fatal(err)
	}
	client.session = initial
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true}}}
	client.writeLoginJar = func(string, any) error { return nil }
	client.saveSession = func(string, Session) error { return nil }
	var mu sync.Mutex
	var chatAuth []string
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			call := mints.Add(1)
			once.Do(func() { close(entered) })
			<-release
			jwt := jwtA
			if call > 1 {
				jwt = jwtB
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"jwt":"` + jwt + `"}`)), Request: r}, nil
		case "/rotate":
			return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=cookie-B; Path=/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		case "/api/app/user/client_attestation/mint":
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
		case "/api/inference/chat/agents/ad-hoc":
			mu.Lock()
			chatAuth = append(chatAuth, r.Header.Get("Authorization")+"|"+r.Header.Get("Cookie"))
			mu.Unlock()
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
		default:
			return nil, errors.New("unexpected path " + r.URL.Path)
		}
	})}
	chatDone := make(chan error, 1)
	go func() {
		body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if body != nil {
			body.Close()
		}
		chatDone <- err
	}()
	<-entered
	// Rotate while the first chat's mint is in flight.
	req, _ := http.NewRequest("GET", "https://clerk.test/rotate", nil)
	resp, rotErr := client.do(req, client.currentSession())
	if resp != nil {
		resp.Body.Close()
	}
	if rotErr != nil {
		t.Fatalf("rotation failed: %v", rotErr)
	}
	close(release)
	err1 := <-chatDone
	// The first chat must either fail closed or retry with fresh credentials.
	// It must NOT emit jwtA (minted for cookie-A) alongside cookie-B.
	mu.Lock()
	defer mu.Unlock()
	for _, tuple := range chatAuth {
		parts := strings.Split(tuple, "|")
		if len(parts) == 2 && strings.Contains(parts[0], jwtA) && strings.Contains(parts[1], "cookie-B") {
			t.Fatalf("stale tuple emitted: JWT for cookie-A sent with cookie-B: %q (err1=%v)", tuple, err1)
		}
	}
}

// TestConvAdv4SessionFailureLatchesAndClearsDerived: the rollback restores the
// pre-rotation session (which may still hold the old Access), but
// saveSessionValueLocked sets persistenceErr, latching the client closed. The
// security property is: after the latch, NO further request can be emitted.
// Assert the latch blocks all subsequent operations.
func TestConvAdv4SessionFailureLatchesClientClosed(t *testing.T) {
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	initial := Session{Client: "old", UserAgent: "agent", SessionID: "s", UID: "u"}
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", nil)
	jarPath := path + ".cookies.json"
	jar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{Name: "__client", Value: "old", Domain: "clerk.test", Path: "/", HostOnly: true}}}
	data, _ := jsonMarshalForChatMuTest(jar)
	if err := osWriteFileForChatMuTest(jarPath, data); err != nil {
		t.Fatal(err)
	}
	if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test"); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": []string{"__client=new; Path=/"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})}
	client.saveSession = func(p string, s Session) error {
		if err := SaveSession(p, s); err != nil {
			return err
		}
		return errors.New("injected post-write session failure")
	}
	req, _ := http.NewRequest("GET", "https://clerk.test/rotate", nil)
	resp, err := client.do(req, client.currentSession())
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected persistence failure")
	}
	if client.persistenceErr == nil && client.loginJarErr == nil {
		t.Fatal("persistence failure did not latch")
	}
	// After the latch, every subsequent operation must fail before transport.
	before := requests.Load()
	req2, _ := http.NewRequest("GET", "https://clerk.test/again", nil)
	resp2, err2 := client.do(req2, client.currentSession())
	if resp2 != nil {
		resp2.Body.Close()
	}
	if err2 == nil {
		t.Fatal("latched client allowed a subsequent request")
	}
	if requests.Load() != before {
		t.Fatalf("latched client emitted %d transport requests, want 0", requests.Load()-before)
	}
	body, err3 := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err3 == nil {
		t.Fatal("latched client allowed Chat")
	}
	if requests.Load() != before {
		t.Fatalf("latched Chat emitted transport requests")
	}
}
