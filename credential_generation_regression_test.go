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
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Review5 regressions use synthetic loopback credentials only. Each security
// assertion describes required behavior and was run RED against frozen review4.

func review5Client(t *testing.T, initial Session, cookies []LoginCookie, handler http.Handler) (*VeniceClient, *httptest.Server, string) {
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
	for i := range cookies {
		if cookies[i].Domain == "LOOPBACK" {
			cookies[i].Domain = u.Hostname()
		}
	}
	data, err := json.Marshal(LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: cookies})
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

func TestReview5AmbiguousPathCredentialsFailBeforeMintOrChat(t *testing.T) {
	jwtRoot := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	jwtNarrow := coverageJWT("user-A", time.Now().Add(2*time.Hour).Unix())
	initial := Session{Client: "root", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	var requests atomic.Int32
	client, _, _ := review5Client(t, initial, []LoginCookie{
		{Name: "__client", Value: "root", Domain: "LOOPBACK", Path: "/", HostOnly: true},
		{Name: "__client", Value: "narrow", Domain: "LOOPBACK", Path: "/v1", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			jwt := jwtRoot
			if strings.Contains(r.Header.Get("Cookie"), "narrow") {
				jwt = jwtNarrow
			}
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{}`)
		case "/api/inference/chat/agents/ad-hoc":
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("Chat error = %v, want ambiguous path credential rejection", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("requests emitted for ambiguous credentials = %d, want 0", requests.Load())
	}
}

func TestReview5SinglePathCredentialStillMintsAndChats(t *testing.T) {
	now := time.Now()
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "narrow", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	var mintCookie, chatCookie, chatAuth string
	client, _, _ := review5Client(t, initial, []LoginCookie{
		{Name: "__client", Value: "narrow", Domain: "LOOPBACK", Path: "/", HostOnly: true},
		{Name: "ancillary", Value: "keep", Domain: "LOOPBACK", Path: "/v1", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			mintCookie = r.Header.Get("Cookie")
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{}`)
		case "/api/inference/chat/agents/ad-hoc":
			chatCookie = r.Header.Get("Cookie")
			chatAuth = r.Header.Get("Authorization")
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
	if mintCookie != "ancillary=keep; __client=narrow" {
		t.Errorf("mint cookie = %q", mintCookie)
	}
	if chatCookie != "__client=narrow" || chatAuth != "Bearer "+jwt {
		t.Errorf("chat credentials = Cookie %q Authorization %q", chatCookie, chatAuth)
	}
}

func TestReview5SingleNarrowCredentialAbsentAtChatFailsClosed(t *testing.T) {
	jwt := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "narrow", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	var requests atomic.Int32
	client, _, _ := review5Client(t, initial, []LoginCookie{
		{Name: "__client", Value: "narrow", Domain: "LOOPBACK", Path: "/v1", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{}`)
		case "/api/inference/chat/agents/ad-hoc":
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err == nil || !errors.Is(err, errAmbiguousCredentialPaths) {
		t.Fatalf("Chat error = %v, want narrow-cookie/chat absence rejection", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("requests emitted with chat-inapplicable source cookie = %d, want 0", requests.Load())
	}
}

func TestReview5AttestationOnlyCredentialPathFailsClosed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "narrow", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	jar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{
		Name: "__client", Value: "narrow", Domain: "clerk.test", Path: "/api/app", HostOnly: true,
	}}}
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(jar)
	jarPath := path + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		if r.URL.Path == "/api/app/user/client_attestation/mint" {
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"token":"attestation-A"}`)), Request: r}, nil
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})})
	client.Now = func() time.Time { return now }
	client.session = initial
	client.loaded = true
	client.loginJar = jar
	client.loginJarLoaded = true
	client.loginJarPath = jarPath
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err == nil || !errors.Is(err, errAmbiguousCredentialPaths) {
		t.Fatalf("Chat error = %v, want attestation-only path rejection", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("requests emitted for order-dependent path validation = %d, want 0", requests.Load())
	}
}

func TestReview5DoSnapshotDoesNotEmitStaleCallerScalars(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	client.Now = func() time.Time { return now.Add(2 * time.Minute) }
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: "cached-jwt", Expires: now.Add(time.Hour).UnixMilli()}
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJarPath = client.SessionPath + ".cookies.json"
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{
		Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true,
		ExpiresAt: now.Add(time.Minute).UnixMilli(),
	}}}
	client.writeLoginJar = func(string, any) error { return nil }
	client.saveSession = func(string, Session) error { return nil }
	var requests atomic.Int32
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})}
	stale := client.session
	snapshot := credentialSnapshot{revision: client.credentialRev, session: stale, jar: cloneLoginCookieJar(client.loginJar), jarLoaded: true}
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	resp, err := client.doSnapshot(req, snapshot)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("do emitted a request using stale caller scalars after expiry")
	}
	if requests.Load() != 0 {
		t.Fatalf("requests emitted with stale caller scalars = %d, want 0", requests.Load())
	}
}

func TestReview5NaturalExpiryInvalidatesCachesBeforeEmission(t *testing.T) {
	for _, primedAttestation := range []bool{false, true} {
		t.Run(map[bool]string{false: "jwt", true: "jwt-and-attestation"}[primedAttestation], func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			current := now
			jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
			initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
			var mu sync.Mutex
			var chats []string
			var attestations atomic.Int32
			client, _, jarPath := review5Client(t, initial, []LoginCookie{{
				Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true,
				ExpiresAt: now.Add(time.Minute).UnixMilli(),
			}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/app/user/client_attestation/mint":
					attestations.Add(1)
					_, _ = io.WriteString(w, `{"token":"attestation-A"}`)
				case "/api/inference/chat/agents/ad-hoc":
					mu.Lock()
					chats = append(chats, r.Header.Get("Cookie")+"|"+r.Header.Get("Authorization")+"|"+r.Header.Get("X-Venice-Client-Attestation"))
					mu.Unlock()
					_, _ = io.WriteString(w, "ok")
				case "/v1/client/sessions/session-A/tokens":
					_, _ = io.WriteString(w, `{"jwt":""}`)
				default:
					http.NotFound(w, r)
				}
			}))
			client.Now = func() time.Time { return current }
			if primedAttestation {
				body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
				if err != nil {
					t.Fatal(err)
				}
				body.Close()
			}
			current = now.Add(2 * time.Minute)
			body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
			if body != nil {
				body.Close()
			}
			if err == nil {
				t.Fatal("Chat succeeded after the only client cookie naturally expired")
			}
			mu.Lock()
			defer mu.Unlock()
			wantChats := 0
			if primedAttestation {
				wantChats = 1
			}
			if len(chats) != wantChats {
				t.Fatalf("chat requests = %q, want %d total with no post-expiry emission", chats, wantChats)
			}
			memory := client.currentSession()
			if memory.Client != "" || memory.Access != "" || memory.Expires != 0 || client.attestation != "" {
				t.Fatalf("expiry left cached credentials: memory=%+v attestation=%q revision=%d", memory, client.attestation, client.credentialRev)
			}
			if _, err := LoadSession(client.SessionPath); err == nil || !strings.Contains(err.Error(), "session is incomplete") {
				t.Fatalf("expired session on disk error = %v, want incomplete-session rejection", err)
			}
			data, readErr := os.ReadFile(jarPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			var storedJar LoginCookieJar
			if err := json.Unmarshal(data, &storedJar); err != nil {
				t.Fatal(err)
			}
			if len(storedJar.Cookies) != 0 {
				t.Fatalf("expired cookie remains on disk: %+v", storedJar.Cookies)
			}
		})
	}
}

func TestReview5DirectHelpersRejectNaturalExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	newClient := func() *VeniceClient {
		client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
		client.Now = func() time.Time { return now.Add(2 * time.Minute) }
		client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: "cached-jwt", Expires: now.Add(time.Hour).UnixMilli()}
		client.loaded = true
		client.loginJarLoaded = true
		client.loginJarPath = client.SessionPath + ".cookies.json"
		client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{
			Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true,
			ExpiresAt: now.Add(time.Minute).UnixMilli(),
		}}}
		client.writeLoginJar = func(string, any) error { return nil }
		client.saveSession = func(string, Session) error { return nil }
		return client
	}
	t.Run("cached mint", func(t *testing.T) {
		client := newClient()
		token, err := client.mintToken(context.Background(), false)
		if err == nil || token != "" {
			t.Fatalf("expired cached mint = %q, %v", token, err)
		}
	})
	t.Run("cached attestation", func(t *testing.T) {
		client := newClient()
		client.attestation = "cached-attestation"
		client.attExpires = now.Add(time.Hour)
		token, err := client.attestationToken(context.Background(), client.session)
		if err == nil || token != "" {
			t.Fatalf("expired cached attestation = %q, %v", token, err)
		}
	})
}

func TestReview5TokenFlightRejectsRotationWhileWaiting(t *testing.T) {
	jwtA := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.session = initial
	client.loaded = true
	flight := &tokenCall{done: make(chan struct{}), value: jwtA}
	client.tokenFlight = flight
	waiterCtx := newCoverageObservedContext(context.Background())
	waiterDone := make(chan error, 1)
	go func() {
		token, err := client.mintToken(waiterCtx, false)
		if err == nil && token == jwtA {
			err = errors.New("stale flight token returned")
		}
		waiterDone <- err
	}()
	<-waiterCtx.observed // deterministic proof that the waiter reached Done().
	client.mu.Lock()
	client.credentialRev = 1
	client.session.Client = "cookie-B"
	close(flight.done)
	client.tokenFlight = nil
	client.mu.Unlock()
	if err := <-waiterDone; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("waiter error = %v, want credential rotation", err)
	}
}

func TestReview5TokenFlightExpiryWhileWaiting(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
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
	client.writeLoginJar = func(string, any) error { return nil }
	client.saveSession = func(string, Session) error { return nil }
	flight := &tokenCall{done: make(chan struct{}), value: jwt, revision: 0}
	client.tokenFlight = flight
	ctx := newCoverageObservedContext(context.Background())
	done := make(chan error, 1)
	go func() {
		token, err := client.mintToken(ctx, false)
		if err == nil && token == jwt {
			err = errors.New("expired flight token returned")
		}
		done <- err
	}()
	<-ctx.observed
	current = now.Add(2 * time.Minute)
	close(flight.done)
	client.mu.Lock()
	client.tokenFlight = nil
	client.mu.Unlock()
	if err := <-done; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("expiry waiter error = %v, want credential rotation", err)
	}
	if client.currentSession().Client != "" || client.currentSession().Access != "" || client.attestation != "" {
		t.Fatalf("expiry waiter retained credentials: %+v attestation=%q", client.currentSession(), client.attestation)
	}
}

func TestReview5AttestationFlightExpiryWhileWaiting(t *testing.T) {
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
	client.writeLoginJar = func(string, any) error { return nil }
	client.saveSession = func(string, Session) error { return nil }
	flight := &tokenCall{done: make(chan struct{}), value: "attestation-A", revision: 0}
	client.attFlight = flight
	ctx := newCoverageObservedContext(context.Background())
	done := make(chan error, 1)
	go func() {
		token, err := client.attestationTokenSnapshot(ctx, credentialSnapshot{})
		if err == nil && token == "attestation-A" {
			err = errors.New("expired attestation flight token returned")
		}
		done <- err
	}()
	<-ctx.observed
	current = now.Add(2 * time.Minute)
	close(flight.done)
	client.mu.Lock()
	client.attFlight = nil
	client.mu.Unlock()
	if err := <-done; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("attestation expiry waiter error = %v, want credential rotation", err)
	}
	if client.currentSession().Client != "" || client.attestation != "" {
		t.Fatalf("attestation expiry waiter retained credentials: %+v attestation=%q", client.currentSession(), client.attestation)
	}
}

func TestReview5RotationAfterMintResponseBeforePersist(t *testing.T) {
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
	client.Now = func() time.Time { return now }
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
		token, err := client.mintToken(context.Background(), true)
		if err == nil && token == jwtA {
			err = errors.New("stale post-response token returned")
		}
		done <- err
	}()
	<-responseRead
	client.mu.Lock()
	client.credentialRev++
	client.session.Client = "cookie-B"
	client.session.Access = ""
	client.session.Expires = 0
	client.mu.Unlock()
	close(allowPersist)
	if err := <-done; !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("post-response rotation error = %v, want credential rotation", err)
	}
	if got := client.currentSession(); got.Client != "cookie-B" || got.Access != "" || got.Access == jwtA || got.Access == jwtB {
		t.Fatalf("post-response rotation stored mixed credentials: %+v", got)
	}
}

func TestReview5MintOnlyPathAmbiguityFailsBeforeEmission(t *testing.T) {
	jwtRoot := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	jwtNarrow := coverageJWT("user-A", time.Now().Add(2*time.Hour).Unix())
	initial := Session{Client: "root", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	var requests atomic.Int32
	client, _, _ := review5Client(t, initial, []LoginCookie{
		{Name: "__client", Value: "root", Domain: "LOOPBACK", Path: "/", HostOnly: true},
		{Name: "__client", Value: "narrow", Domain: "LOOPBACK", Path: "/v1/client/sessions", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			jwt := jwtRoot
			if strings.Contains(r.Header.Get("Cookie"), "narrow") {
				jwt = jwtNarrow
			}
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{}`)
		case "/api/inference/chat/agents/ad-hoc":
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err == nil || !errors.Is(err, errAmbiguousCredentialPaths) {
		t.Fatalf("Chat error = %v, want ambiguous mint-path rejection", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("requests emitted for mint-only ambiguity = %d, want 0", requests.Load())
	}
}

func TestReview5OtherSessionMintPathDoesNotAffectActualGeneration(t *testing.T) {
	jwt := coverageJWT("user-A", time.Now().Add(time.Hour).Unix())
	initial := Session{Client: "root", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	var requests atomic.Int32
	client, _, _ := review5Client(t, initial, []LoginCookie{
		{Name: "__client", Value: "root", Domain: "LOOPBACK", Path: "/", HostOnly: true},
		{Name: "ancillary", Value: "other", Domain: "LOOPBACK", Path: "/v1/client/sessions/session-B", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			if got := r.Header.Get("Cookie"); got != "__client=root" {
				t.Errorf("actual mint cookie = %q, want only root", got)
			}
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{}`)
		case "/api/inference/chat/agents/ad-hoc":
			if got := r.Header.Get("Cookie"); got != "__client=root" {
				t.Errorf("chat cookie = %q, want only root", got)
			}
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
	if requests.Load() != 3 {
		t.Fatalf("requests = %d, want mint/attestation/chat", requests.Load())
	}
}

func TestReview5CrossHostCredentialsRemainIsolated(t *testing.T) {
	initial := Session{Client: "clerk-cookie", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)
	serverURL, _ := url.Parse(server.URL)
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{
		{Name: "__client", Value: "clerk-cookie", Domain: "clerk.test", Path: "/", HostOnly: true},
		{Name: "__client", Value: "api-cookie", Domain: "api.test", Path: "/", HostOnly: true},
	}}
	data, _ := json.Marshal(jar)
	jarPath := path + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	transport := server.Client().Transport
	httpClient := &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.URL.Scheme = serverURL.Scheme
		clone.URL.Host = serverURL.Host
		return transport.RoundTrip(clone)
	})}
	client := NewVeniceClient(path, "https://clerk.test", "https://api.test", httpClient)
	if err := client.LoadLoginCookieJar(jarPath, "https://clerk.test", "https://api.test"); err != nil {
		t.Fatal(err)
	}
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("API-host client error = %v, want unsupported shape", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("API-host client emitted %d requests, want zero", requests.Load())
	}
}

func TestReview5ExpiryRecheckedAtEmissionBoundary(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{
		Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true,
		ExpiresAt: now.Add(time.Minute).UnixMilli(),
	}}}
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	jarPath := path + ".cookies.json"
	data, _ := json.Marshal(jar)
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	client := NewVeniceClient(path, "https://clerk.test", "https://clerk.test", &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})})
	client.session = initial
	client.loaded = true
	client.loginJar = jar
	client.loginJarLoaded = true
	client.loginJarPath = jarPath
	snapshot := credentialSnapshot{revision: 0, session: initial, jar: cloneLoginCookieJar(jar), jarLoaded: true}
	client.Now = func() time.Time { return now.Add(2 * time.Minute) }
	req, _ := http.NewRequest(http.MethodPost, "https://clerk.test/api/inference/chat/agents/ad-hoc", nil)
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("X-Venice-Client-Attestation", "attestation-A")
	resp, err := client.doSnapshot(req, snapshot)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("emission after expiry error = %v, want credential rotation", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("requests emitted after expiry = %d, want 0", requests.Load())
	}
}

func TestReview5OlderResponseCannotOverwriteNewerRotation(t *testing.T) {
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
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
	oldReady := make(chan struct{})
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/old", nil)
		client.mu.Lock()
		snapshot, err := client.credentialSnapshotLocked()
		client.mu.Unlock()
		if err == nil {
			close(oldReady)
			resp, requestErr := client.doSnapshot(req, snapshot)
			if resp != nil {
				resp.Body.Close()
			}
			err = requestErr
		}
		oldDone <- err
	}()
	<-oldReady
	<-oldStarted
	client.mu.Lock()
	newSnapshot, snapshotErr := client.credentialSnapshotLocked()
	client.mu.Unlock()
	if snapshotErr != nil {
		t.Fatal(snapshotErr)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/new", nil)
	resp, newErr := client.doSnapshot(req, newSnapshot)
	if resp != nil {
		resp.Body.Close()
	}
	if newErr != nil {
		t.Fatal(newErr)
	}
	close(releaseOld)
	oldErr := <-oldDone
	if !errors.Is(oldErr, errCredentialSnapshotRotated) {
		t.Fatalf("older response error = %v, want credential rotation", oldErr)
	}
	if got := client.currentSession().Client; got != "new" {
		t.Fatalf("older response overwrote newer credential: %q", got)
	}
}
