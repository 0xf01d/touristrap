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

// ChatMu emission regressions use only synthetic loopback credentials. These
// assertions describe the desired boundary, not review5's current behavior.

func chatMuTestClient(t *testing.T, initial Session, cookies []LoginCookie, handler http.Handler) *VeniceClient {
	t.Helper()
	client, _, _ := review5Client(t, initial, cookies, handler)
	return client
}

func chatMuCrossHostClient(t *testing.T, initial Session, cookies []LoginCookie, handler http.Handler) *VeniceClient {
	t.Helper()
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	serverURL, _ := url.Parse(server.URL)
	data, err := json.Marshal(LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: cookies})
	if err != nil {
		t.Fatal(err)
	}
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
	return client
}

func TestChatMuRejectsUnsupportedShapesBeforeTransport(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "clerk-cookie", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	tests := []struct {
		name    string
		cookies []LoginCookie
	}{
		{name: "API host client", cookies: []LoginCookie{
			{Name: "__client", Value: "clerk-cookie", Domain: "clerk.test", Path: "/", HostOnly: true},
			{Name: "__client", Value: "api-cookie", Domain: "api.test", Path: "/", HostOnly: true},
		}},
		{name: "mixed Clerk and wallet", cookies: []LoginCookie{
			{Name: "__client", Value: "clerk-cookie", Domain: "clerk.test", Path: "/", HostOnly: true},
			{Name: "__venice-auth.session-token", Value: "wallet", Domain: "api.test", Path: "/", HostOnly: true},
		}},
		{name: "non-root Clerk client", cookies: []LoginCookie{
			{Name: "__client", Value: "clerk-cookie", Domain: "clerk.test", Path: "/v1", HostOnly: true},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			client := chatMuCrossHostClient(t, initial, test.cookies, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				_, _ = io.WriteString(w, "ok")
			}))
			client.Now = func() time.Time { return now }
			body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
			if body != nil {
				body.Close()
			}
			if err == nil {
				t.Fatal("Chat accepted an unsupported credential shape")
			}
			if requests.Load() != 0 {
				t.Fatalf("transport requests = %d, want zero before rejection", requests.Load())
			}
		})
	}
}

func TestChatMuSplitHostClerkAndWalletControls(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	t.Run("split-host Clerk with API ancillary and no API credential", func(t *testing.T) {
		initial := Session{Client: "clerk-cookie", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
		var mintCookie, chatCookie, chatAuth string
		client := chatMuCrossHostClient(t, initial, []LoginCookie{
			{Name: "__client", Value: "clerk-cookie", Domain: "clerk.test", Path: "/", HostOnly: true},
			{Name: "ancillary", Value: "api-only", Domain: "api.test", Path: "/", HostOnly: true},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/client/sessions/session-A/tokens":
				mintCookie = r.Header.Get("Cookie")
				_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
			case "/api/app/user/client_attestation/mint":
				_, _ = io.WriteString(w, `{}`)
			case "/api/inference/chat/agents/ad-hoc":
				chatCookie, chatAuth = r.Header.Get("Cookie"), r.Header.Get("Authorization")
				_, _ = io.WriteString(w, "ok")
			default:
				http.NotFound(w, r)
			}
		}))
		client.Now = func() time.Time { return now }
		body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if err != nil {
			t.Fatal(err)
		}
		body.Close()
		if mintCookie != "__client=clerk-cookie" || chatCookie != "ancillary=api-only" || chatAuth != "Bearer "+jwt {
			t.Fatalf("split-host tuple mint=%q chat=%q auth=%q", mintCookie, chatCookie, chatAuth)
		}
	})
	t.Run("wallet only", func(t *testing.T) {
		initial := Session{VeniceAuth: "wallet", UserAgent: "agent"}
		var mintCalls, chats atomic.Int32
		var chatCookie string
		client := chatMuCrossHostClient(t, initial, []LoginCookie{
			{Name: "__venice-auth.session-token", Value: "wallet", Domain: "api.test", Path: "/", HostOnly: true},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/client/sessions/session-A/tokens":
				mintCalls.Add(1)
				_, _ = io.WriteString(w, `{}`)
			case "/api/app/user/client_attestation/mint":
				_, _ = io.WriteString(w, `{}`)
			case "/api/inference/chat/agents/ad-hoc":
				chats.Add(1)
				chatCookie = r.Header.Get("Cookie")
				_, _ = io.WriteString(w, "ok")
			default:
				http.NotFound(w, r)
			}
		}))
		client.Now = func() time.Time { return now }
		body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if err != nil {
			t.Fatal(err)
		}
		body.Close()
		if mintCalls.Load() != 0 || chats.Load() != 1 || chatCookie != "__venice-auth.session-token=wallet" {
			t.Fatalf("wallet control mints=%d chats=%d cookie=%q", mintCalls.Load(), chats.Load(), chatCookie)
		}
	})
}

func TestChatMuRejectsStaleScalarWithoutReplacingCurrentSession(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	current := Session{Client: "cookie-new", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: "jwt-new", Expires: now.Add(time.Hour).UnixMilli()}
	stale := current
	stale.Client = "cookie-old"
	stale.Access = "jwt-old"
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session, client.loaded, client.credentialRev = current, true, 1
	var requests atomic.Int32
	client.HTTP = &http.Client{Transport: coverageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})}
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	resp, err := client.do(req, stale)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(err, errCredentialSnapshotRotated) || requests.Load() != 0 {
		t.Fatalf("stale scalar error=%v requests=%d, want rotation and zero", err, requests.Load())
	}
	if got := client.currentSession(); got != current {
		t.Fatalf("stale caller replaced current session: got=%+v want=%+v", got, current)
	}
}

func TestChatMuSingleNowFinalEmissionAndNaturalExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	t.Run("valid tuple uses one timestamp", func(t *testing.T) {
		var gotCookie, gotAuth, gotAttestation, gotTimestamp string
		client := chatMuTestClient(t, initial, []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/app/user/client_attestation/mint":
				_, _ = io.WriteString(w, `{"token":"attestation-A"}`)
			case "/api/inference/chat/agents/ad-hoc":
				gotCookie, gotAuth, gotAttestation, gotTimestamp = r.Header.Get("Cookie"), r.Header.Get("Authorization"), r.Header.Get("X-Venice-Client-Attestation"), r.Header.Get("X-Venice-Request-Timestamp-Ms")
				_, _ = io.WriteString(w, "ok")
			default:
				_, _ = io.WriteString(w, `{}`)
			}
		}))
		client.Now = func() time.Time { return now }
		body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if err != nil {
			t.Fatal(err)
		}
		body.Close()
		if gotCookie != "__client=cookie-A" || gotAuth != "Bearer "+jwt || gotAttestation != "attestation-A" || gotTimestamp != "1800000000000" {
			t.Fatalf("complete tuple Cookie=%q Auth=%q Attestation=%q Timestamp=%q", gotCookie, gotAuth, gotAttestation, gotTimestamp)
		}
	})
}

func TestChatMuFinalHTTPDoesNotHoldPreparationLock(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondEntered := make(chan struct{})
	var calls atomic.Int32
	client := chatMuTestClient(t, initial, []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/inference/chat/agents/ad-hoc" {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		if calls.Add(1) == 1 {
			close(firstEntered)
			<-releaseFirst
		} else {
			close(secondEntered)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	client.Now = func() time.Time { return now }
	done := make(chan error, 2)
	go func() {
		body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if body != nil {
			body.Close()
		}
		done <- err
	}()
	<-firstEntered
	go func() {
		body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if body != nil {
			body.Close()
		}
		done <- err
	}()
	select {
	case <-secondEntered:
	case <-time.After(2 * time.Second):
		close(releaseFirst)
		t.Fatal("second final HTTP request was serialized behind the first")
	}
	close(releaseFirst)
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestChatMuAncillaryMutationInvalidatesDerivedTuple(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwtA := coverageJWT("user-A", now.Add(time.Hour).Unix())
	jwtB := coverageJWT("user-A", now.Add(2*time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwtA, Expires: now.Add(time.Hour).UnixMilli()}
	var mints, attestations atomic.Int32
	var mu sync.Mutex
	var chats []string
	client := chatMuTestClient(t, initial, []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true},
		{Name: "ancillary", Value: "old", Domain: "LOOPBACK", Path: "/", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			mints.Add(1)
			jwt := jwtB
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			call := attestations.Add(1)
			token := "attestation-A"
			if call > 1 {
				token = "attestation-B"
			}
			_, _ = io.WriteString(w, `{"token":"`+token+`"}`)
		case "/rotate-ancillary":
			w.Header().Add("Set-Cookie", "ancillary=new; Path=/")
			_, _ = io.WriteString(w, "ok")
		case "/api/inference/chat/agents/ad-hoc":
			mu.Lock()
			chats = append(chats, r.Header.Get("Cookie")+"|"+r.Header.Get("Authorization")+"|"+r.Header.Get("X-Venice-Client-Attestation"))
			mu.Unlock()
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	client.Now = func() time.Time { return now }
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	u, _ := url.Parse(client.ClerkBase + "/rotate-ancillary")
	req, _ := http.NewRequest(http.MethodGet, u.String(), nil)
	resp, err := client.do(req, client.currentSession())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := client.currentSession().Access; got != "" {
		t.Fatalf("ancillary mutation retained derived JWT %q", got)
	}
	if client.attestation != "" {
		t.Fatalf("ancillary mutation retained attestation %q", client.attestation)
	}
	body, err = client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(chats) != 2 || !strings.Contains(chats[1], "ancillary=new") || !strings.Contains(chats[1], jwtB) || !strings.Contains(chats[1], "attestation-B") {
		t.Fatalf("ancillary rotation retained derived tuple: %q mints=%d attestations=%d", chats, mints.Load(), attestations.Load())
	}
}

func TestChatMuPersistedAccessRetentionRule(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	for _, test := range []struct {
		name       string
		scalar     string
		jarValue   string
		path       string
		wallet     bool
		expires    int64
		wantRetain bool
	}{
		{name: "exact supported match", scalar: "cookie-A", jarValue: "cookie-A", path: "/", expires: now.Add(time.Hour).UnixMilli(), wantRetain: true},
		{name: "scalar mismatch", scalar: "cookie-old", jarValue: "cookie-A", path: "/", expires: now.Add(time.Hour).UnixMilli(), wantRetain: false},
		{name: "non-root shape", scalar: "cookie-A", jarValue: "cookie-A", path: "/v1", expires: now.Add(time.Hour).UnixMilli(), wantRetain: false},
		{name: "expired derived token", scalar: "cookie-A", jarValue: "cookie-A", path: "/", expires: now.Add(time.Second).UnixMilli(), wantRetain: false},
		{name: "wallet exact match", jarValue: "wallet-A", path: "/", wallet: true, expires: now.Add(time.Hour).UnixMilli(), wantRetain: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := privateSessionDir(t)
			path := dir + "/session.json"
			initial := Session{Client: test.scalar, UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: test.expires}
			cookieName := "__client"
			if test.wallet {
				initial.Client = ""
				initial.VeniceAuth = test.jarValue
				cookieName = "__venice-auth.session-token"
			}
			if err := SaveSession(path, initial); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, `{}`)
			}))
			defer server.Close()
			u, _ := url.Parse(server.URL)
			client := NewVeniceClient(path, server.URL, server.URL, server.Client())
			client.Now = func() time.Time { return now }
			jar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{{Name: cookieName, Value: test.jarValue, Domain: u.Hostname(), Path: test.path, HostOnly: true}}}
			data, _ := jsonMarshalForChatMuTest(jar)
			jarPath := path + ".cookies.json"
			if err := osWriteFileForChatMuTest(jarPath, data); err != nil {
				t.Fatal(err)
			}
			if err := client.LoadLoginCookieJar(jarPath, server.URL); err != nil {
				t.Fatal(err)
			}
			loaded, err := client.loadSession()
			if err != nil {
				t.Fatal(err)
			}
			if (loaded.Access == jwt) != test.wantRetain {
				t.Fatalf("loaded Access retained=%v, want %v; session=%+v", loaded.Access == jwt, test.wantRetain, loaded)
			}
		})
	}
}

func TestChatMuConfigChangeInvalidatesDerivedTuple(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwtA := coverageJWT("user-A", now.Add(time.Hour).Unix())
	jwtB := coverageJWT("user-A", now.Add(2*time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	var mints, attestations atomic.Int32
	client := chatMuTestClient(t, initial, []LoginCookie{{Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			call := mints.Add(1)
			jwt := jwtA
			if call > 1 {
				jwt = jwtB
			}
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			call := attestations.Add(1)
			token := "attestation-A"
			if call > 1 {
				token = "attestation-B"
			}
			_, _ = io.WriteString(w, `{"token":"`+token+`"}`)
		case "/api/inference/chat/agents/ad-hoc":
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	client.Now = func() time.Time { return now }
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	if err := client.SetClerkQuery("__clerk_api_version=2026-05-13&_clerk_js_version=6.39.0"); err != nil {
		t.Fatal(err)
	}
	if client.currentSession().Access != "" || client.attestation != "" {
		t.Fatalf("config change retained derived state: session=%+v attestation=%q", client.currentSession(), client.attestation)
	}
	body, err = client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	if mints.Load() != 2 || attestations.Load() != 2 || client.currentSession().Access != jwtB {
		t.Fatalf("config change did not refresh tuple: mints=%d attestations=%d session=%+v access=%q want=%q jwtA=%q jwtB=%q rev=%d", mints.Load(), attestations.Load(), client.currentSession(), client.currentSession().Access, jwtB, jwtA, jwtB, client.credentialRev)
	}
}

// Small wrappers keep the fixture's imports explicit without changing production APIs.
func jsonMarshalForChatMuTest(v any) ([]byte, error) { return json.Marshal(v) }
func osWriteFileForChatMuTest(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}
