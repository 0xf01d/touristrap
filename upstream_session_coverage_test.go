package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type coverageRoundTripFunc func(*http.Request) (*http.Response, error)

func (f coverageRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func coverageSessionPath(t *testing.T, session Session) string {
	t.Helper()
	path := privateSessionPath(t)
	if err := SaveSession(path, session); err != nil {
		t.Fatalf("save session fixture: %v", err)
	}
	return path
}

func coverageLoadedClient(t *testing.T, session Session, clerkBase, apiBase string, httpClient *http.Client) *VeniceClient {
	t.Helper()
	client := NewVeniceClient(coverageSessionPath(t, session), clerkBase, apiBase, httpClient)
	client.session = session
	client.loaded = true
	return client
}

func coverageJWT(subject string, expires int64) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":%q,"exp":%d}`, subject, expires)))
	return header + "." + claims + ".signature"
}

func TestCoverageNewVeniceClientDefaultsAndNowFallback(t *testing.T) {
	client := NewVeniceClient("session.json", "https://clerk.example///", "https://api.example///", nil)
	if client.SessionPath != "session.json" {
		t.Fatalf("SessionPath = %q", client.SessionPath)
	}
	if client.ClerkBase != "https://clerk.example" || client.APIBase != "https://api.example" {
		t.Fatalf("base URLs were not trimmed: ClerkBase=%q APIBase=%q", client.ClerkBase, client.APIBase)
	}
	if client.HTTP == nil || client.HTTP.Timeout != 15*time.Minute {
		t.Fatalf("default HTTP client = %#v", client.HTTP)
	}
	if client.Now == nil {
		t.Fatal("default Now function is nil")
	}

	customHTTP := &http.Client{Timeout: time.Second}
	custom := NewVeniceClient("", "", "", customHTTP)
	if custom.HTTP != customHTTP {
		t.Fatal("constructor replaced the supplied HTTP client")
	}

	fallback := &VeniceClient{}
	before := time.Now()
	got := fallback.now()
	after := time.Now()
	if got.Before(before) || got.After(after) {
		t.Fatalf("nil Now fallback returned %v, want a time in [%v, %v]", got, before, after)
	}
	fixed := time.Unix(1_800_000_000, 123)
	fallback.Now = func() time.Time { return fixed }
	if got := fallback.now(); !got.Equal(fixed) {
		t.Fatalf("configured Now returned %v, want %v", got, fixed)
	}
}

func TestCoverageLoadSessionErrorThenSuccessfulCache(t *testing.T) {
	path := privateSessionPath(t)
	client := NewVeniceClient(path, "", "", nil)
	if _, err := client.loadSession(); err == nil {
		t.Fatal("missing session file unexpectedly loaded")
	}

	want := Session{Client: "client", UserAgent: "coverage-agent", SessionID: "session-id"}
	if err := SaveSession(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := client.loadSession()
	if err != nil {
		t.Fatalf("load after creating session: %v", err)
	}
	if got != want {
		t.Fatalf("loaded session = %#v, want %#v", got, want)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	cached, err := client.loadSession()
	if err != nil {
		t.Fatalf("cached load depended on the file still existing: %v", err)
	}
	if cached != want {
		t.Fatalf("cached session = %#v, want %#v", cached, want)
	}
}

func TestCoverageSessionCookieVariants(t *testing.T) {
	tests := []struct {
		name    string
		session Session
		want    string
	}{
		{name: "empty", session: Session{}, want: ""},
		{name: "client only", session: Session{Client: "client"}, want: "__client=client"},
		{name: "wallet only", session: Session{VeniceAuth: "wallet"}, want: "__venice-auth.session-token=wallet"},
		{name: "both", session: Session{Client: "client", VeniceAuth: "wallet"}, want: "__client=client; __venice-auth.session-token=wallet"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := sessionCookie(test.session); got != test.want {
				t.Fatalf("sessionCookie() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestCoverageDoSetsHeadersAndPersistsRotatedCookies(t *testing.T) {
	initial := Session{Client: "old-client", VeniceAuth: "old-auth", UserAgent: "coverage-agent"}
	path := coverageSessionPath(t, initial)
	mux := http.NewServeMux()
	mux.HandleFunc("/rotate", func(w http.ResponseWriter, req *http.Request) {
		if got := req.Header.Get("User-Agent"); got != initial.UserAgent {
			t.Errorf("User-Agent = %q", got)
		}
		if got := req.Header.Get("Origin"); got != "https://venice.ai" {
			t.Errorf("Origin = %q", got)
		}
		if got := req.Header.Get("Referer"); got != "https://venice.ai/" {
			t.Errorf("Referer = %q", got)
		}
		wantCookie := "__client=old-client; __venice-auth.session-token=old-auth"
		if got := req.Header.Get("Cookie"); got != wantCookie {
			t.Errorf("Cookie = %q, want %q", got, wantCookie)
		}
		w.Header().Add("Set-Cookie", "unrelated=ignored; Path=/")
		w.Header().Add("Set-Cookie", "__client=new-client; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "__venice-auth.session-token=new-auth; Path=/")
		_, _ = io.WriteString(w, "rotated")
	})
	mux.HandleFunc("/unchanged", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Add("Set-Cookie", "__client=new-client; Path=/")
		w.Header().Add("Set-Cookie", "__venice-auth.session-token=; Max-Age=0")
		w.WriteHeader(http.StatusNoContent)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	session, err := client.loadSession()
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, server.URL+"/rotate", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.do(req, session)
	if err != nil {
		t.Fatalf("do rotate: %v", err)
	}
	resp.Body.Close()
	if client.session.Client != "new-client" || client.session.VeniceAuth != "new-auth" {
		t.Fatalf("rotated in-memory session = %#v", client.session)
	}
	stored, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Client != "new-client" || stored.VeniceAuth != "new-auth" {
		t.Fatalf("rotated cookies were not persisted: %#v", stored)
	}

	req, err = http.NewRequest(http.MethodGet, server.URL+"/unchanged", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.do(req, client.session)
	if err != nil {
		t.Fatalf("do unchanged: %v", err)
	}
	resp.Body.Close()
	if client.session.Client != "new-client" || client.session.VeniceAuth != "new-auth" {
		t.Fatalf("empty or unchanged cookies overwrote session: %#v", client.session)
	}
}

func TestCoverageDoReturnsTransportError(t *testing.T) {
	want := errors.New("fake dial failure")
	httpClient := &http.Client{Transport: coverageRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, want
	})}
	client := NewVeniceClient("", "http://clerk.test", "http://api.test", httpClient)
	req, err := http.NewRequest(http.MethodGet, "http://api.test/resource", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.do(req, Session{UserAgent: "agent"}); !errors.Is(err, want) {
		t.Fatalf("do error = %v, want %v", err, want)
	}
}

func TestCoverageEnsureIdentityRejectsWalletOnlySession(t *testing.T) {
	client := &VeniceClient{}
	session := Session{VeniceAuth: "wallet"}
	err := client.ensureIdentity(context.Background(), &session)
	if err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("ensureIdentity error = %v", err)
	}
}

func TestCoverageEnsureIdentityRequestAndTransportErrors(t *testing.T) {
	t.Run("malformed Clerk URL", func(t *testing.T) {
		client := NewVeniceClient("", "%", "", nil)
		session := Session{Client: "client"}
		if err := client.ensureIdentity(context.Background(), &session); err == nil {
			t.Fatal("malformed Clerk URL unexpectedly succeeded")
		}
	})

	t.Run("transport", func(t *testing.T) {
		want := errors.New("identity transport failure")
		httpClient := &http.Client{Transport: coverageRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, want
		})}
		client := NewVeniceClient("", "http://clerk.test", "", httpClient)
		session := Session{Client: "client"}
		if err := client.ensureIdentity(context.Background(), &session); !errors.Is(err, want) {
			t.Fatalf("ensureIdentity error = %v, want %v", err, want)
		}
	})
}

func TestCoverageEnsureIdentityResponseErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "rejected status", status: http.StatusForbidden, body: `denied`, want: "HTTP 403"},
		{name: "malformed JSON", status: http.StatusOK, body: `{`, want: "unexpected EOF"},
		{name: "no active session", status: http.StatusOK, body: `{"response":{"sessions":[{"id":"inactive","status":"inactive","user":{"id":"user"}}]}}`, want: "no active Venice session"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			client := NewVeniceClient("", server.URL, "", server.Client())
			session := Session{Client: "client", UserAgent: "agent"}
			err := client.ensureIdentity(context.Background(), &session)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ensureIdentity error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestCoverageEnsureIdentitySelectsActiveSession(t *testing.T) {
	const response = `{
		"response":{"sessions":[
			{"id":"inactive-match","status":"inactive","user":{"id":"user-id"}},
			{"id":"first-active","status":"active","user":{"id":"other-user"}}
		]},
		"client":{"sessions":[
			{"id":"matching-active","status":"active","user":{"id":"user-id"}},
			{"id":"later-active","status":"active","user":{"id":"later-user"}}
		]}
	}`
	tests := []struct {
		name       string
		uid        string
		wantID     string
		wantUserID string
		wantErr    string
	}{
		{name: "matching UID wins", uid: "user-id", wantID: "matching-active", wantUserID: "user-id"},
		{name: "empty UID keeps first active", wantID: "first-active", wantUserID: "other-user"},
		{name: "unknown UID fails closed", uid: "missing-user", wantErr: "signed-in account changed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path != "/v1/client" {
					t.Errorf("identity path = %q", req.URL.Path)
				}
				if req.URL.Query().Get("__clerk_api_version") != "2026-05-12" {
					t.Errorf("Clerk version query = %q", req.URL.RawQuery)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, response)
			}))
			defer server.Close()
			client := NewVeniceClient("", server.URL, "", server.Client())
			session := Session{Client: "client", UserAgent: "agent", UID: test.uid}
			err := client.ensureIdentity(context.Background(), &session)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("ensureIdentity error = %v, want %q", err, test.wantErr)
				}
				if session.UID != test.uid || session.SessionID != "" {
					t.Fatalf("failed identity mutated session: %+v", session)
				}
				return
			}
			if err != nil {
				t.Fatalf("ensureIdentity: %v", err)
			}
			if session.SessionID != test.wantID || session.UID != test.wantUserID {
				t.Fatalf("selected session = %q/%q, want %q/%q", session.SessionID, session.UID, test.wantID, test.wantUserID)
			}
		})
	}
}

func TestCoverageJWTClaimsValidation(t *testing.T) {
	tooLargePayload := base64.RawURLEncoding.EncodeToString(make([]byte, (1<<20)+1))
	tests := []struct {
		name  string
		token string
		want  string
	}{
		{name: "wrong segment count", token: "not-a-jwt", want: "malformed JWT"},
		{name: "invalid payload encoding", token: "e30.%%%.signature", want: "illegal base64 data"},
		{name: "oversized payload", token: "e30." + tooLargePayload + ".signature", want: "JWT claims too large"},
		{name: "invalid claims JSON", token: "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{`)) + ".signature", want: "unexpected end of JSON input"},
		{name: "missing expiry", token: "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user"}`)) + ".signature", want: "JWT has no expiry"},
		{name: "negative expiry", token: coverageJWT("user", -1), want: "JWT has no expiry"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := jwtClaims(test.token); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("jwtClaims error = %v, want substring %q", err, test.want)
			}
		})
	}

	claims, err := jwtClaims(coverageJWT("user-id", 1_800_000_000))
	if err != nil {
		t.Fatalf("valid JWT rejected: %v", err)
	}
	if claims.Subject != "user-id" || claims.Expires != 1_800_000_000 {
		t.Fatalf("claims = %#v", claims)
	}
}

func TestCoverageChatRejectsUnmarshalableRequestBeforeLoadingSession(t *testing.T) {
	client := &VeniceClient{}
	_, err := client.Chat(context.Background(), UpstreamRequest{Tools: []any{func() {}}})
	if err == nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("Chat marshal error = %v", err)
	}
}
