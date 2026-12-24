package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func coverageTokenSession() Session {
	return Session{
		Client:    "client",
		UserAgent: "coverage-agent",
		SessionID: "session/id",
		UID:       "user-id",
	}
}

func TestCoverageMintTokenLoadErrorAndWalletBypass(t *testing.T) {
	t.Run("load error", func(t *testing.T) {
		client := NewVeniceClient(t.TempDir()+"/missing.json", "http://clerk.test", "http://api.test", nil)
		if _, err := client.mintToken(context.Background(), false); err == nil {
			t.Fatal("missing session unexpectedly minted a token")
		}
	})

	t.Run("wallet-only session needs no Clerk token", func(t *testing.T) {
		client := coverageLoadedClient(t, Session{VeniceAuth: "wallet", UserAgent: "agent"}, "http://clerk.test", "http://api.test", nil)
		token, err := client.mintToken(context.Background(), true)
		if err != nil || token != "" {
			t.Fatalf("mintToken = %q, %v; want empty token and nil error", token, err)
		}
	})
}

func TestCoverageMintTokenUsesUnexpiredCache(t *testing.T) {
	session := coverageTokenSession()
	session.Access = "cached-token"
	session.Expires = time.Unix(2_000_000_000, 0).UnixMilli()
	httpClient := &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected upstream request with cached token: %s", req.URL)
		return nil, errors.New("unexpected request")
	})}
	client := coverageLoadedClient(t, session, "http://clerk.test", "http://api.test", httpClient)
	client.Now = func() time.Time { return time.Unix(1_999_999_000, 0) }

	token, err := client.mintToken(context.Background(), false)
	if err != nil || token != session.Access {
		t.Fatalf("mintToken = %q, %v; want cached token", token, err)
	}
}

func TestCoverageMintTokenSingleFlightSharesResult(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var mints atomic.Int32
	httpClient := &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		mints.Add(1)
		close(entered)
		<-release
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"jwt":"` + coverageJWT("user-id", 2_000_000_000) + `"}`)),
			Request:    req,
		}, nil
	})}
	client := coverageLoadedClient(t, coverageTokenSession(), "http://clerk.test", "http://api.test", httpClient)
	client.Now = func() time.Time { return time.Unix(1_900_000_000, 0) }

	const waiters = 4
	results := make(chan error, waiters+1)
	go func() {
		token, err := client.mintToken(context.Background(), false)
		if err == nil && token == "" {
			err = errors.New("empty token")
		}
		results <- err
	}()
	<-entered
	observed := make([]*coverageObservedContext, 0, waiters-1)
	for i := 1; i < waiters; i++ {
		ctx := newCoverageObservedContext(context.Background())
		observed = append(observed, ctx)
		go func() {
			token, err := client.mintToken(ctx, false)
			if err == nil && token == "" {
				err = errors.New("empty token")
			}
			results <- err
		}()
	}
	for _, ctx := range observed {
		<-ctx.observed
	}
	close(release)
	for i := 0; i < waiters; i++ {
		if err := <-results; err != nil {
			t.Fatalf("shared mint: %v", err)
		}
	}
	if got := mints.Load(); got != 1 {
		t.Fatalf("mint requests = %d, want 1", got)
	}
}

func TestCoverageMintTokenFlightCancellation(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	httpClient := &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("late failure")),
			Request:    req,
		}, nil
	})}
	client := coverageLoadedClient(t, coverageTokenSession(), "http://clerk.test", "http://api.test", httpClient)

	leaderDone := make(chan error, 1)
	go func() {
		_, err := client.mintToken(context.Background(), false)
		leaderDone <- err
	}()
	<-entered

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	waiterDone := make(chan error, 1)
	go func() {
		_, err := client.mintToken(ctx, false)
		waiterDone <- err
	}()
	select {
	case err := <-waiterDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not observe context cancellation")
	}
	close(release)
	if err := <-leaderDone; err == nil {
		t.Fatal("leader unexpectedly succeeded")
	}
}

func TestCoverageMintTokenSingleFlightSharesError(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	httpClient := &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return &http.Response{
			StatusCode: http.StatusBadGateway,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("bad gateway")),
			Request:    req,
		}, nil
	})}
	client := coverageLoadedClient(t, coverageTokenSession(), "http://clerk.test", "http://api.test", httpClient)

	errs := make(chan error, 2)
	go func() {
		_, err := client.mintToken(context.Background(), false)
		errs <- err
	}()
	<-entered
	waiterCtx := newCoverageObservedContext(context.Background())
	go func() {
		_, err := client.mintToken(waiterCtx, false)
		errs <- err
	}()
	<-waiterCtx.observed
	close(release)
	for i := 0; i < 2; i++ {
		if err := <-errs; err == nil || !strings.Contains(err.Error(), "HTTP 502") {
			t.Fatalf("shared flight error = %v", err)
		}
	}
}

func TestCoverageMintTokenIdentityErrors(t *testing.T) {
	t.Run("initial identity lookup", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			http.Error(w, "identity unavailable", http.StatusServiceUnavailable)
		}))
		defer server.Close()
		session := coverageTokenSession()
		session.SessionID = ""
		client := coverageLoadedClient(t, session, server.URL, server.URL, server.Client())
		if _, err := client.mintToken(context.Background(), false); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
			t.Fatalf("mintToken identity error = %v", err)
		}
	})

	t.Run("identity refresh after unauthorized mint", func(t *testing.T) {
		var identityCalls atomic.Int32
		mux := http.NewServeMux()
		mux.HandleFunc("/v1/client", func(w http.ResponseWriter, req *http.Request) {
			identityCalls.Add(1)
			http.Error(w, "identity refresh failed", http.StatusForbidden)
		})
		mux.HandleFunc("/v1/client/sessions/", func(w http.ResponseWriter, req *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		})
		server := httptest.NewServer(mux)
		defer server.Close()
		client := coverageLoadedClient(t, coverageTokenSession(), server.URL, server.URL, server.Client())
		if _, err := client.mintToken(context.Background(), false); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("mintToken refresh identity error = %v", err)
		}
		if identityCalls.Load() != 1 {
			t.Fatalf("identity calls = %d", identityCalls.Load())
		}
	})
}

func TestCoverageMintTokenTransportAndStatusErrors(t *testing.T) {
	t.Run("transport", func(t *testing.T) {
		want := errors.New("mint transport failure")
		httpClient := &http.Client{Transport: coverageRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, want
		})}
		client := coverageLoadedClient(t, coverageTokenSession(), "http://clerk.test", "http://api.test", httpClient)
		if _, err := client.mintToken(context.Background(), false); !errors.Is(err, want) {
			t.Fatalf("mintToken error = %v, want %v", err, want)
		}
	})

	t.Run("non-OK status", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			http.Error(w, "no token", http.StatusTooManyRequests)
		}))
		defer server.Close()
		client := coverageLoadedClient(t, coverageTokenSession(), server.URL, server.URL, server.Client())
		if _, err := client.mintToken(context.Background(), false); err == nil || !strings.Contains(err.Error(), "HTTP 429") {
			t.Fatalf("mintToken status error = %v", err)
		}
	})
}

func TestCoverageMintTokenRetriesUnauthorizedWithRefreshedIdentity(t *testing.T) {
	var identityCalls, mintCalls atomic.Int32
	jwt := coverageJWT("user-id", 2_000_000_000)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client", func(w http.ResponseWriter, req *http.Request) {
		identityCalls.Add(1)
		_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"new-session","status":"active","user":{"id":"user-id"}}]}}`)
	})
	mux.HandleFunc("/v1/client/sessions/", func(w http.ResponseWriter, req *http.Request) {
		call := mintCalls.Add(1)
		if call == 1 {
			if req.URL.EscapedPath() != "/v1/client/sessions/session%2Fid/tokens" {
				t.Errorf("first mint escaped path = %q", req.URL.EscapedPath())
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if req.URL.Path != "/v1/client/sessions/new-session/tokens" {
			t.Errorf("retry mint path = %q", req.URL.Path)
		}
		if got := req.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
			t.Errorf("mint Content-Type = %q", got)
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Error(err)
		}
		if string(body) != "organization_id=&tab_state=focused&force_origin=true" {
			t.Errorf("mint body = %q", body)
		}
		_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	path := coverageSessionPath(t, coverageTokenSession())
	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	client.Now = func() time.Time { return time.Unix(1_900_000_000, 0) }

	token, err := client.mintToken(context.Background(), false)
	if err != nil || token != jwt {
		t.Fatalf("mintToken = %q, %v", token, err)
	}
	if identityCalls.Load() != 1 || mintCalls.Load() != 2 {
		t.Fatalf("identity calls=%d mint calls=%d, want 1 and 2", identityCalls.Load(), mintCalls.Load())
	}
	if client.session.SessionID != "new-session" || client.session.UID != "user-id" {
		t.Fatalf("refreshed identity not stored: %#v", client.session)
	}
	stored, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Access != jwt || stored.Expires != 2_000_000_000_000 {
		t.Fatalf("minted token not persisted correctly: %#v", stored)
	}
}

func TestCoverageMintTokenRejectsNilContext(t *testing.T) {
	client := coverageLoadedClient(t, coverageTokenSession(), "http://clerk.test", "http://api.test", nil)
	if _, err := client.mintTokenUncached(nil, false); err == nil || !strings.Contains(err.Error(), "nil Context") {
		t.Fatalf("mintTokenUncached nil-context error = %v", err)
	}
}

func TestCoverageMintTokenStoresInitialIdentity(t *testing.T) {
	jwt := coverageJWT("discovered-user", 2_000_000_000)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client", func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"discovered-session","status":"active","user":{"id":"discovered-user"}}]}}`)
	})
	mux.HandleFunc("/v1/client/sessions/discovered-session/tokens", func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	path := coverageSessionPath(t, Session{Client: "client", UserAgent: "agent", UID: "discovered-user"})
	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	client.session = Session{Client: "client", UserAgent: "agent", UID: "discovered-user"}
	client.loaded = true

	token, err := client.mintToken(context.Background(), false)
	if err != nil || token != jwt {
		t.Fatalf("mintToken = %q, %v", token, err)
	}
	if client.session.SessionID != "discovered-session" || client.session.UID != "discovered-user" {
		t.Fatalf("initial identity not stored: %#v", client.session)
	}
	stored, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if stored.SessionID != "discovered-session" || stored.UID != "discovered-user" || stored.Access != jwt {
		t.Fatalf("initial identity and token not persisted: %#v", stored)
	}
}

func TestCoverageMintTokenReturnsStatusErrorOnSecondUnauthorized(t *testing.T) {
	var identityCalls, mintCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client", func(w http.ResponseWriter, req *http.Request) {
		identityCalls.Add(1)
		_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"refreshed-session","status":"active","user":{"id":"user-id"}}]}}`)
	})
	mux.HandleFunc("/v1/client/sessions/", func(w http.ResponseWriter, req *http.Request) {
		mintCalls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := coverageLoadedClient(t, coverageTokenSession(), server.URL, server.URL, server.Client())
	_, err := client.mintToken(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "token mint failed: HTTP 401") {
		t.Fatalf("mintToken repeated-401 error = %v", err)
	}
	if identityCalls.Load() != 1 || mintCalls.Load() != 2 {
		t.Fatalf("identity calls=%d mint calls=%d, want 1 and 2", identityCalls.Load(), mintCalls.Load())
	}
}

func TestCoverageMintTokenRejectsInvalidJWTResponses(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "malformed JSON", body: `{`, want: "no JWT"},
		{name: "empty JWT", body: `{"jwt":""}`, want: "no JWT"},
		{name: "malformed JWT", body: `{"jwt":"not-a-jwt"}`, want: "malformed JWT"},
		{name: "account mismatch", body: `{"jwt":"` + coverageJWT("different-user", 2_000_000_000) + `"}`, want: "signed-in account changed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			client := coverageLoadedClient(t, coverageTokenSession(), server.URL, server.URL, server.Client())
			if _, err := client.mintToken(context.Background(), false); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("mintToken error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestCoverageMintTokenDiscoversUIDWhenStoredUIDIsEmpty(t *testing.T) {
	jwt := coverageJWT("new-user", 2_000_000_000)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/v1/client":
			_, _ = io.WriteString(w, `{"response":{"sessions":[{"id":"session/id","status":"active","user":{"id":"new-user"}}]}}`)
		case "/v1/client/sessions/session/id/tokens":
			if req.URL.EscapedPath() != "/v1/client/sessions/session%2Fid/tokens" {
				t.Errorf("mint escaped path = %q", req.URL.EscapedPath())
			}
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()
	session := coverageTokenSession()
	session.UID = ""
	client := coverageLoadedClient(t, session, server.URL, server.URL, server.Client())
	token, err := client.mintToken(context.Background(), false)
	if err != nil || token != jwt {
		t.Fatalf("mintToken = %q, %v", token, err)
	}
}

func TestCoverageMintTokenReturnsSessionPersistenceError(t *testing.T) {
	jwt := coverageJWT("user-id", 2_000_000_000)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
	}))
	defer server.Close()
	// A regular file at the parent path makes SaveSession's MkdirAll fail.
	parent := t.TempDir() + "/not-a-directory"
	if err := os.WriteFile(parent, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	session := coverageTokenSession()
	client := NewVeniceClient(parent+"/session.json", server.URL, server.URL, server.Client())
	client.session = session
	client.loaded = true
	token, err := client.mintToken(context.Background(), false)
	if token != "" {
		t.Fatalf("token = %q, want no usable JWT after persistence error", token)
	}
	if err == nil {
		t.Fatal("expected session persistence error")
	}
}
