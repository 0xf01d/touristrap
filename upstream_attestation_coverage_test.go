package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type coverageObservedContext struct {
	context.Context
	done     chan struct{}
	observed chan struct{}
	once     sync.Once
}

func (c *coverageObservedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.done
}

func newCoverageObservedContext(ctx context.Context) *coverageObservedContext {
	return &coverageObservedContext{Context: ctx, done: make(chan struct{}), observed: make(chan struct{})}
}

func TestCoverageAttestationTokenCachesSuccessfulResponse(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.Method != http.MethodPost || req.URL.Path != "/api/app/user/client_attestation/mint" {
			t.Errorf("attestation request = %s %s", req.Method, req.URL.Path)
		}
		if got := req.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Error(err)
		}
		if string(body) != `{"env":{}}` {
			t.Errorf("attestation body = %q", body)
		}
		_, _ = io.WriteString(w, `{"token":"attestation-token"}`)
	}))
	defer server.Close()
	client := NewVeniceClient("", "http://clerk.test", server.URL, server.Client())
	client.Now = func() time.Time { return time.Unix(1_900_000_000, 0) }
	session := Session{Client: "client", UserAgent: "agent"}

	for i := 0; i < 2; i++ {
		token, err := client.attestationToken(context.Background(), session)
		if err != nil || token != "attestation-token" {
			t.Fatalf("attestationToken call %d = %q, %v", i+1, token, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("attestation requests = %d, want 1", calls.Load())
	}
	if !client.attExpires.Equal(time.Unix(1_900_000_300, 0)) {
		t.Fatalf("attestation expiry = %v", client.attExpires)
	}
}

func TestCoverageAttestationTokenUsesPrepopulatedUnexpiredCache(t *testing.T) {
	client := &VeniceClient{
		attestation: "cached-attestation",
		attExpires:  time.Unix(2_000_000_000, 0),
		Now:         func() time.Time { return time.Unix(1_999_999_999, 0) },
		HTTP: &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			t.Errorf("unexpected attestation request: %s", req.URL)
			return nil, errors.New("unexpected request")
		})},
	}
	token, err := client.attestationToken(context.Background(), Session{})
	if err != nil || token != "cached-attestation" {
		t.Fatalf("attestationToken = %q, %v", token, err)
	}
}

func TestCoverageAttestationTokenOptionalFailuresReturnEmpty(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "non-OK status", status: http.StatusForbidden, body: `denied`},
		{name: "malformed success JSON", status: http.StatusOK, body: `{`},
		{name: "empty token", status: http.StatusOK, body: `{"token":""}`},
		{name: "missing token", status: http.StatusOK, body: `{}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			client := NewVeniceClient("", "http://clerk.test", server.URL, server.Client())
			token, err := client.attestationToken(context.Background(), Session{Client: "client"})
			if err != nil || token != "" {
				t.Fatalf("attestationToken = %q, %v; want optional empty result", token, err)
			}
		})
	}
}

func TestCoverageAttestationTokenRequestAndTransportErrors(t *testing.T) {
	t.Run("malformed API URL", func(t *testing.T) {
		client := NewVeniceClient("", "http://clerk.test", "%", nil)
		if _, err := client.attestationToken(context.Background(), Session{}); err == nil {
			t.Fatal("malformed attestation URL unexpectedly succeeded")
		}
	})

	t.Run("transport", func(t *testing.T) {
		want := errors.New("attestation transport failure")
		httpClient := &http.Client{Transport: coverageRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, want
		})}
		client := NewVeniceClient("", "http://clerk.test", "http://api.test", httpClient)
		if _, err := client.attestationToken(context.Background(), Session{}); !errors.Is(err, want) {
			t.Fatalf("attestationToken error = %v, want %v", err, want)
		}
	})
}

func TestCoverageAttestationTokenSingleFlightSharesResult(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	httpClient := &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		close(entered)
		<-release
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"token":"shared-attestation"}`)),
			Request:    req,
		}, nil
	})}
	client := NewVeniceClient("", "http://clerk.test", "http://api.test", httpClient)

	leaderDone := make(chan error, 1)
	go func() {
		token, err := client.attestationToken(context.Background(), Session{})
		if err == nil && token != "shared-attestation" {
			err = errors.New("wrong leader token")
		}
		leaderDone <- err
	}()
	<-entered

	waiterCtx := newCoverageObservedContext(context.Background())
	waiterDone := make(chan error, 1)
	go func() {
		token, err := client.attestationToken(waiterCtx, Session{})
		if err == nil && token != "shared-attestation" {
			err = errors.New("wrong waiter token")
		}
		waiterDone <- err
	}()
	<-waiterCtx.observed
	close(release)
	if err := <-leaderDone; err != nil {
		t.Fatalf("leader: %v", err)
	}
	if err := <-waiterDone; err != nil {
		t.Fatalf("waiter: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("attestation requests = %d, want 1", calls.Load())
	}
}

func TestCoverageAttestationTokenSingleFlightSharesError(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	want := errors.New("shared attestation failure")
	httpClient := &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return nil, want
	})}
	client := NewVeniceClient("", "http://clerk.test", "http://api.test", httpClient)

	errs := make(chan error, 2)
	go func() {
		_, err := client.attestationToken(context.Background(), Session{})
		errs <- err
	}()
	<-entered
	waiterCtx := newCoverageObservedContext(context.Background())
	go func() {
		_, err := client.attestationToken(waiterCtx, Session{})
		errs <- err
	}()
	<-waiterCtx.observed
	close(release)
	for i := 0; i < 2; i++ {
		if err := <-errs; !errors.Is(err, want) {
			t.Fatalf("shared attestation error = %v, want %v", err, want)
		}
	}
}

func TestCoverageAttestationTokenFlightCancellation(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	httpClient := &http.Client{Transport: coverageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return nil, errors.New("late attestation failure")
	})}
	client := NewVeniceClient("", "http://clerk.test", "http://api.test", httpClient)

	leaderDone := make(chan error, 1)
	go func() {
		_, err := client.attestationToken(context.Background(), Session{})
		leaderDone <- err
	}()
	<-entered

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	waiterDone := make(chan error, 1)
	go func() {
		_, err := client.attestationToken(ctx, Session{})
		waiterDone <- err
	}()
	select {
	case err := <-waiterDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("attestation waiter did not observe cancellation")
	}
	close(release)
	if err := <-leaderDone; err == nil {
		t.Fatal("leader unexpectedly succeeded")
	}
}
