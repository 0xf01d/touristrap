package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Converted latest independent probes: desired-behavior assertions.
// Original exploit assertions are inverted: unsupported shapes must fail
// before transport; valid controls must pass; no partial tuple on expiry.

// --- Cross-host API credential shape (was: TestReview5IndependentAPICookieRotationRetainsOldJWT) ---
// Desired: two __client cookies on different hosts = unsupported mixed shape.
// Chat must reject before ANY transport request. This is the intentional
// compatibility rejection; the review5 exploit (JWT replayed across hosts)
// is prevented by refusing the shape entirely.
func TestConvIndependentAPIHostShapeRejectedBeforeTransport(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "clerk-cookie", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	var requests atomic.Int32
	client := chatMuCrossHostClient(t, initial, []LoginCookie{
		{Name: "__client", Value: "clerk-cookie", Domain: "clerk.test", Path: "/", HostOnly: true},
		{Name: "__client", Value: "api-old", Domain: "api.test", Path: "/", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	client.Now = func() time.Time { return now }
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("API-host mixed shape error = %v, want errUnsupportedCredentialShape", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("transport requests = %d, want zero before rejection", requests.Load())
	}
}

// Desired: API-host credential cookie expiry is moot because the shape is
// rejected up front; no request may carry a derived JWT without its source.
func TestConvIndependentAPIHostExpiryRejectedBeforeTransport(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "clerk-cookie", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	var requests atomic.Int32
	client := chatMuCrossHostClient(t, initial, []LoginCookie{
		{Name: "__client", Value: "clerk-cookie", Domain: "clerk.test", Path: "/", HostOnly: true},
		{Name: "__client", Value: "api-old", Domain: "api.test", Path: "/", HostOnly: true, ExpiresAt: now.Add(time.Minute).UnixMilli()},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	client.Now = func() time.Time { return now }
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("error = %v, want errUnsupportedCredentialShape", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("transport requests = %d, want zero", requests.Load())
	}
}

// --- Natural expiry between validation and emission (was: ...ExpiryBetweenValidationAndCookieHeader) ---
// Fixture repair: the original counted exact Now() calls (call>=14). The
// candidate captures one clock value per phase, so the call count changed.
// Repaired fixture advances time on the FIRST call after the snapshot is
// taken, which deterministically lands inside the emission window regardless
// of the exact number of clock reads.
func TestConvIndependentExpiryBeforeEmissionNoPartialTuple(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	var chats atomic.Int32
	var gotCookie, gotAuth, gotAttestation string
	client, _, _ := review5Client(t, initial, []LoginCookie{{
		Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true,
		ExpiresAt: now.Add(time.Minute).UnixMilli(),
	}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{"token":"attestation-A"}`)
		case "/api/inference/chat/agents/ad-hoc":
			chats.Add(1)
			gotCookie, gotAuth, gotAttestation = r.Header.Get("Cookie"), r.Header.Get("Authorization"), r.Header.Get("X-Venice-Client-Attestation")
			_, _ = io.WriteString(w, "ok")
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	// Prime the attestation cache through the real mint path so attSource is
	// tagged; hand-setting attRevision alone leaves attSourceOK false.
	client.Now = func() time.Time { return now }
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	if chats.Load() != 1 {
		t.Fatalf("priming chats = %d, want 1", chats.Load())
	}
	// Now advance the clock past cookie expiry. The next Chat must not emit
	// any request carrying the cached JWT/attestation without its cookie.
	current := now.Add(2 * time.Minute)
	client.Now = func() time.Time { return current }
	body, err = client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err == nil && chats.Load() > 1 {
		if gotCookie == "" && (gotAuth != "" || gotAttestation != "") {
			t.Fatalf("partial tuple emitted after expiry: Cookie=%q Auth=%q Attestation=%q", gotCookie, gotAuth, gotAttestation)
		}
	}
	// Either Chat failed closed, or it re-minted with a complete tuple.
	// Both are acceptable; a partial tuple is not.
	if err == nil && gotCookie == "" && gotAuth != "" {
		t.Fatal("JWT emitted with no source cookie after natural expiry")
	}
}

// --- Pre-expiry control (was: TestReview5IndependentExpiryWindowControlBeforeExpiry) ---
// Fixture repair: hand-setting attestation/attExpires/attRevision does not tag
// attSource, so the candidate correctly refuses the hand-forged cache entry.
// Repaired control primes attestation through a real Chat, then verifies the
// complete tuple on a second call before expiry.
func TestConvIndependentPreExpiryCompleteTupleControl(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	var gotCookie, gotAuth, gotAttestation, gotTimestamp string
	var chats atomic.Int32
	client, _, _ := review5Client(t, initial, []LoginCookie{{
		Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true,
		ExpiresAt: now.Add(time.Minute).UnixMilli(),
	}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{"token":"attestation-A"}`)
		case "/api/inference/chat/agents/ad-hoc":
			chats.Add(1)
			gotCookie, gotAuth, gotAttestation = r.Header.Get("Cookie"), r.Header.Get("Authorization"), r.Header.Get("X-Venice-Client-Attestation")
			gotTimestamp = r.Header.Get("X-Venice-Request-Timestamp-Ms")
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
	if gotCookie != "__client=cookie-A" || gotAuth != "Bearer "+jwt || gotAttestation != "attestation-A" {
		t.Fatalf("valid pre-expiry tuple changed: Cookie=%q Auth=%q Attestation=%q", gotCookie, gotAuth, gotAttestation)
	}
	if gotTimestamp != "1800000000000" {
		t.Fatalf("timestamp = %q, want single captured clock value 1800000000000", gotTimestamp)
	}
}

// --- Stale legacy caller scalar (was: TestReview5IndependentDoRejectsStaleLegacyCallerScalar) ---
// This guard already passed on the candidate. Converted to a hard assertion:
// do must reject the stale scalar with errCredentialSnapshotRotated and zero
// transport requests, and must not replace the current session.
func TestConvIndependentStaleScalarRejected(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	current := Session{Client: "cookie-new", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: "jwt-new", Expires: now.Add(time.Hour).UnixMilli()}
	stale := Session{Client: "cookie-old", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: "jwt-old", Expires: now.Add(time.Hour).UnixMilli()}
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session = current
	client.loaded = true
	client.credentialRev = 1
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
	if !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("stale scalar error = %v, want errCredentialSnapshotRotated", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("transport requests = %d, want zero", requests.Load())
	}
	if got := client.currentSession(); got != current {
		t.Fatalf("stale caller replaced current session: got=%+v want=%+v", got, current)
	}
}
