package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Second round of coverage backfill: default-query fallbacks, chat shape
// validation failure inside prepareEmission, Chat capture-response
// non-rotation error, and prepareChat request construction error.

// NewVeniceClient defaults ClerkQuery to clerkVersion (non-empty). The
// fallback branches for an empty ClerkQuery require explicitly clearing it,
// which SetClerkQuery never does (it always sets a non-empty value). Direct
// field assignment is the only way to reach the defensive fallback.

func TestCoverageClerkQueryEmptyFallbacks(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client.loaded = true
	client.ClerkQuery = "" // explicit: only reachable via direct field assignment

	// clerkQueryLocked fallback.
	if got := client.clerkQueryLocked(); got != clerkVersion {
		t.Fatalf("clerkQueryLocked() = %q, want %q", got, clerkVersion)
	}
	// credentialSnapshotAtLocked fallback.
	snapshot, err := client.credentialSnapshotAtLocked(now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.clerkQuery != clerkVersion {
		t.Fatalf("snapshot clerkQuery = %q, want %q", snapshot.clerkQuery, clerkVersion)
	}
	// prepareEmission current.clerkQuery fallback (non-chat path).
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	if _, err := client.prepareEmission(req, snapshot, "", "", false); err != nil {
		t.Fatalf("prepareEmission with empty ClerkQuery error = %v", err)
	}
	// snapshotTokenCurrentLocked current.clerkQuery fallback.
	client.mu.Lock()
	client.accessSource = snapshot
	client.accessSourceOK = true
	client.session.Access = "jwt"
	client.session.Expires = now.Add(time.Hour).UnixMilli()
	snapshot.session = client.session
	client.accessSource.session = client.session
	if !client.snapshotTokenCurrentLocked(snapshot, "jwt") {
		t.Fatal("snapshotTokenCurrentLocked rejected empty-ClerkQuery fallback")
	}
	client.mu.Unlock()
}

// prepareEmission chat path: complete snapshot, sameCredentialSnapshot passes,
// but validateChatCredentialShape fails. Construct by taking a valid snapshot
// and then mutating the live session so the shape becomes invalid while the
// revision and jar stay identical -- sameCredentialSnapshot compares the
// snapshot against current, so both must still match. Instead, use a snapshot
// whose session has both Client and VeniceAuth set (invalid shape) while the
// live client state matches it exactly.
func TestCoveragePrepareEmissionChatShapeValidationFails(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	// Invalid shape: both Client and VeniceAuth set. currentCredentialSnapshot
	// would reject this, so build the snapshot manually to match live state.
	client.session = Session{Client: "cookie-A", VeniceAuth: "wallet-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client.loaded = true
	client.loginJarLoaded = false
	snapshot := credentialSnapshot{
		revision:   client.credentialRev,
		session:    client.session,
		jarLoaded:  false,
		now:        now,
		clerkBase:  client.ClerkBase,
		apiBase:    client.APIBase,
		clerkQuery: client.ClerkQuery,
	}
	req, _ := http.NewRequest(http.MethodPost, "https://api.test/api/inference/chat/agents/ad-hoc", nil)
	_, err := client.prepareEmission(req, snapshot, "", "", true)
	if !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("chat shape validation error = %v, want errUnsupportedCredentialShape", err)
	}
}

// Chat: captureResponse returns a non-rotation error. The cleanest trigger is
// a persistence failure during cookie capture. The mint fast path returns the
// cached access token without saving, and the attestation response carries no
// cookies, so the first save after installing the override is the chat
// response's Set-Cookie capture.
func TestCoverageChatCaptureResponseNonRotationErrorReturn(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	client, _, _ := review5Client(t, initial, []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{}`)
		case "/api/inference/chat/agents/ad-hoc":
			w.Header().Add("Set-Cookie", "__client=cookie-B; Path=/")
			_, _ = io.WriteString(w, "ok")
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	client.Now = func() time.Time { return now }
	client.saveSession = func(string, Session) error {
		return errors.New("injected post-write failure")
	}
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if body != nil {
		body.Close()
	}
	if err == nil {
		t.Fatal("Chat succeeded despite capture-response persistence failure")
	}
	if errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("non-rotation error misreported as rotation: %v", err)
	}
	if !strings.Contains(err.Error(), "persist") && !strings.Contains(err.Error(), "injected") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// prepareChat: http.NewRequestWithContext fails. The API base must be invalid
// for request construction but valid for url.Parse (so shape validation
// passes). With jarLoaded=false, validateChatCredentialShape returns nil
// early (line 24-26) without parsing the URLs. The attestation step builds
// its request from c.APIBase first, so prime the attestation cache to skip
// that request; then prepareChat's own NewRequest (line 1100) is the first
// to touch the invalid API base.
func TestCoveragePrepareChatRequestConstructionError(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test\x7f", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	client.loaded = true
	client.loginJarLoaded = false // scalar-only: shape validation skips URL parse
	snapshot := credentialSnapshot{
		revision:   client.credentialRev,
		session:    client.session,
		jarLoaded:  false,
		now:        now,
		clerkBase:  client.ClerkBase,
		apiBase:    client.APIBase,
		clerkQuery: client.ClerkQuery,
	}
	client.accessSource = snapshot
	client.accessSourceOK = true
	// Prime the attestation cache so attestationTokenSnapshot returns early
	// without building a request from the invalid API base.
	client.attestation = "att-A"
	client.attExpires = now.Add(time.Hour)
	client.attRevision = snapshot.revision
	client.attSource = snapshot
	client.attSourceOK = true
	_, _, err := client.prepareChat(context.Background(), []byte(`{}`), false)
	if err == nil {
		t.Fatal("prepareChat succeeded with malformed API base")
	}
	if !strings.Contains(err.Error(), "invalid control character") {
		t.Fatalf("prepareChat error = %v, want URL parse error from request construction", err)
	}
}
