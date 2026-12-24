package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Coverage backfill for the chatMu candidate's new branches. These tests
// characterize current behavior and exercise boundary/error paths; they are
// not red-first bug reproducers. Every malformed-input error path is
// preserved; no production branch is removed to make coverage easier.

// --- cookies.go validateChatCredentialShape branches ---

func TestCoverageChatShapeMalformedOrigins(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	session := Session{Client: "cookie-A", UserAgent: "agent"}
	jar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	// Malformed clerk base: url.Parse fails on the control character.
	if err := validateChatCredentialShape(session, jar, true, "https://clerk.test\x7f", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("malformed clerk base error = %v, want unsupported shape", err)
	}
	// Malformed api base.
	if err := validateChatCredentialShape(session, jar, true, "https://clerk.test", "https://api.test\x7f", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("malformed api base error = %v, want unsupported shape", err)
	}
	// Empty hostname after parse (e.g. "://" produces no host).
	if err := validateChatCredentialShape(session, jar, true, "", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("empty clerk host error = %v, want unsupported shape", err)
	}
}

func TestCoverageChatShapeSkipsExpiredAndEmptyCookies(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	session := Session{Client: "cookie-A", UserAgent: "agent"}
	// The only __client cookie is expired; an empty-valued one is also present.
	// Both must be skipped, leaving zero usable clients -> unsupported.
	jar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true, ExpiresAt: now.Add(-time.Minute).UnixMilli()},
		{Name: "__client", Value: "", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	if err := validateChatCredentialShape(session, jar, true, "https://clerk.test", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("expired/empty-only jar error = %v, want unsupported shape", err)
	}
	// Same skip logic on the wallet side: expired wallet is ignored, so the
	// wallet session has no usable wallet cookie.
	walletSession := Session{VeniceAuth: "wallet-A", UserAgent: "agent"}
	walletJar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__venice-auth.session-token", Value: "wallet-A", Domain: "api.test", Path: "/", HostOnly: true, ExpiresAt: now.Add(-time.Minute).UnixMilli()},
	}}
	if err := validateChatCredentialShape(walletSession, walletJar, true, "https://clerk.test", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("expired wallet jar error = %v, want unsupported shape", err)
	}
}

func TestCoverageChatShapeMixedAndDuplicate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	// Mixed clerk + wallet.
	mixedSession := Session{Client: "cookie-A", UserAgent: "agent"}
	mixedJar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
		{Name: "__venice-auth.session-token", Value: "wallet-A", Domain: "api.test", Path: "/", HostOnly: true},
	}}
	if err := validateChatCredentialShape(mixedSession, mixedJar, true, "https://clerk.test", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("mixed jar error = %v, want unsupported shape", err)
	}
	// Duplicate clients.
	dupJar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
		{Name: "__client", Value: "cookie-B", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	if err := validateChatCredentialShape(mixedSession, dupJar, true, "https://clerk.test", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("duplicate client jar error = %v, want unsupported shape", err)
	}
	// Duplicate wallets.
	walletSession := Session{VeniceAuth: "wallet-A", UserAgent: "agent"}
	dupWalletJar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__venice-auth.session-token", Value: "wallet-A", Domain: "api.test", Path: "/", HostOnly: true},
		{Name: "__venice-auth.session-token", Value: "wallet-B", Domain: "api.test", Path: "/", HostOnly: true},
	}}
	if err := validateChatCredentialShape(walletSession, dupWalletJar, true, "https://clerk.test", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("duplicate wallet jar error = %v, want unsupported shape", err)
	}
}

func TestCoverageChatShapeClientCookieAlsoMatchesAPIHost(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	// Split-host: clerk.test != api.test. A single __client cookie whose
	// Domain is a parent that exact-host-matches BOTH hosts is impossible with
	// exact-host matching, but a Domain cookie recorded for the api host while
	// the session scalar came from the clerk host must be rejected.
	// loginCookieMatchesExactHost is exact-host, so construct the case where
	// the cookie host equals the api host but not the clerk host: the first
	// check (must match clerkURL) already fails. The second check
	// (cookie also matches apiURL while hosts differ) is reached when the
	// cookie matches clerkURL AND apiURL, which requires equal hostnames --
	// guarded by !EqualFold. Cover the EqualFold-equal path (same host) where
	// the second check is correctly skipped.
	session := Session{Client: "cookie-A", UserAgent: "agent"}
	sameHostJar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	// Same host for clerk and api: cookie matches both, second check skipped.
	if err := validateChatCredentialShape(session, sameHostJar, true, "https://clerk.test", "https://clerk.test", now); err != nil {
		t.Fatalf("same-host valid shape error = %v, want nil", err)
	}
}

func TestCoverageChatShapeWalletBranches(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	walletSession := Session{VeniceAuth: "wallet-A", UserAgent: "agent"}
	// Wallet cookie on wrong host.
	wrongHost := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__venice-auth.session-token", Value: "wallet-A", Domain: "other.test", Path: "/", HostOnly: true},
	}}
	if err := validateChatCredentialShape(walletSession, wrongHost, true, "https://clerk.test", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("wrong-host wallet error = %v, want unsupported shape", err)
	}
	// Wallet cookie with non-root path.
	nonRoot := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__venice-auth.session-token", Value: "wallet-A", Domain: "api.test", Path: "/v1", HostOnly: true},
	}}
	if err := validateChatCredentialShape(walletSession, nonRoot, true, "https://clerk.test", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("non-root wallet error = %v, want unsupported shape", err)
	}
	// Wallet value mismatch.
	mismatch := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__venice-auth.session-token", Value: "wallet-B", Domain: "api.test", Path: "/", HostOnly: true},
	}}
	if err := validateChatCredentialShape(walletSession, mismatch, true, "https://clerk.test", "https://api.test", now); !errors.Is(err, errUnsupportedCredentialShape) {
		t.Fatalf("wallet mismatch error = %v, want unsupported shape", err)
	}
	// Valid wallet.
	valid := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__venice-auth.session-token", Value: "wallet-A", Domain: "api.test", Path: "/", HostOnly: true},
	}}
	if err := validateChatCredentialShape(walletSession, valid, true, "https://clerk.test", "https://api.test", now); err != nil {
		t.Fatalf("valid wallet error = %v, want nil", err)
	}
}

func TestCoverageEqualLoginCookieJars(t *testing.T) {
	base := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	// Different version.
	if equalLoginCookieJars(base, LoginCookieJar{Version: 2, Browser: "b", OS: "o", Cookies: base.Cookies}) {
		t.Fatal("different version compared equal")
	}
	// Different browser.
	if equalLoginCookieJars(base, LoginCookieJar{Version: 1, Browser: "x", OS: "o", Cookies: base.Cookies}) {
		t.Fatal("different browser compared equal")
	}
	// Different OS.
	if equalLoginCookieJars(base, LoginCookieJar{Version: 1, Browser: "b", OS: "x", Cookies: base.Cookies}) {
		t.Fatal("different OS compared equal")
	}
	// Different cookie count.
	if equalLoginCookieJars(base, LoginCookieJar{Version: 1, Browser: "b", OS: "o"}) {
		t.Fatal("different cookie count compared equal")
	}
	// Same count, different cookie content.
	other := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-B", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	if equalLoginCookieJars(base, other) {
		t.Fatal("different cookie value compared equal")
	}
	// Identical.
	if !equalLoginCookieJars(base, cloneLoginCookieJar(base)) {
		t.Fatal("identical jars compared unequal")
	}
}

// --- upstream.go loadSession / persistedAccessSupportedLocked branches ---

func TestCoverageLoadSessionJarReconcileDropsUnsupportedAccess(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	// Scalar matches the jar but the shape is unsupported (non-root path), so
	// loadSession must clear the persisted access token.
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	server := httptestNewTLSServer(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	})
	defer server.Close()
	u, _ := url.Parse(server.URL)
	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	client.Now = func() time.Time { return now }
	jar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: u.Hostname(), Path: "/v1", HostOnly: true},
	}}
	data, _ := jsonMarshalForChatMuTest(jar)
	jarPath := path + ".cookies.json"
	if err := osWriteFileForChatMuTest(jarPath, data); err != nil {
		t.Fatal(err)
	}
	// LoadLoginCookieJar itself reconciles; use a fresh client that loads the
	// session AFTER the jar is loaded to hit loadSession's jar branch.
	client2 := NewVeniceClient(path, server.URL, server.URL, server.Client())
	client2.Now = func() time.Time { return now }
	client2.loginJar = jar
	client2.loginJarLoaded = true
	client2.loginJarPath = jarPath
	loaded, err := client2.loadSession()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Access != "" {
		t.Fatalf("loadSession retained access %q for unsupported shape", loaded.Access)
	}
}

func TestCoverageLoadSessionJarRetainsSupportedAccess(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	dir := privateSessionDir(t)
	path := dir + "/session.json"
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	if err := SaveSession(path, initial); err != nil {
		t.Fatal(err)
	}
	server := httptestNewTLSServer(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	})
	defer server.Close()
	u, _ := url.Parse(server.URL)
	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	client.Now = func() time.Time { return now }
	jar := LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: u.Hostname(), Path: "/", HostOnly: true},
	}}
	client.loginJar = jar
	client.loginJarLoaded = true
	client.loginJarPath = path + ".cookies.json"
	loaded, err := client.loadSession()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Access != jwt {
		t.Fatalf("loadSession dropped supported access; got %q want %q", loaded.Access, jwt)
	}
	if !client.accessSourceOK {
		t.Fatal("accessSourceOK not set for retained access")
	}
}

func TestCoveragePersistedAccessSupportedBranches(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient("", "https://clerk.test", "https://api.test", nil)
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	base := Session{Client: "cookie-A", UserAgent: "agent", Access: "jwt", Expires: now.Add(time.Hour).UnixMilli()}
	// No access token.
	if client.persistedAccessSupportedLocked(Session{Client: "cookie-A", UserAgent: "agent"}, now) {
		t.Fatal("empty access supported")
	}
	// Expired access.
	expired := base
	expired.Expires = now.Add(-time.Hour).UnixMilli()
	if client.persistedAccessSupportedLocked(expired, now) {
		t.Fatal("expired access supported")
	}
	// Missing user agent.
	noAgent := base
	noAgent.UserAgent = ""
	if client.persistedAccessSupportedLocked(noAgent, now) {
		t.Fatal("missing user agent supported")
	}
	// Both client and wallet set.
	both := base
	both.VeniceAuth = "wallet"
	if client.persistedAccessSupportedLocked(both, now) {
		t.Fatal("client+wallet supported")
	}
	// Neither client nor wallet.
	neither := base
	neither.Client = ""
	if client.persistedAccessSupportedLocked(neither, now) {
		t.Fatal("neither credential supported")
	}
	// Jar not loaded: scalar-only path returns true for a well-formed session.
	clientNoJar := NewVeniceClient("", "https://clerk.test", "https://api.test", nil)
	if !clientNoJar.persistedAccessSupportedLocked(base, now) {
		t.Fatal("scalar-only well-formed session not supported")
	}
	// Malformed configured origin with jar loaded.
	clientBad := NewVeniceClient("", "%", "https://api.test", nil)
	clientBad.loginJarLoaded = true
	clientBad.loginJar = client.loginJar
	if clientBad.persistedAccessSupportedLocked(base, now) {
		t.Fatal("malformed origin supported")
	}
	// Wallet path: selected wallet cookie matches.
	walletClient := NewVeniceClient("", "https://clerk.test", "https://api.test", nil)
	walletClient.loginJarLoaded = true
	walletClient.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__venice-auth.session-token", Value: "wallet-A", Domain: "api.test", Path: "/", HostOnly: true},
	}}
	walletSession := Session{VeniceAuth: "wallet-A", UserAgent: "agent", Access: "jwt", Expires: now.Add(time.Hour).UnixMilli()}
	if !walletClient.persistedAccessSupportedLocked(walletSession, now) {
		t.Fatal("matching wallet session not supported")
	}
	// Wallet value mismatch.
	walletMismatch := walletSession
	walletMismatch.VeniceAuth = "wallet-B"
	if walletClient.persistedAccessSupportedLocked(walletMismatch, now) {
		t.Fatal("mismatched wallet session supported")
	}
}

func TestCoverageClerkQueryLockedDefault(t *testing.T) {
	client := NewVeniceClient("", "https://clerk.test", "https://api.test", nil)
	// Empty ClerkQuery falls back to clerkVersion.
	if got := client.clerkQueryLocked(); got != clerkVersion {
		t.Fatalf("clerkQueryLocked() = %q, want %q", got, clerkVersion)
	}
	client.ClerkQuery = "?custom=1"
	if got := client.clerkQueryLocked(); got != "?custom=1" {
		t.Fatalf("clerkQueryLocked() = %q, want ?custom=1", got)
	}
}

func TestCoverageCredentialSnapshotDefaultQuery(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent"}
	client.loaded = true
	// ClerkQuery empty -> snapshot carries clerkVersion.
	snapshot, err := client.credentialSnapshotAtLocked(now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.clerkQuery != clerkVersion {
		t.Fatalf("snapshot clerkQuery = %q, want %q", snapshot.clerkQuery, clerkVersion)
	}
}

// --- upstream.go prepareEmission branches ---

func TestCoveragePrepareEmissionDefaultQueryAndScopeError(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A"}
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	// Non-chat path with jar loaded: validateCredentialCookieScope runs.
	// Build a snapshot whose jar has an ambiguous path scope to force the error.
	snapshot := credentialSnapshot{
		revision:   client.credentialRev,
		session:    client.session,
		jar:        LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
			{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
			{Name: "__client", Value: "cookie-B", Domain: "clerk.test", Path: "/v1", HostOnly: true},
		}},
		jarLoaded: true,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	if _, err := client.prepareEmission(req, snapshot, "", "", false); err == nil {
		t.Fatal("ambiguous scope accepted on non-chat emission")
	}
}

func TestCoveragePrepareEmissionExpiredCookieInSnapshot(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A"}
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	// Snapshot jar contains an expired ancillary cookie. reconcile removes it
	// from the live jar, but the snapshot still holds it; the per-cookie expiry
	// loop must reject.
	snapshot := credentialSnapshot{
		revision: client.credentialRev,
		session:  client.session,
		jar: LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
			{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
			{Name: "ancillary", Value: "old", Domain: "clerk.test", Path: "/", HostOnly: true, ExpiresAt: now.Add(-time.Minute).UnixMilli()},
		}},
		jarLoaded: true,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://clerk.test/v1/client", nil)
	if _, err := client.prepareEmission(req, snapshot, "", "", false); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("expired snapshot cookie error = %v, want rotation", err)
	}
}

func TestCoveragePrepareEmissionChatAccessMismatch(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: "jwt-current", Expires: now.Add(time.Hour).UnixMilli()}
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	snapshot, err := client.currentCredentialSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	// accessSourceOK false: cached access present but not source-tagged.
	req, _ := http.NewRequest(http.MethodPost, "https://clerk.test/api/inference/chat/agents/ad-hoc", nil)
	if _, err := client.prepareEmission(req, snapshot, "jwt-current", "", true); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("untagged access error = %v, want rotation", err)
	}
	// Access value mismatch.
	client.accessSource = snapshot
	client.accessSource.session = client.session
	client.accessSourceOK = true
	req2, _ := http.NewRequest(http.MethodPost, "https://clerk.test/api/inference/chat/agents/ad-hoc", nil)
	if _, err := client.prepareEmission(req2, snapshot, "jwt-other", "", true); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("mismatched access error = %v, want rotation", err)
	}
	// Access near expiry.
	client.session.Expires = now.Add(5 * time.Second).UnixMilli()
	client.accessSource.session = client.session
	req3, _ := http.NewRequest(http.MethodPost, "https://clerk.test/api/inference/chat/agents/ad-hoc", nil)
	if _, err := client.prepareEmission(req3, snapshot, "jwt-current", "", true); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("near-expiry access error = %v, want rotation", err)
	}
}

func TestCoveragePrepareEmissionChatAttestationMismatch(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := coverageJWT("user-A", now.Add(time.Hour).Unix())
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://clerk.test", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A", Access: jwt, Expires: now.Add(time.Hour).UnixMilli()}
	client.loaded = true
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "clerk.test", Path: "/", HostOnly: true},
	}}
	snapshot, err := client.currentCredentialSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	client.accessSource = snapshot
	client.accessSource.session = client.session
	client.accessSourceOK = true
	// Attestation present but attSourceOK false.
	client.attestation = "att-A"
	client.attExpires = now.Add(time.Hour)
	client.attRevision = snapshot.revision
	req, _ := http.NewRequest(http.MethodPost, "https://clerk.test/api/inference/chat/agents/ad-hoc", nil)
	if _, err := client.prepareEmission(req, snapshot, jwt, "att-A", true); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("untagged attestation error = %v, want rotation", err)
	}
	// Attestation value mismatch.
	client.attSource = snapshot
	client.attSourceOK = true
	req2, _ := http.NewRequest(http.MethodPost, "https://clerk.test/api/inference/chat/agents/ad-hoc", nil)
	if _, err := client.prepareEmission(req2, snapshot, jwt, "att-B", true); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("mismatched attestation error = %v, want rotation", err)
	}
	// Attestation expired.
	client.attExpires = now.Add(-time.Minute)
	req3, _ := http.NewRequest(http.MethodPost, "https://clerk.test/api/inference/chat/agents/ad-hoc", nil)
	if _, err := client.prepareEmission(req3, snapshot, jwt, "att-A", true); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("expired attestation error = %v, want rotation", err)
	}
	// Attestation revision mismatch.
	client.attExpires = now.Add(time.Hour)
	client.attRevision = snapshot.revision + 1
	req4, _ := http.NewRequest(http.MethodPost, "https://clerk.test/api/inference/chat/agents/ad-hoc", nil)
	if _, err := client.prepareEmission(req4, snapshot, jwt, "att-A", true); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("attestation revision mismatch error = %v, want rotation", err)
	}
}

func TestCoveragePrepareEmissionChatIncompleteSnapshot(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent"}
	client.loaded = true
	// Chat emission with an incomplete (non-chat) snapshot must reject.
	req, _ := http.NewRequest(http.MethodPost, "https://api.test/api/inference/chat/agents/ad-hoc", nil)
	incomplete := credentialSnapshot{revision: client.credentialRev, session: client.session}
	if _, err := client.prepareEmission(req, incomplete, "", "", true); !errors.Is(err, errCredentialSnapshotRotated) {
		t.Fatalf("incomplete chat snapshot error = %v, want rotation", err)
	}
}

// --- upstream.go snapshotTokenCurrentLocked branches ---

func TestCoverageSnapshotTokenCurrentCompleteBranches(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent", Access: "jwt", Expires: now.Add(time.Hour).UnixMilli()}
	client.loaded = true
	snapshot, err := client.currentCredentialSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	// Default clerkQuery normalization: snapshot has clerkVersion, current has
	// empty ClerkQuery -> normalized to clerkVersion, must compare equal.
	// accessSourceOK is required for a non-empty token on a client session.
	client.ClerkQuery = ""
	client.accessSource = snapshot
	client.accessSourceOK = true
	if !client.snapshotTokenCurrentLocked(snapshot, "jwt") {
		t.Fatal("default-query normalized snapshot rejected")
	}
	// Source mismatch: change the live jar without changing the revision.
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "b", OS: "o", Cookies: []LoginCookie{
		{Name: "ancillary", Value: "new", Domain: "api.test", Path: "/", HostOnly: true},
	}}
	if client.snapshotTokenCurrentLocked(snapshot, "jwt") {
		t.Fatal("source-mismatched snapshot accepted")
	}
	// Wallet empty-token fast path: complete snapshot, wallet session, empty token.
	walletClient := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test", nil)
	walletClient.session = Session{VeniceAuth: "wallet-A", UserAgent: "agent"}
	walletClient.loaded = true
	walletSnapshot, err := walletClient.currentCredentialSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	walletClient.mu.Lock()
	defer walletClient.mu.Unlock()
	if !walletClient.snapshotTokenCurrentLocked(walletSnapshot, "") {
		t.Fatal("wallet empty-token fast path rejected")
	}
	// Non-empty token on wallet without accessSourceOK.
	walletClient.session.Access = "jwt"
	walletSnapshot.session = walletClient.session
	if walletClient.snapshotTokenCurrentLocked(walletSnapshot, "jwt") {
		t.Fatal("wallet token without accessSourceOK accepted")
	}
}

// --- upstream.go Chat retry branches ---

func TestCoverageChatCaptureResponseRotationRetry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwtA := coverageJWT("user-A", now.Add(time.Hour).Unix())
	jwtB := coverageJWT("user-A", now.Add(2*time.Hour).Unix())
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	var mints atomic.Int32
	var chats atomic.Int32
	chatEntered := make(chan struct{})
	allowChatResponse := make(chan struct{})
	var once sync.Once
	client, _, _ := review5Client(t, initial, []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			call := mints.Add(1)
			jwt := jwtA
			if call > 1 {
				jwt = jwtB
			}
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{}`)
		case "/api/inference/chat/agents/ad-hoc":
			call := chats.Add(1)
			if call == 1 {
				// Block the first chat response so a concurrent request can
				// rotate the credential between prepare and capture.
				once.Do(func() { close(chatEntered) })
				<-allowChatResponse
				// The concurrent rotation already changed the revision; this
				// response also carries a cookie, so captureResponse rejects.
				w.Header().Add("Set-Cookie", "__client=cookie-C; Path=/")
			}
			_, _ = io.WriteString(w, "ok")
		case "/rotate-concurrent":
			w.Header().Add("Set-Cookie", "__client=cookie-B; Path=/")
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	client.Now = func() time.Time { return now }
	chatDone := make(chan error, 1)
	go func() {
		body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if body != nil {
			body.Close()
		}
		chatDone <- err
	}()
	<-chatEntered
	// Concurrent rotation while the first chat response is in flight.
	u, _ := url.Parse(client.ClerkBase + "/rotate-concurrent")
	req, _ := http.NewRequest(http.MethodGet, u.String(), nil)
	resp, rotErr := client.do(req, client.currentSession())
	if resp != nil {
		resp.Body.Close()
	}
	if rotErr != nil {
		t.Fatalf("concurrent rotation failed: %v", rotErr)
	}
	close(allowChatResponse)
	if err := <-chatDone; err != nil {
		t.Fatalf("Chat did not recover from capture-response rotation: %v", err)
	}
	if chats.Load() < 2 {
		t.Fatalf("chat attempts = %d, want at least 2 (retry after rotation)", chats.Load())
	}
}

func TestCoverageChatCaptureResponseNonRotationError(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	initial := Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client, _, _ := review5Client(t, initial, []LoginCookie{
		{Name: "__client", Value: "cookie-A", Domain: "LOOPBACK", Path: "/", HostOnly: true},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sessions/session-A/tokens":
			_, _ = io.WriteString(w, `{"jwt":"`+coverageJWT("user-A", now.Add(time.Hour).Unix())+`"}`)
		case "/api/app/user/client_attestation/mint":
			_, _ = io.WriteString(w, `{}`)
		case "/api/inference/chat/agents/ad-hoc":
			w.Header().Add("Set-Cookie", "__client=cookie-B; Path=/")
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	client.Now = func() time.Time { return now }
	// Force a persistence failure so captureResponse returns a non-rotation
	// error, which Chat must return immediately (no retry).
	client.saveSession = func(string, Session) error { return errors.New("injected") }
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
}

// --- upstream.go prepareChat request construction error ---

func TestCoveragePrepareChatInvalidAPIBase(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := NewVeniceClient(privateSessionPath(t), "https://clerk.test", "https://api.test\x7f", nil)
	client.Now = func() time.Time { return now }
	client.session = Session{Client: "cookie-A", UserAgent: "agent", SessionID: "session-A", UID: "user-A"}
	client.loaded = true
	// currentCredentialSnapshot validates the chat shape, which rejects the
	// malformed API base before request construction. To reach the
	// http.NewRequest error branch directly, call prepareChat with a snapshot
	// whose apiBase is invalid but whose shape validation passes (jar not
	// loaded, so only the scalar checks run).
	client.loginJarLoaded = false
	// Scalar-only shape is valid; apiBase with a control character makes
	// http.NewRequestWithContext fail.
	_, _, err := client.prepareChat(context.Background(), []byte(`{}`), false)
	if err == nil {
		t.Fatal("prepareChat succeeded with malformed API base")
	}
}

// httptestNewTLSServer is a small indirection so this file's imports stay
// explicit; it delegates to httptest.NewTLSServer.
func httptestNewTLSServer(handler http.HandlerFunc) *httptest.Server {
	return httptest.NewTLSServer(handler)
}
