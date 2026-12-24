package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const clerkVersion = "?__clerk_api_version=2026-05-12&_clerk_js_version=6.39.0"

type Upstream interface {
	Chat(ctx context.Context, req UpstreamRequest) (io.ReadCloser, error)
}

type credentialSnapshot struct {
	revision   uint64
	session    Session
	jar        LoginCookieJar
	jarLoaded  bool
	now        time.Time
	clerkBase  string
	apiBase    string
	clerkQuery string
}

type VeniceClient struct {
	SessionPath string
	ClerkBase   string
	APIBase     string
	HTTP        *http.Client
	Now         func() time.Time
	ClerkQuery  string

	mu             sync.Mutex
	chatMu         sync.Mutex
	credentialRev  uint64
	session        Session
	loaded         bool
	tokenFlight    *tokenCall
	attFlight      *tokenCall
	attestation    string
	attExpires     time.Time
	attRevision    uint64
	attSource      credentialSnapshot
	attSourceOK    bool
	accessSource   credentialSnapshot
	accessSourceOK bool
	loginJar       LoginCookieJar
	loginJarLoaded bool
	loginJarPath   string
	loginJarErr    error
	persistenceErr error
	writeLoginJar  func(string, any) error
	saveSession    func(string, Session) error
}

type tokenCall struct {
	done     chan struct{}
	value    string
	err      error
	revision uint64
	source   credentialSnapshot
}

func NewVeniceClient(sessionPath, clerkBase, apiBase string, httpClient *http.Client) *VeniceClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Minute}
	}
	return &VeniceClient{SessionPath: sessionPath, ClerkBase: strings.TrimRight(clerkBase, "/"), APIBase: strings.TrimRight(apiBase, "/"), HTTP: httpClient, Now: time.Now, ClerkQuery: clerkVersion, writeLoginJar: writePrivateLoginJSON, saveSession: SaveSession}
}

// SetClerkQuery overrides the protocol query used for discovery and mint.
func (c *VeniceClient) SetClerkQuery(raw string) error {
	query := strings.TrimPrefix(raw, "?")
	if query == "" {
		query = strings.TrimPrefix(clerkVersion, "?")
	}
	if _, err := url.ParseQuery(query); err != nil {
		return errors.New("invalid Clerk query")
	}
	c.mu.Lock()
	if c.ClerkQuery != "?"+query {
		c.ClerkQuery = "?" + query
		c.markCredentialsChangedLocked()
	}
	c.mu.Unlock()
	return nil
}

func (c *VeniceClient) clerkQuery() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ClerkQuery == "" {
		return clerkVersion
	}
	return c.ClerkQuery
}

func (c *VeniceClient) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *VeniceClient) loadSession() (Session, error) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded {
		return c.session, nil
	}
	s, err := LoadSession(c.SessionPath)
	if err != nil {
		return Session{}, err
	}
	if c.loginJarLoaded {
		original := s
		s = c.reconcileSessionCookiesAtLocked(s, now)
		if original.Client == s.Client && original.VeniceAuth == s.VeniceAuth && c.persistedAccessSupportedLocked(original, now) {
			c.accessSource = credentialSnapshot{revision: c.credentialRev, session: s, jar: cloneLoginCookieJar(c.loginJar), jarLoaded: true, now: now, clerkBase: c.ClerkBase, apiBase: c.APIBase, clerkQuery: c.clerkQueryLocked()}
			c.accessSourceOK = original.Access != ""
		} else {
			s.Access = ""
			s.Expires = 0
		}
	}
	c.session, c.loaded = s, true
	return s, nil
}

func (c *VeniceClient) persistedAccessSupportedLocked(session Session, now time.Time) bool {
	if session.Access == "" || session.Expires <= now.Add(15*time.Second).UnixMilli() || session.UserAgent == "" || session.Client != "" && session.VeniceAuth != "" || session.Client == "" && session.VeniceAuth == "" {
		return false
	}
	if !c.loginJarLoaded {
		return true
	}
	if err := validateChatCredentialShape(session, c.loginJar, true, c.ClerkBase, c.APIBase, now); err != nil {
		return false
	}
	// validateChatCredentialShape already parsed these exact URL strings and
	// rejected parse failures and empty hostnames, so the parse errors here
	// are unreachable; the URLs are needed only for selectedLoginCookie.
	clerkURL, _ := url.Parse(strings.TrimRight(c.ClerkBase, "/") + "/v1/client")
	apiURL, _ := url.Parse(strings.TrimRight(c.APIBase, "/") + "/api/inference/chat/agents/ad-hoc")
	if session.Client != "" {
		return selectedLoginCookie(c.loginJar.Cookies, "__client", clerkURL, now) == session.Client
	}
	return selectedLoginCookie(c.loginJar.Cookies, "__venice-auth.session-token", apiURL, now) == session.VeniceAuth
}

func (c *VeniceClient) clerkQueryLocked() string {
	if c.ClerkQuery == "" {
		return clerkVersion
	}
	return c.ClerkQuery
}

func (c *VeniceClient) credentialSnapshotLocked() (credentialSnapshot, error) {
	return c.credentialSnapshotAtLocked(c.now())
}

func (c *VeniceClient) credentialSnapshotAtLocked(now time.Time) (credentialSnapshot, error) {
	if err := c.reconcileExpiringCredentialsAtLocked(now); err != nil {
		return credentialSnapshot{}, err
	}
	if c.loginJarLoaded {
		if err := validateCredentialCookieScope(c.loginJar.Cookies, c.ClerkBase, c.APIBase, c.session.SessionID, now); err != nil {
			return credentialSnapshot{}, err
		}
	}
	query := c.ClerkQuery
	if query == "" {
		query = clerkVersion
	}
	return credentialSnapshot{revision: c.credentialRev, session: c.session, jar: cloneLoginCookieJar(c.loginJar), jarLoaded: c.loginJarLoaded, now: now, clerkBase: c.ClerkBase, apiBase: c.APIBase, clerkQuery: query}, nil
}

func (c *VeniceClient) currentCredentialSnapshot() (credentialSnapshot, error) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	snapshot, err := c.credentialSnapshotAtLocked(now)
	if err != nil {
		return credentialSnapshot{}, err
	}
	if err := validateChatCredentialShape(snapshot.session, snapshot.jar, snapshot.jarLoaded, c.ClerkBase, c.APIBase, now); err != nil {
		return credentialSnapshot{}, err
	}
	return snapshot, nil
}

func (c *VeniceClient) markCredentialsChangedLocked() {
	c.credentialRev++
	c.session.Access = ""
	c.session.Expires = 0
	c.accessSource = credentialSnapshot{}
	c.accessSourceOK = false
	c.attestation = ""
	c.attExpires = time.Time{}
	c.attRevision = 0
	c.attSource = credentialSnapshot{}
	c.attSourceOK = false
}

// reconcileExpiringCredentialsLocked removes naturally expired jar entries and
// invalidates every value derived from them before any cache can be reused.
// The caller must hold c.mu. Persistence failures latch the client closed.
func (c *VeniceClient) reconcileExpiringCredentialsLocked() error {
	return c.reconcileExpiringCredentialsAtLocked(c.now())
}

func (c *VeniceClient) reconcileExpiringCredentialsAtLocked(now time.Time) error {
	if !c.loginJarLoaded {
		return nil
	}
	kept := make([]LoginCookie, 0, len(c.loginJar.Cookies))
	expired := false
	for _, cookie := range c.loginJar.Cookies {
		if cookie.Expired(now) {
			expired = true
			continue
		}
		kept = append(kept, cookie)
	}
	if !expired {
		return nil
	}
	beforeSession := c.session
	beforeJar := cloneLoginCookieJar(c.loginJar)
	beforeRevision := c.credentialRev
	c.loginJar.Cookies = kept
	next := c.reconcileSessionCookiesAtLocked(c.session, now)
	if next.Client != beforeSession.Client || next.VeniceAuth != beforeSession.VeniceAuth {
		next.Access = ""
		next.Expires = 0
	}
	c.markCredentialsChangedLocked()
	if next != beforeSession {
		if err := c.saveSessionValueLocked(next); err != nil {
			c.loginJar = beforeJar
			c.credentialRev = beforeRevision
			return err
		}
	}
	writeJar := c.writeLoginJar
	if writeJar == nil {
		writeJar = writePrivateLoginJSON
	}
	if err := writeJar(c.loginJarPath, c.loginJar); err != nil {
		c.loginJar = beforeJar
		c.session = beforeSession
		c.credentialRev = beforeRevision
		c.loginJarErr = err
		if next != beforeSession {
			// Attempt to restore the prior session after the jar write failed.
			// The persistence latch prevents further use even if restoration also
			// fails; report that recovery limitation explicitly to the caller.
			if restoreErr := c.saveSession(c.SessionPath, beforeSession); restoreErr != nil {
				return errors.New("could not persist expired login cookies or restore prior session")
			}
		}
		return errors.New("could not persist expired login cookies")
	}
	return nil
}

func (c *VeniceClient) saveSessionValueLocked(session Session) error {
	if c.persistenceErr != nil {
		return errors.New("credential persistence previously failed")
	}
	save := c.saveSession
	if save == nil {
		save = SaveSession
	}
	if err := save(c.SessionPath, session); err != nil {
		c.persistenceErr = err
		return errors.New("could not persist session credentials")
	}
	c.session = session
	return nil
}

func (c *VeniceClient) saveSessionLocked() error {
	return c.saveSessionValueLocked(c.session)
}

func (c *VeniceClient) do(req *http.Request, session Session) (*http.Response, error) {
	c.mu.Lock()
	snapshot, err := c.credentialSnapshotLocked()
	loaded := c.loaded
	if err == nil && loaded && !snapshot.jarLoaded && !sameCredentialIdentity(session, snapshot.session) {
		err = errCredentialSnapshotRotated
	}
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !snapshot.jarLoaded && !loaded {
		snapshot.session = session
	}
	return c.doSnapshot(req, snapshot)
}

func sameCredentialIdentity(a, b Session) bool {
	a.Access, b.Access = "", ""
	a.Expires, b.Expires = 0, 0
	a.SessionID, b.SessionID = "", ""
	a.UID, b.UID = "", ""
	a.Email, b.Email = "", ""
	return a == b
}

func (c *VeniceClient) doSnapshot(req *http.Request, snapshot credentialSnapshot) (*http.Response, error) {
	ticket, err := c.prepareEmission(req, snapshot, "", "", false)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	return c.captureResponse(req, resp, ticket)
}

func sameCredentialSnapshot(a, b credentialSnapshot) bool {
	a.session.Access, b.session.Access = "", ""
	a.session.Expires, b.session.Expires = 0, 0
	a.now, b.now = time.Time{}, time.Time{}
	return a.revision == b.revision && a.session == b.session && a.jarLoaded == b.jarLoaded && a.clerkBase == b.clerkBase && a.apiBase == b.apiBase && a.clerkQuery == b.clerkQuery && equalLoginCookieJars(a.jar, b.jar)
}

func completeChatSnapshot(snapshot credentialSnapshot) bool {
	return snapshot.clerkBase != "" || snapshot.apiBase != "" || snapshot.clerkQuery != ""
}

// prepareEmission constructs the complete credential tuple under c.mu using one
// captured clock value. It returns a ticket for stale-response rejection. The
// caller must not hold c.mu; no network I/O occurs here.
func (c *VeniceClient) prepareEmission(req *http.Request, snapshot credentialSnapshot, access, attestation string, chat bool) (credentialSnapshot, error) {
	now := c.now()
	if chat && !snapshot.now.IsZero() {
		now = snapshot.now
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loginJarErr != nil || c.persistenceErr != nil {
		return credentialSnapshot{}, errors.New("could not persist rotated login cookies")
	}
	if snapshot.jarLoaded {
		if err := c.reconcileExpiringCredentialsAtLocked(now); err != nil {
			return credentialSnapshot{}, err
		}
	}
	if c.credentialRev != snapshot.revision {
		return credentialSnapshot{}, errCredentialSnapshotRotated
	}
	current := credentialSnapshot{revision: c.credentialRev, session: c.session, jar: c.loginJar, jarLoaded: c.loginJarLoaded, clerkBase: c.ClerkBase, apiBase: c.APIBase, clerkQuery: c.ClerkQuery}
	if current.clerkQuery == "" {
		current.clerkQuery = clerkVersion
	}
	if chat {
		if !completeChatSnapshot(snapshot) || !sameCredentialSnapshot(current, snapshot) {
			return credentialSnapshot{}, errCredentialSnapshotRotated
		}
		if err := validateChatCredentialShape(snapshot.session, snapshot.jar, snapshot.jarLoaded, snapshot.clerkBase, snapshot.apiBase, now); err != nil {
			return credentialSnapshot{}, err
		}
	} else if snapshot.jarLoaded {
		if err := validateCredentialCookieScope(snapshot.jar.Cookies, c.ClerkBase, c.APIBase, snapshot.session.SessionID, now); err != nil {
			return credentialSnapshot{}, err
		}
	}
	if snapshot.jarLoaded {
		for _, cookie := range snapshot.jar.Cookies {
			if cookie.Expired(now) {
				return credentialSnapshot{}, errCredentialSnapshotRotated
			}
		}
	}
	if chat && access != "" {
		if c.session.Access != access || c.session.Expires <= now.Add(15*time.Second).UnixMilli() || !c.accessSourceOK || !sameCredentialSnapshot(snapshot, c.accessSource) {
			return credentialSnapshot{}, errCredentialSnapshotRotated
		}
	}
	if chat && attestation != "" {
		if c.attestation != attestation || c.attRevision != snapshot.revision || !c.attExpires.After(now) || !c.attSourceOK || !sameCredentialSnapshot(snapshot, c.attSource) {
			return credentialSnapshot{}, errCredentialSnapshotRotated
		}
	}
	req.Header.Set("User-Agent", snapshot.session.UserAgent)
	req.Header.Set("Origin", "https://venice.ai")
	req.Header.Set("Referer", "https://venice.ai/")
	if snapshot.jarLoaded {
		req.Header.Set("Cookie", cookieHeaderFromJarAt(req.URL, snapshot.jar, now))
	} else {
		req.Header.Set("Cookie", c.scalarCookieHeader(req.URL, snapshot.session))
	}
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	} else {
		req.Header.Del("Authorization")
	}
	if attestation != "" {
		req.Header.Set("X-Venice-Client-Attestation", attestation)
	} else {
		req.Header.Del("X-Venice-Client-Attestation")
	}
	req.Header.Set("X-Venice-Request-Timestamp-Ms", fmt.Sprint(now.UnixMilli()))
	snapshot.now = now
	return snapshot, nil
}

func (c *VeniceClient) captureResponse(req *http.Request, resp *http.Response, snapshot credentialSnapshot) (*http.Response, error) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.credentialRev != snapshot.revision && len(resp.Cookies()) != 0 {
		resp.Body.Close()
		return nil, errCredentialSnapshotRotated
	}
	before := cloneVeniceSession(c.session)
	beforeJar := cloneLoginCookieJar(c.loginJar)
	beforeRevision := c.credentialRev
	beforeAccessSource, beforeAccessSourceOK := c.accessSource, c.accessSourceOK
	beforeAttestation, beforeAttExpires, beforeAttRevision := c.attestation, c.attExpires, c.attRevision
	beforeAttSource, beforeAttSourceOK := c.attSource, c.attSourceOK
	changed := false
	for _, parsed := range resp.Cookies() {
		if c.captureLoginCookieAt(req.URL, parsed, now) {
			changed = true
		}
	}
	if c.loginJarLoaded {
		next := c.reconcileSessionCookiesAtLocked(before, now)
		if changed || next.Client != before.Client || next.VeniceAuth != before.VeniceAuth {
			if changed {
				c.markCredentialsChangedLocked()
			}
			next.Access = ""
			next.Expires = 0
			c.session = next
			if changed {
				if err := c.writeLoginJar(c.loginJarPath, c.loginJar); err != nil {
					c.loginJar = beforeJar
					c.session = before
					c.credentialRev = beforeRevision
					c.accessSource, c.accessSourceOK = beforeAccessSource, beforeAccessSourceOK
					c.attestation, c.attExpires, c.attRevision = beforeAttestation, beforeAttExpires, beforeAttRevision
					c.attSource, c.attSourceOK = beforeAttSource, beforeAttSourceOK
					c.loginJarErr = err
					resp.Body.Close()
					return nil, errors.New("could not persist rotated login cookies")
				}
			}
			if next != before {
				if err := c.saveSessionValueLocked(next); err != nil {
					c.loginJar = beforeJar
					c.session = before
					c.credentialRev = beforeRevision
					c.accessSource, c.accessSourceOK = beforeAccessSource, beforeAccessSourceOK
					c.attestation, c.attExpires, c.attRevision = beforeAttestation, beforeAttExpires, beforeAttRevision
					c.attSource, c.attSourceOK = beforeAttSource, beforeAttSourceOK
					resp.Body.Close()
					return nil, err
				}
			}
		}
		return resp, nil
	}
	if changed {
		c.markCredentialsChangedLocked()
		next := c.session
		next.Access = ""
		next.Expires = 0
		c.session = next
		if err := c.saveSessionValueLocked(next); err != nil {
			c.session = before
			c.credentialRev = beforeRevision
			c.accessSource, c.accessSourceOK = beforeAccessSource, beforeAccessSourceOK
			c.attestation, c.attExpires, c.attRevision = beforeAttestation, beforeAttExpires, beforeAttRevision
			c.attSource, c.attSourceOK = beforeAttSource, beforeAttSourceOK
			resp.Body.Close()
			return nil, err
		}
	}
	return resp, nil
}

func cloneVeniceSession(s Session) Session {
	return s
}

func sessionCookie(s Session) string {
	parts := make([]string, 0, 2)
	if s.Client != "" {
		parts = append(parts, "__client="+s.Client)
	}
	if s.VeniceAuth != "" {
		parts = append(parts, "__venice-auth.session-token="+s.VeniceAuth)
	}
	return strings.Join(parts, "; ")
}

func (c *VeniceClient) captureCookies(resp *http.Response) {
	c.mu.Lock()
	defer c.mu.Unlock()
	u, err := url.Parse(c.ClerkBase)
	if err != nil {
		c.persistenceErr = err
		return
	}
	before := c.session
	beforeRevision := c.credentialRev
	changed := false
	for _, parsed := range resp.Cookies() {
		if c.captureLegacyCookie(u, parsed) {
			changed = true
		}
	}
	if changed && c.loaded {
		c.markCredentialsChangedLocked()
		next := c.session
		if next.Client != before.Client || next.VeniceAuth != before.VeniceAuth {
			next.Access = ""
			next.Expires = 0
		}
		if err := c.saveSessionValueLocked(next); err != nil {
			c.session = before
			c.credentialRev = beforeRevision
		}
	}
}

func readBoundedStrictJSON(body io.Reader, limit int64, target any) error {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return errors.New("upstream response too large")
	}
	return decodeStrictJSON(data, target, false)
}

func (c *VeniceClient) ensureIdentity(ctx context.Context, session *Session) error {
	if session.VeniceAuth != "" && session.Client == "" {
		return errors.New("wallet session identity lookup is not implemented")
	}
	if session.SessionID == "" && session.UID == "" && session.Email == "" {
		return errors.New("signed-in account is not pinned")
	}
	u := c.ClerkBase + "/v1/client" + c.clerkQuery()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req, *session)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Clerk rejected session: HTTP %d", resp.StatusCode)
	}
	var data struct {
		Response struct {
			Sessions []clerkSession `json:"sessions"`
		} `json:"response"`
		Client struct {
			Sessions []clerkSession `json:"sessions"`
		} `json:"client"`
	}
	if err := readBoundedStrictJSON(resp.Body, 1<<20, &data); err != nil {
		return err
	}
	sessions := append(data.Response.Sessions, data.Client.Sessions...)
	var chosen *clerkSession
	for i := range sessions {
		candidate := &sessions[i]
		if candidate.Status != "active" || candidate.ID == "" || candidate.User.ID == "" {
			continue
		}
		if session.SessionID != "" && candidate.ID != session.SessionID {
			continue
		}
		if session.UID != "" && candidate.User.ID != session.UID {
			continue
		}
		if session.Email != "" && !strings.EqualFold(candidate.primaryEmail(), session.Email) {
			continue
		}
		if chosen != nil && (chosen.ID != candidate.ID || chosen.User.ID != candidate.User.ID || chosen.primaryEmail() != candidate.primaryEmail()) {
			return errors.New("signed-in account changed: ambiguous active session")
		}
		chosen = candidate
	}
	if chosen == nil {
		return errors.New("signed-in account changed")
	}
	session.SessionID = chosen.ID
	session.UID = chosen.User.ID
	if session.Email == "" {
		session.Email = chosen.primaryEmail()
	}
	return nil
}

type clerkSession struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	User   struct {
		ID                    string `json:"id"`
		PrimaryEmailAddressID string `json:"primary_email_address_id"`
		EmailAddresses        []struct {
			ID           string `json:"id"`
			EmailAddress string `json:"email_address"`
		} `json:"email_addresses"`
	} `json:"user"`
}

func (s clerkSession) primaryEmail() string {
	for _, address := range s.User.EmailAddresses {
		if address.ID == s.User.PrimaryEmailAddressID {
			return address.EmailAddress
		}
	}
	return ""
}

var errCredentialSnapshotRotated = errors.New("signed-in credentials rotated during request preparation")

func (c *VeniceClient) snapshotTokenCurrentLocked(snapshot credentialSnapshot, token string) bool {
	if c.credentialRev != snapshot.revision || c.session.Access != token {
		return false
	}
	if !completeChatSnapshot(snapshot) {
		return true
	}
	current := credentialSnapshot{revision: c.credentialRev, session: c.session, jar: c.loginJar, jarLoaded: c.loginJarLoaded, clerkBase: c.ClerkBase, apiBase: c.APIBase, clerkQuery: c.ClerkQuery}
	if current.clerkQuery == "" {
		current.clerkQuery = clerkVersion
	}
	if !sameCredentialSnapshot(snapshot, current) {
		return false
	}
	if token == "" && snapshot.session.Client == "" && snapshot.session.VeniceAuth != "" {
		return true
	}
	return c.accessSourceOK && sameCredentialSnapshot(snapshot, c.accessSource)
}

func (c *VeniceClient) mintTokenSnapshot(ctx context.Context, force bool, snapshot credentialSnapshot) (string, error) {
	now := c.now()
	if completeChatSnapshot(snapshot) && !snapshot.now.IsZero() {
		now = snapshot.now
	}
	c.mu.Lock()
	if c.credentialRev != snapshot.revision {
		c.mu.Unlock()
		return "", errCredentialSnapshotRotated
	}
	if err := c.reconcileExpiringCredentialsAtLocked(now); err != nil {
		c.mu.Unlock()
		return "", err
	}
	if c.credentialRev != snapshot.revision {
		c.mu.Unlock()
		return "", errCredentialSnapshotRotated
	}
	if snapshot.jarLoaded {
		if err := validateCredentialCookieScope(snapshot.jar.Cookies, c.ClerkBase, c.APIBase, snapshot.session.SessionID, now); err != nil {
			c.mu.Unlock()
			return "", err
		}
	}
	c.mu.Unlock()
	var token string
	var err error
	if completeChatSnapshot(snapshot) {
		token, err = c.mintTokenDirect(ctx, force, &snapshot)
	} else {
		token, err = c.mintToken(ctx, force)
	}
	if err != nil {
		return "", err
	}
	now = c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.reconcileExpiringCredentialsAtLocked(now); err != nil {
		return "", err
	}
	if !c.snapshotTokenCurrentLocked(snapshot, token) {
		return "", errCredentialSnapshotRotated
	}
	return token, nil
}

func (c *VeniceClient) mintToken(ctx context.Context, force bool) (string, error) {
	return c.mintTokenDirect(ctx, force, nil)
}

func (c *VeniceClient) mintTokenDirect(ctx context.Context, force bool, source *credentialSnapshot) (string, error) {
	now := c.now()
	c.mu.Lock()
	if err := c.reconcileExpiringCredentialsAtLocked(now); err != nil {
		c.mu.Unlock()
		return "", err
	}
	revision := c.credentialRev
	session := c.session
	if c.persistenceErr != nil || c.loginJarErr != nil {
		c.mu.Unlock()
		return "", errors.New("credential persistence previously failed")
	}
	if !c.loaded {
		c.mu.Unlock()
		var err error
		session, err = c.loadSession()
		c.mu.Lock()
		if err != nil {
			c.mu.Unlock()
			return "", err
		}
	}
	if session.VeniceAuth != "" && session.Client == "" {
		c.mu.Unlock()
		return "", nil
	}
	if !force && session.Access != "" && session.Expires > now.Add(15*time.Second).UnixMilli() {
		access := session.Access
		if source != nil && (!c.accessSourceOK || !sameCredentialSnapshot(*source, c.accessSource)) {
			c.mu.Unlock()
			return "", errCredentialSnapshotRotated
		}
		c.mu.Unlock()
		return access, nil
	}
	if c.tokenFlight != nil {
		if c.tokenFlight.revision != revision {
			c.mu.Unlock()
			return "", errCredentialSnapshotRotated
		}
		flight := c.tokenFlight
		c.mu.Unlock()
		select {
		case <-flight.done:
			c.mu.Lock()
			if err := c.reconcileExpiringCredentialsLocked(); err != nil {
				c.mu.Unlock()
				return "", err
			}
			current := c.credentialRev == revision
			c.mu.Unlock()
			if !current {
				return "", errCredentialSnapshotRotated
			}
			return flight.value, flight.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	flight := &tokenCall{done: make(chan struct{}), revision: revision}
	if source != nil {
		flight.source = *source
	}
	c.tokenFlight = flight
	c.mu.Unlock()

	flight.value, flight.err = c.mintTokenUncachedDirect(ctx, force, source)
	c.mu.Lock()
	flight.doneClose()
	c.tokenFlight = nil
	c.mu.Unlock()
	return flight.value, flight.err
}

func (f *tokenCall) doneClose() { close(f.done) }

func (c *VeniceClient) mergeIdentityLocked(identity Session) {
	c.session.SessionID = identity.SessionID
	c.session.UID = identity.UID
}

func (c *VeniceClient) currentSession() Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

func (c *VeniceClient) mintTokenUncached(ctx context.Context, force bool) (string, error) {
	return c.mintTokenUncachedDirect(ctx, force, nil)
}

func (c *VeniceClient) mintTokenUncachedDirect(ctx context.Context, force bool, source *credentialSnapshot) (string, error) {
	c.mu.Lock()
	session := c.session
	c.mu.Unlock()
	if session.SessionID == "" || session.UID == "" {
		if err := c.ensureIdentity(ctx, &session); err != nil {
			return "", err
		}
		c.mu.Lock()
		c.mergeIdentityLocked(session)
		c.mu.Unlock()
	}
	for attempt := 0; ; attempt++ {
		session = c.currentSession()
		u := c.ClerkBase + "/v1/client/sessions/" + url.PathEscape(session.SessionID) + "/tokens" + c.clerkQuery()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader("organization_id=&tab_state=focused&force_origin=true"))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.do(req, session)
		if err != nil {
			return "", err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			resp.Body.Close()
			refreshed := session
			refreshed.SessionID = ""
			if err := c.ensureIdentity(ctx, &refreshed); err != nil {
				return "", err
			}
			if refreshed.SessionID == session.SessionID || session.UID != "" && refreshed.UID != session.UID {
				return "", errors.New("signed-in account changed")
			}
			session = refreshed
			c.mu.Lock()
			c.mergeIdentityLocked(session)
			c.mu.Unlock()
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return "", fmt.Errorf("token mint failed: HTTP %d", resp.StatusCode)
		}
		var data struct {
			JWT string `json:"jwt"`
		}
		err = readBoundedStrictJSON(resp.Body, 1<<20, &data)
		resp.Body.Close()
		if err != nil || data.JWT == "" {
			return "", errors.New("token mint returned no JWT")
		}
		claims, err := jwtClaims(data.JWT)
		if err != nil {
			return "", err
		}
		c.mu.Lock()
		rotated := c.session.Client != session.Client || c.session.VeniceAuth != session.VeniceAuth
		if rotated {
			c.mu.Unlock()
			return "", errCredentialSnapshotRotated
		}
		if claims.Subject == "" || (session.UID != "" && claims.Subject != session.UID) {
			c.mu.Unlock()
			return "", errors.New("signed-in account changed")
		}
		next := c.session
		next.Access = data.JWT
		next.Expires = claims.Expires * 1000
		if source != nil {
			current := credentialSnapshot{revision: c.credentialRev, session: next, jar: c.loginJar, jarLoaded: c.loginJarLoaded, now: (*source).now, clerkBase: c.ClerkBase, apiBase: c.APIBase, clerkQuery: c.clerkQueryLocked()}
			if c.credentialRev != (*source).revision || !sameCredentialSnapshot(*source, current) {
				c.mu.Unlock()
				return "", errCredentialSnapshotRotated
			}
		}
		err = c.saveSessionValueLocked(next)
		if err == nil && source != nil {
			c.accessSource = *source
			c.accessSource.session = next
			c.accessSourceOK = true
		}
		c.mu.Unlock()
		if err != nil {
			return "", err
		}
		return data.JWT, nil
	}
}

type jwtClaimSet struct {
	Subject string `json:"sub"`
	Expires int64  `json:"exp"`
}

func jwtClaims(token string) (jwtClaimSet, error) {
	var claims jwtClaimSet
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, errors.New("malformed JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, err
	}
	if len(payload) > 1<<20 {
		return claims, errors.New("JWT claims too large")
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, err
	}
	if claims.Expires <= 0 {
		return claims, errors.New("JWT has no expiry")
	}
	return claims, nil
}

func (c *VeniceClient) attestationToken(ctx context.Context, session Session) (string, error) {
	c.mu.Lock()
	if err := c.reconcileExpiringCredentialsLocked(); err != nil {
		c.mu.Unlock()
		return "", err
	}
	snapshot := credentialSnapshot{revision: c.credentialRev, session: session, jar: cloneLoginCookieJar(c.loginJar), jarLoaded: c.loginJarLoaded}
	c.mu.Unlock()
	return c.attestationTokenSnapshot(ctx, snapshot)
}

func (c *VeniceClient) attestationTokenSnapshot(ctx context.Context, snapshot credentialSnapshot) (string, error) {
	now := c.now()
	if completeChatSnapshot(snapshot) && !snapshot.now.IsZero() {
		now = snapshot.now
	}
	c.mu.Lock()
	if err := c.reconcileExpiringCredentialsAtLocked(now); err != nil {
		c.mu.Unlock()
		return "", err
	}
	if c.credentialRev != snapshot.revision {
		c.mu.Unlock()
		return "", errCredentialSnapshotRotated
	}
	if snapshot.jarLoaded {
		if err := validateCredentialCookieScope(snapshot.jar.Cookies, c.ClerkBase, c.APIBase, snapshot.session.SessionID, now); err != nil {
			c.mu.Unlock()
			return "", err
		}
	}
	if c.attestation != "" && c.attExpires.After(now) && c.attRevision == snapshot.revision && (!completeChatSnapshot(snapshot) || c.attSourceOK && sameCredentialSnapshot(snapshot, c.attSource)) {
		value := c.attestation
		c.mu.Unlock()
		return value, nil
	}
	if c.attFlight != nil {
		if c.attFlight.revision != snapshot.revision {
			c.mu.Unlock()
			return "", errCredentialSnapshotRotated
		}
		flight := c.attFlight
		c.mu.Unlock()
		select {
		case <-flight.done:
			c.mu.Lock()
			if err := c.reconcileExpiringCredentialsLocked(); err != nil {
				c.mu.Unlock()
				return "", err
			}
			current := c.credentialRev == snapshot.revision
			c.mu.Unlock()
			if !current {
				return "", errCredentialSnapshotRotated
			}
			return flight.value, flight.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	flight := &tokenCall{done: make(chan struct{}), revision: snapshot.revision, source: snapshot}
	c.attFlight = flight
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.APIBase+"/api/app/user/client_attestation/mint", bytes.NewReader([]byte(`{"env":{}}`)))
	if err == nil {
		req.Header.Set("Content-Type", "application/json")
		var resp *http.Response
		resp, err = c.doSnapshot(req, snapshot)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var data struct {
					Token string `json:"token"`
				}
				if decodeErr := readBoundedStrictJSON(resp.Body, 1<<20, &data); decodeErr == nil && data.Token != "" {
					now = c.now()
					c.mu.Lock()
					if c.credentialRev != snapshot.revision {
						flight.err = errCredentialSnapshotRotated
					} else {
						c.attestation = data.Token
						c.attExpires = now.Add(5 * time.Minute)
						c.attRevision = snapshot.revision
						c.attSource = snapshot
						c.attSourceOK = completeChatSnapshot(snapshot)
						flight.value = data.Token
					}
					c.mu.Unlock()
				} else {
					// Attestation is optional; an empty/unreadable successful response means no token.
					flight.value = ""
				}
			} else {
				// Attestation is optional on some routes/accounts.
				flight.value = ""
			}
		}
	}
	if flight.err == nil {
		flight.err = err
	}
	if flight.err != nil {
		flight.value = ""
	}
	c.mu.Lock()
	close(flight.done)
	c.attFlight = nil
	c.mu.Unlock()
	return flight.value, flight.err
}

func (c *VeniceClient) Chat(ctx context.Context, body UpstreamRequest) (io.ReadCloser, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if _, err := c.loadSession(); err != nil {
		return nil, err
	}
	forceMint := false
	for attempt := 0; attempt < 3; attempt++ {
		c.chatMu.Lock()
		snapshot, req, err := c.prepareChat(ctx, payload, forceMint)
		forceMint = false
		c.chatMu.Unlock()
		if err != nil {
			if errors.Is(err, errCredentialSnapshotRotated) {
				forceMint = true
				continue
			}
			return nil, err
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		resp, err = c.captureResponse(req, resp, snapshot)
		if err != nil {
			if errors.Is(err, errCredentialSnapshotRotated) {
				forceMint = true
				continue
			}
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && snapshot.session.Client != "" {
			resp.Body.Close()
			forceMint = true
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			defer resp.Body.Close()
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			return nil, fmt.Errorf("Venice HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
		}
		return resp.Body, nil
	}
	return nil, errCredentialSnapshotRotated
}

// prepareChat runs snapshot -> mint -> attestation -> final header construction
// while the caller holds chatMu. It returns with chatMu still held; the caller
// releases it before the final HTTP.Do. Lock order is chatMu -> c.mu, and Now is
// captured before c.mu. Direct helpers never acquire chatMu.
func (c *VeniceClient) prepareChat(ctx context.Context, payload []byte, forceMint bool) (credentialSnapshot, *http.Request, error) {
	snapshot, err := c.currentCredentialSnapshot()
	if err != nil {
		return credentialSnapshot{}, nil, err
	}
	access, err := c.mintTokenSnapshot(ctx, forceMint, snapshot)
	if err != nil {
		return credentialSnapshot{}, nil, err
	}
	attestation, err := c.attestationTokenSnapshot(ctx, snapshot)
	if err != nil {
		return credentialSnapshot{}, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, snapshot.apiBase+"/api/inference/chat/agents/ad-hoc", bytes.NewReader(payload))
	if err != nil {
		return credentialSnapshot{}, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Venice-Middleface-Version", "0.1.1128")
	ticket, err := c.prepareEmission(req, snapshot, access, attestation, true)
	if err != nil {
		return credentialSnapshot{}, nil, err
	}
	return ticket, req, nil
}
