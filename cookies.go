package main

import (
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var errAmbiguousCredentialPaths = errors.New("ambiguous path-scoped signed-in credentials")
var errUnsupportedCredentialShape = errors.New("unsupported signed-in credential shape")

// validateChatCredentialShape is intentionally called only by Chat preparation
// and final emission. Direct do/mint/attestation compatibility helpers retain
// their existing accepted shapes and single-flight behavior.
func validateChatCredentialShape(session Session, jar LoginCookieJar, jarLoaded bool, clerkBase, apiBase string, now time.Time) error {
	if session.UserAgent == "" || session.Client != "" && session.VeniceAuth != "" || session.Client == "" && session.VeniceAuth == "" {
		return errUnsupportedCredentialShape
	}
	if !jarLoaded {
		return nil
	}
	clerkURL, clerkErr := url.Parse(strings.TrimRight(clerkBase, "/") + "/v1/client")
	apiURL, apiErr := url.Parse(strings.TrimRight(apiBase, "/") + "/api/inference/chat/agents/ad-hoc")
	if clerkErr != nil || apiErr != nil || clerkURL.Hostname() == "" || apiURL.Hostname() == "" {
		return errUnsupportedCredentialShape
	}
	var clients, wallets []LoginCookie
	for _, cookie := range jar.Cookies {
		if cookie.Expired(now) || cookie.Value == "" {
			continue
		}
		switch cookie.Name {
		case "__client":
			clients = append(clients, cookie)
		case "__venice-auth.session-token":
			wallets = append(wallets, cookie)
		}
	}
	if len(clients) != 0 && len(wallets) != 0 || len(clients) > 1 || len(wallets) > 1 {
		return errUnsupportedCredentialShape
	}
	if session.Client != "" {
		if len(clients) != 1 || clients[0].Path != "/" || !loginCookieMatchesExactHost(clients[0], clerkURL) || clients[0].Value != session.Client {
			return errUnsupportedCredentialShape
		}
		// A split-host replay of the Clerk client cookie to the API host is
		// structurally impossible here: the check above already requires
		// loginCookieMatchesExactHost(clients[0], clerkURL), which fixes
		// lower(cookie.Domain) == lower(clerkURL.Hostname()). Exact-host
		// matching then makes loginCookieMatchesExactHost(clients[0], apiURL)
		// true only when lower(apiURL.Hostname()) equals the same domain, which
		// implies EqualFold(clerk, api) and contradicts a split-host setup.
		// Emission is independently protected by cookieHeaderFromJarAt, which
		// only includes cookies whose exact host matches the request URL.
	} else if len(wallets) != 1 || wallets[0].Path != "/" || !loginCookieMatchesExactHost(wallets[0], apiURL) || wallets[0].Value != session.VeniceAuth {
		return errUnsupportedCredentialShape
	}
	return nil
}

// matchingLoginCookies returns unexpired exact-host cookies for name and u.
func matchingLoginCookies(cookies []LoginCookie, name string, u *url.URL, now time.Time) []LoginCookie {
	matched := make([]LoginCookie, 0, len(cookies))
	for _, cookie := range cookies {
		if cookie.Name == name && cookie.Value != "" && !cookie.Expired(now) && loginCookieMatchesExactHost(cookie, u) {
			matched = append(matched, cookie)
		}
	}
	sort.SliceStable(matched, func(i, j int) bool {
		return len(matched[i].Path) > len(matched[j].Path)
	})
	return matched
}

// selectedLoginCookie picks the value of the named cookie that applies to u.
// Path length ordering mirrors RFC 6265: the most specific path wins, so a
// stale broader-path cookie cannot shadow a freshly rotated narrower one.
// Matching is exact-host: a Domain cookie captured on one host never replays
// to a subdomain or sibling origin.
func selectedLoginCookie(cookies []LoginCookie, name string, u *url.URL, now time.Time) string {
	matched := matchingLoginCookies(cookies, name, u, now)
	if len(matched) == 0 {
		return ""
	}
	return matched[0].Value
}

// validateCredentialCookieScope rejects same-name credentials whose values can
// differ between any Clerk/API request URLs used in one credential generation.
// Cookie ordering cannot prove which value authenticated a minted JWT, so this
// case fails closed instead of emitting a mixed credential generation.
func validateCredentialCookieScope(cookies []LoginCookie, clerkBase, apiBase, sessionID string, now time.Time) error {
	clerkURL, clerkErr := url.Parse(strings.TrimRight(clerkBase, "/") + "/v1/client")
	apiURL, apiErr := url.Parse(strings.TrimRight(apiBase, "/") + "/api/inference/chat/agents/ad-hoc")
	if clerkErr != nil || apiErr != nil {
		return nil // Existing origin validation reports malformed endpoints.
	}
	urls := []*url.URL{clerkURL, apiURL}
	if sessionID == "" {
		sessionID = "session"
	}
	if sessionURL, err := url.Parse(strings.TrimRight(clerkBase, "/") + "/v1/client/sessions/" + url.PathEscape(sessionID) + "/tokens"); err == nil {
		urls = append(urls, sessionURL)
	}
	if attestationURL, err := url.Parse(strings.TrimRight(apiBase, "/") + "/api/app/user/client_attestation/mint"); err == nil {
		urls = append(urls, attestationURL)
	}
	for _, name := range []string{"__client", "__venice-auth.session-token"} {
		for _, host := range []string{clerkURL.Hostname(), apiURL.Hostname()} {
			value := ""
			present, applicable := 0, 0
			for _, u := range urls {
				if !strings.EqualFold(u.Hostname(), host) {
					continue
				}
				applicable++
				matched := matchingLoginCookies(cookies, name, u, now)
				if len(matched) > 1 {
					return errAmbiguousCredentialPaths
				}
				if len(matched) == 0 {
					continue
				}
				present++
				selected := matched[0].Value
				if value == "" {
					value = selected
				} else if selected != value {
					return errAmbiguousCredentialPaths
				}
			}
			if present != 0 && present != applicable {
				return errAmbiguousCredentialPaths
			}
		}
	}
	return nil
}

// reconcileSessionCookiesLocked derives the scalar session credentials from
// the complete jar for the exact configured Clerk/API request URLs. The caller
// must hold c.mu. A malformed configured origin clears the corresponding
// scalar instead of retaining a stale value.
func (c *VeniceClient) reconcileSessionCookiesLocked(session Session) Session {
	return c.reconcileSessionCookiesAtLocked(session, c.now())
}

func (c *VeniceClient) reconcileSessionCookiesAtLocked(session Session, now time.Time) Session {
	clerkURL, clerkErr := url.Parse(strings.TrimRight(c.ClerkBase, "/") + "/v1/client")
	apiURL, apiErr := url.Parse(strings.TrimRight(c.APIBase, "/") + "/api/inference/chat/agents/ad-hoc")
	if clerkErr == nil {
		session.Client = selectedLoginCookie(c.loginJar.Cookies, "__client", clerkURL, now)
	} else {
		session.Client = ""
	}
	if apiErr == nil {
		session.VeniceAuth = selectedLoginCookie(c.loginJar.Cookies, "__venice-auth.session-token", apiURL, now)
	} else {
		session.VeniceAuth = ""
	}
	return session
}

func cloneLoginCookieJar(jar LoginCookieJar) LoginCookieJar {
	jar.Cookies = append([]LoginCookie(nil), jar.Cookies...)
	return jar
}

func equalLoginCookieJars(a, b LoginCookieJar) bool {
	if a.Version != b.Version || a.Browser != b.Browser || a.OS != b.OS || len(a.Cookies) != len(b.Cookies) {
		return false
	}
	for i := range a.Cookies {
		if a.Cookies[i] != b.Cookies[i] {
			return false
		}
	}
	return true
}

// LoadLoginCookieJar loads the complete cookie jar produced by ClerkLogin.
// It is optional: existing scalar session files continue to work without it.
func (c *VeniceClient) LoadLoginCookieJar(path string, origins ...string) error {
	return c.loadLoginCookieJarWithReadFile(path, os.ReadFile, origins...)
}

func (c *VeniceClient) loadLoginCookieJarWithReadFile(path string, readFile func(string) ([]byte, error), origins ...string) error {
	now := c.now()
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		return errors.New("login cookie jar must be a private regular file")
	}
	if filepath.Dir(path) != filepath.Dir(c.SessionPath) {
		return errors.New("login cookie jar must be in the session directory")
	}
	data, err := readFile(path)
	if err != nil {
		return err
	}
	if len(data) > int(defaultLoginMaxResponseBytes) {
		return errors.New("login cookie jar too large")
	}
	var jar LoginCookieJar
	if err := decodeStrictJSON(data, &jar, true); err != nil {
		return errors.New("invalid login cookie jar")
	}
	if jar.Version != 1 || jar.Browser == "" || jar.OS == "" {
		return errors.New("unsupported login cookie jar")
	}
	if err := validateLoginCookies(jar.Cookies, origins...); err != nil {
		return errors.New("login cookie jar contains an invalid cookie")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loginJar = jar
	c.loginJarLoaded = true
	c.loginJarPath = path
	c.loginJarErr = nil
	if !c.loaded {
		session, err := LoadSession(c.SessionPath)
		if err != nil {
			return err
		}
		c.session = session
		c.loaded = true
	}
	beforeLoad := c.session
	oldRevision := c.credentialRev
	oldAccessSource, oldAccessSourceOK := c.accessSource, c.accessSourceOK
	oldAttestation, oldAttExpires, oldAttRevision := c.attestation, c.attExpires, c.attRevision
	oldAttSource, oldAttSourceOK := c.attSource, c.attSourceOK
	c.session = c.reconcileSessionCookiesAtLocked(beforeLoad, now)
	retainAccess := beforeLoad.Client == c.session.Client && beforeLoad.VeniceAuth == c.session.VeniceAuth && c.persistedAccessSupportedLocked(beforeLoad, now)
	if !retainAccess {
		c.session.Access = ""
		c.session.Expires = 0
	}
	c.markCredentialsChangedLocked()
	if retainAccess {
		c.session.Access = beforeLoad.Access
		c.session.Expires = beforeLoad.Expires
		c.accessSource = credentialSnapshot{revision: c.credentialRev, session: c.session, jar: cloneLoginCookieJar(jar), jarLoaded: true, now: now, clerkBase: c.ClerkBase, apiBase: c.APIBase, clerkQuery: c.clerkQueryLocked()}
		c.accessSourceOK = true
	}
	if c.session != beforeLoad {
		if err := c.saveSessionLocked(); err != nil {
			c.session = beforeLoad
			c.credentialRev = oldRevision
			c.accessSource, c.accessSourceOK = oldAccessSource, oldAccessSourceOK
			c.attestation, c.attExpires, c.attRevision = oldAttestation, oldAttExpires, oldAttRevision
			c.attSource, c.attSourceOK = oldAttSource, oldAttSourceOK
			return err
		}
	}
	return nil
}

// Expired reports whether a login cookie should no longer be sent. Zero is a
// session cookie; negative timestamps represent deletion at/before the epoch.
func (c LoginCookie) Expired(now time.Time) bool {
	return c.ExpiresAt != 0 && c.ExpiresAt <= now.UnixMilli()
}

// cookieHeaderForRequest applies domain, path, Secure and expiry rules to the
// complete jar, falling back to the scalar session cookie when no jar is loaded.
func (c *VeniceClient) cookieHeaderForRequest(u *url.URL, session Session) string {
	c.mu.Lock()
	jarLoaded := c.loginJarLoaded
	jar := cloneLoginCookieJar(c.loginJar)
	c.mu.Unlock()
	if !jarLoaded {
		return c.scalarCookieHeader(u, session)
	}
	return c.cookieHeaderFromJar(u, jar)
}

// cookieHeaderFromJar builds the Cookie header from an immutable jar snapshot
// using exact-host matching so no cookie replays to a subdomain.
func (c *VeniceClient) cookieHeaderFromJar(u *url.URL, jar LoginCookieJar) string {
	return cookieHeaderFromJarAt(u, jar, c.now())
}

func cookieHeaderFromJarAt(u *url.URL, jar LoginCookieJar, now time.Time) string {
	cookies := make([]LoginCookie, 0, len(jar.Cookies))
	for _, cookie := range jar.Cookies {
		if cookie.Expired(now) || !loginCookieMatchesExactHost(cookie, u) {
			continue
		}
		cookies = append(cookies, cookie)
	}
	sort.SliceStable(cookies, func(i, j int) bool {
		if len(cookies[i].Path) != len(cookies[j].Path) {
			return len(cookies[i].Path) > len(cookies[j].Path)
		}
		return cookies[i].Name < cookies[j].Name
	})
	parts := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		parts = append(parts, cookie.Name+"="+cookie.Value)
	}
	return strings.Join(parts, "; ")
}

func (c *VeniceClient) scalarCookieHeader(u *url.URL, session Session) string {
	host := strings.ToLower(u.Hostname())
	parts := make([]string, 0, 2)
	if clerkURL, err := url.Parse(c.ClerkBase); err == nil && host == strings.ToLower(clerkURL.Hostname()) && session.Client != "" {
		parts = append(parts, "__client="+session.Client)
	}
	wallet := false
	for _, raw := range []string{c.APIBase, "https://venice.ai"} {
		if parsed, err := url.Parse(raw); err == nil && host == strings.ToLower(parsed.Hostname()) {
			wallet = true
		}
	}
	if wallet && session.VeniceAuth != "" {
		parts = append(parts, "__venice-auth.session-token="+session.VeniceAuth)
	}
	return strings.Join(parts, "; ")
}

func (c *VeniceClient) captureLegacyCookie(u *url.URL, parsed *http.Cookie) bool {
	return c.captureLegacyCookieAt(u, parsed, c.now())
}

func (c *VeniceClient) captureLegacyCookieAt(u *url.URL, parsed *http.Cookie, now time.Time) bool {
	var dst *string
	var expectedHost string
	switch parsed.Name {
	case "__client":
		dst = &c.session.Client
		clerkURL, err := url.Parse(c.ClerkBase)
		if err != nil {
			return false
		}
		expectedHost = clerkURL.Hostname()
	case "__venice-auth.session-token":
		dst = &c.session.VeniceAuth
		apiURL, err := url.Parse(c.APIBase)
		if err != nil {
			return false
		}
		expectedHost = apiURL.Hostname()
	default:
		return false
	}
	if !strings.EqualFold(u.Hostname(), expectedHost) {
		return false
	}
	if parsed.Domain != "" && !strings.EqualFold(strings.TrimPrefix(parsed.Domain, "."), u.Hostname()) {
		return false
	}
	if parsed.Secure && !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	path := parsed.Path
	if path == "" {
		path = "/"
	}
	if path != "/" {
		return false
	}
	deleted := parsed.MaxAge < 0 || (!parsed.Expires.IsZero() && !parsed.Expires.After(now))
	if deleted {
		if *dst == "" {
			return false
		}
		*dst = ""
		return true
	}
	if parsed.Value == "" || *dst == parsed.Value {
		return false
	}
	*dst = parsed.Value
	return true
}

// captureLoginCookie merges a rotated response cookie into the complete jar.
// The caller must hold c.mu. It reports whether the jar changed. A cookie with
// an explicit Domain attribute is recorded with ExactHostOnly so it is only
// ever replayed to the exact host that set it, never to a subdomain.
func (c *VeniceClient) captureLoginCookie(u *url.URL, parsed *http.Cookie) bool {
	return c.captureLoginCookieAt(u, parsed, c.now())
}

func (c *VeniceClient) captureLoginCookieAt(u *url.URL, parsed *http.Cookie, now time.Time) bool {
	if parsed.Name == "" || strings.ContainsAny(parsed.Name+parsed.Value, ";\r\n") {
		return false
	}
	if !c.loginJarLoaded {
		return c.captureLegacyCookieAt(u, parsed, now)
	}
	domain := parsed.Domain
	hostOnly := domain == ""
	if hostOnly {
		domain = u.Hostname()
	} else {
		domain = strings.TrimPrefix(strings.ToLower(domain), ".")
		host := strings.ToLower(u.Hostname())
		if domain != host {
			return false
		}
	}
	path := parsed.Path
	if path == "" || path[0] != '/' {
		path = loginDefaultCookiePath(u.Path)
	}
	deleted := parsed.MaxAge < 0 || (!parsed.Expires.IsZero() && !parsed.Expires.After(now))
	if parsed.Value == "" && !deleted {
		return false
	}
	expires := int64(0)
	if deleted {
		expires = -1
	} else if parsed.MaxAge > 0 {
		expires = now.Add(time.Duration(parsed.MaxAge) * time.Second).UnixMilli()
	} else if !parsed.Expires.IsZero() {
		expires = parsed.Expires.UnixMilli()
	}
	cookie := LoginCookie{Name: parsed.Name, Value: parsed.Value, Domain: domain, Path: path, HostOnly: hostOnly, ExactHostOnly: !hostOnly, Secure: parsed.Secure, HTTPOnly: parsed.HttpOnly, ExpiresAt: expires}
	for _, existing := range c.loginJar.Cookies {
		if existing == cookie {
			return false
		}
	}
	before := len(c.loginJar.Cookies)
	c.loginJar.Cookies = deleteLoginCookie(c.loginJar.Cookies, cookie)
	changed := len(c.loginJar.Cookies) != before
	if !deleted {
		c.loginJar.Cookies = append(c.loginJar.Cookies, cookie)
		changed = true
	}
	return changed
}
