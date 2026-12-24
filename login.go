package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// HTTPDoer is the transport boundary used by ClerkLogin. Implementations must
// not follow redirects; ClerkLogin also rejects redirect responses it receives.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// LoginStatus describes whether login finished or needs a second factor.
type LoginStatus string

const (
	LoginStatusSuccess           LoginStatus = "success"
	LoginStatusNeedsSecondFactor LoginStatus = "needs_second_factor"

	defaultLoginMaxResponseBytes int64 = 1 << 20
	defaultLoginUserAgent              = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36"
)

// LoginConfig configures a Clerk email/password login. Browser and OS identify
// the external browser/TLS profile used by HTTP; this package does not itself
// implement browser or curl-impersonate emulation. ClerkQuery defaults to the
// package's current clerkVersion and can be overridden for protocol changes.
type LoginConfig struct {
	HTTP             HTTPDoer
	WebOrigin        string
	ClerkBase        string
	ClerkQuery       string
	SessionPath      string
	PendingStatePath string
	CookieJarPath    string
	UserAgent        string
	Browser          string
	OS               string
	MaxResponseBytes int64
	Now              func() time.Time
}

// LoginResult contains no passwords, codes, cookies, or tokens.
type LoginResult struct {
	Status           LoginStatus
	PendingStatePath string
	Strategy         string
	SafeIdentifier   string
}

// LoginCookie is the complete portable metadata for one cookie. ExpiresAt is a
// Unix timestamp in milliseconds; zero means a session cookie.
type LoginCookie struct {
	Name          string `json:"name"`
	Value         string `json:"value"`
	Domain        string `json:"domain"`
	Path          string `json:"path"`
	HostOnly      bool   `json:"hostOnly"`
	ExactHostOnly bool   `json:"exactHostOnly,omitempty"`
	Secure        bool   `json:"secure"`
	HTTPOnly      bool   `json:"httpOnly"`
	ExpiresAt     int64  `json:"expiresAt"`
}

// LoginCookieJar preserves every cookie and the external browser profile.
// Cookie values are credentials; callers must protect the containing file.
type LoginCookieJar struct {
	Version int           `json:"version"`
	Browser string        `json:"browser"`
	OS      string        `json:"os"`
	Cookies []LoginCookie `json:"cookies"`
}

// pendingLoginState deliberately excludes passwords and verification codes.
// CookieJar contains live credentials and is written only with mode 0600 in the
// existing private session directory.
type pendingLoginState struct {
	Version         int            `json:"version"`
	SignInAttemptID string         `json:"signInAttemptId"`
	Strategy        string         `json:"strategy"`
	EmailAddressID  string         `json:"emailAddressId,omitempty"`
	PhoneNumberID   string         `json:"phoneNumberId,omitempty"`
	SafeIdentifier  string         `json:"safeIdentifier,omitempty"`
	SessionPath     string         `json:"sessionPath"`
	CookieJarPath   string         `json:"cookieJarPath"`
	UserID          string         `json:"userId,omitempty"`
	Email           string         `json:"email"`
	WebOrigin       string         `json:"webOrigin"`
	ClerkBase       string         `json:"clerkBase"`
	ClerkQuery      string         `json:"clerkQuery"`
	UserAgent       string         `json:"userAgent"`
	Browser         string         `json:"browser"`
	OS              string         `json:"os"`
	CookieJar       LoginCookieJar `json:"cookieJar"`
}

// ClerkLogin performs the Venice web and Clerk sign-in protocol.
type ClerkLogin struct {
	http             HTTPDoer
	webOrigin        string
	clerkBase        string
	clerkQuery       string
	sessionPath      string
	pendingStatePath string
	cookieJarPath    string
	userAgent        string
	browser          string
	os               string
	maxResponseBytes int64
	now              func() time.Time
	removePending    func(string) error
	saveSession      func(string, Session) error
	saveJar          func(string) error
	readFile         func(string) ([]byte, error)
	removeFile       func(string) error
	lstatFile        func(string) (os.FileInfo, error)
	cookies          []LoginCookie
}

// NewClerkLogin validates configuration without performing network or file I/O.
func NewClerkLogin(cfg LoginConfig) (*ClerkLogin, error) {
	webOrigin, err := loginBaseURL(cfg.WebOrigin)
	if err != nil {
		return nil, errors.New("invalid web origin")
	}
	clerkBase, err := loginBaseURL(cfg.ClerkBase)
	if err != nil {
		return nil, errors.New("invalid Clerk base URL")
	}
	if cfg.SessionPath == "" {
		return nil, errors.New("session path is required")
	}
	query := strings.TrimPrefix(cfg.ClerkQuery, "?")
	if query == "" {
		query = strings.TrimPrefix(clerkVersion, "?")
	}
	if _, err := url.ParseQuery(query); err != nil {
		return nil, errors.New("invalid Clerk query")
	}
	if cfg.MaxResponseBytes < 0 || cfg.MaxResponseBytes > 4<<20 {
		return nil, errors.New("invalid login response limit")
	}
	maxResponse := cfg.MaxResponseBytes
	if maxResponse == 0 {
		maxResponse = defaultLoginMaxResponseBytes
	}
	userAgent := cfg.UserAgent
	if userAgent == "" {
		userAgent = defaultLoginUserAgent
	}
	httpDoer := cfg.HTTP
	if httpDoer == nil {
		httpDoer = &http.Client{}
	}
	if client, ok := httpDoer.(*http.Client); ok {
		clone := *client
		clone.Jar = nil
		clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		httpDoer = &clone
	}
	pendingPath := cfg.PendingStatePath
	if pendingPath == "" {
		pendingPath = cfg.SessionPath + ".2fa"
	}
	jarPath := cfg.CookieJarPath
	if jarPath == "" {
		jarPath = cfg.SessionPath + ".cookies.json"
	}
	if filepath.Dir(pendingPath) != filepath.Dir(cfg.SessionPath) || filepath.Dir(jarPath) != filepath.Dir(cfg.SessionPath) {
		return nil, errors.New("login state files must be in the session directory")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	browser, osName := cfg.Browser, cfg.OS
	if browser == "" {
		browser = "chrome_131"
	}
	if osName == "" {
		osName = "macos"
	}
	return &ClerkLogin{
		http:             httpDoer,
		webOrigin:        webOrigin,
		clerkBase:        clerkBase,
		clerkQuery:       query,
		sessionPath:      cfg.SessionPath,
		pendingStatePath: pendingPath,
		cookieJarPath:    jarPath,
		userAgent:        userAgent,
		browser:          browser,
		os:               osName,
		maxResponseBytes: maxResponse,
		now:              now,
		removePending:    os.Remove,
		saveSession:      SaveSession,
		readFile:         os.ReadFile,
		removeFile:       os.Remove,
		lstatFile:        os.Lstat,
	}, nil
}

func (c *ClerkLogin) finishLoginPersistence(session Session) error {
	return c.finishLoginPersistenceExpected(session, LoginCookie{})
}

// finishLoginPersistenceExpected revalidates the complete credential at each
// commit boundary when expected is nonempty. The empty expectation retains the
// old direct helper behavior for compatibility unit tests.
func (c *ClerkLogin) finishLoginPersistenceExpected(session Session, expected LoginCookie) error {
	validate := func() error {
		if expected.Name == "" {
			return nil
		}
		return c.validateExpectedFinishedRootCredential(expected)
	}
	readFile := c.readFile
	if readFile == nil {
		readFile = os.ReadFile
	}
	removeFile := c.removeFile
	if removeFile == nil {
		removeFile = os.Remove
	}
	lstatFile := c.lstatFile
	if lstatFile == nil {
		lstatFile = os.Lstat
	}
	type backup struct {
		data    []byte
		mode    os.FileMode
		existed bool
	}
	preserve := func(path string) (backup, error) {
		info, err := lstatFile(path)
		if os.IsNotExist(err) {
			return backup{}, nil
		}
		if err != nil {
			return backup{}, err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return backup{}, errors.New("credential backup is not a regular file")
		}
		data, err := readFile(path)
		if err != nil {
			return backup{}, err
		}
		return backup{data: data, mode: info.Mode().Perm(), existed: true}, nil
	}
	restore := func(path string, old backup) error {
		if !old.existed {
			if err := removeFile(path); err != nil && !os.IsNotExist(err) {
				return err
			}
			return nil
		}
		return writePrivateLoginBytes(path, old.data, old.mode)
	}
	oldJar, err := preserve(c.cookieJarPath)
	if err != nil {
		return errors.New("could not preserve login cookie jar")
	}
	oldSession, err := preserve(c.sessionPath)
	if err != nil {
		return errors.New("could not preserve login session")
	}
	if err := validate(); err != nil {
		return errors.New("Clerk root client credential changed before persistence")
	}
	saveJar := c.saveJar
	if saveJar == nil {
		saveJar = c.saveCookieJarFile
	}
	if err := saveJar(c.cookieJarPath); err != nil {
		if restoreErr := restore(c.cookieJarPath, oldJar); restoreErr != nil {
			return errors.New("could not save or restore login cookie jar")
		}
		return errors.New("could not save login cookie jar")
	}
	saveSession := c.saveSession
	if saveSession == nil {
		saveSession = SaveSession
	}
	if err := validate(); err != nil {
		jarRestoreErr := restore(c.cookieJarPath, oldJar)
		sessionRestoreErr := restore(c.sessionPath, oldSession)
		if jarRestoreErr != nil || sessionRestoreErr != nil {
			return errors.New("could not save login session or restore prior credentials")
		}
		return errors.New("Clerk root client credential changed before session persistence")
	}
	if err := saveSession(c.sessionPath, session); err != nil {
		jarRestoreErr := restore(c.cookieJarPath, oldJar)
		sessionRestoreErr := restore(c.sessionPath, oldSession)
		if jarRestoreErr != nil || sessionRestoreErr != nil {
			return errors.New("could not save login session or restore prior credentials")
		}
		return errors.New("could not save login session")
	}
	return nil
}

func (c *ClerkLogin) saveCookieJarFile(path string) error {
	return writePrivateLoginJSON(path, c.cookieJar())
}

func loginBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", errors.New("invalid base URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("invalid base URL scheme")
	}
	hostname := u.Hostname()
	ip := net.ParseIP(hostname)
	loopback := ip != nil && ip.IsLoopback()
	if u.Host == "" || (u.Scheme == "http" && !loopback) {
		return "", errors.New("plain HTTP is only allowed for loopback servers")
	}
	return strings.TrimRight(raw, "/"), nil
}

// Login starts an email/password sign-in. Passwords are used only in the
// first-factor request body and are never included in results or errors.
func (c *ClerkLogin) Login(ctx context.Context, email, password string) (LoginResult, error) {
	if email == "" || password == "" {
		return LoginResult{}, errors.New("email and password are required")
	}
	c.cookies = nil
	if err := c.bootstrap(ctx); err != nil {
		return LoginResult{}, err
	}
	var signIn clerkSignInResponse
	if err := c.clerkForm(ctx, "/v1/client/sign_ins", url.Values{"locale": {"en-US"}, "identifier": {email}}, &signIn); err != nil {
		return LoginResult{}, err
	}
	attemptID := signIn.Response.ID
	if attemptID == "" {
		attemptID = signIn.Client.SignIn.ID
	}
	if attemptID == "" {
		return LoginResult{}, errors.New("Clerk sign-in response has no attempt ID")
	}
	var verification clerkSignInResponse
	if err := c.clerkForm(ctx, "/v1/client/sign_ins/"+url.PathEscape(attemptID)+"/attempt_first_factor", url.Values{"strategy": {"password"}, "password": {password}}, &verification); err != nil {
		return LoginResult{}, err
	}
	sessionID := verification.Response.CreatedSessionID
	if verification.Response.Status == "needs_second_factor" {
		return c.prepareSecondFactor(ctx, attemptID, verification.Response, email)
	}
	if sessionID == "" {
		return LoginResult{}, errors.New("Clerk sign-in did not create a session")
	}
	if verification.Response.CreatedUserID == "" {
		return LoginResult{}, errors.New("Clerk sign-in did not identify the account")
	}
	if err := c.finishLogin(ctx, sessionID, verification.Response.CreatedUserID, email); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Status: LoginStatusSuccess}, nil
}

func (c *ClerkLogin) prepareSecondFactor(ctx context.Context, attemptID string, response struct {
	ID                     string        `json:"id"`
	Status                 string        `json:"status"`
	CreatedSessionID       string        `json:"created_session_id"`
	CreatedUserID          string        `json:"created_user_id"`
	SupportedSecondFactors []clerkFactor `json:"supported_second_factors"`
}, email string) (LoginResult, error) {
	if response.CreatedUserID == "" {
		return LoginResult{}, errors.New("Clerk second factor did not identify the account")
	}
	factor, ok := selectLoginFactor(response.SupportedSecondFactors)
	if !ok {
		return LoginResult{}, errors.New("Clerk did not offer a supported second factor")
	}
	if factor.Strategy == "email_code" || factor.Strategy == "phone_code" {
		form := url.Values{"strategy": {factor.Strategy}}
		if factor.EmailAddressID != "" {
			form.Set("email_address_id", factor.EmailAddressID)
		}
		if factor.PhoneNumberID != "" {
			form.Set("phone_number_id", factor.PhoneNumberID)
		}
		var prepared map[string]any
		if err := c.clerkForm(ctx, "/v1/client/sign_ins/"+url.PathEscape(attemptID)+"/prepare_second_factor", form, &prepared); err != nil {
			return LoginResult{}, err
		}
	}
	if _, err := c.validateFinishedCredentialShape(); err != nil {
		return LoginResult{}, err
	}
	state := pendingLoginState{
		Version: 1, SignInAttemptID: attemptID, Strategy: factor.Strategy,
		EmailAddressID: factor.EmailAddressID, PhoneNumberID: factor.PhoneNumberID,
		SafeIdentifier: factor.SafeIdentifier, SessionPath: c.sessionPath,
		CookieJarPath: c.cookieJarPath, UserID: response.CreatedUserID, Email: email,
		WebOrigin: c.webOrigin, ClerkBase: c.clerkBase, ClerkQuery: c.clerkQuery, UserAgent: c.userAgent,
		Browser: c.browser, OS: c.os, CookieJar: c.cookieJar(),
	}
	if err := writePrivateLoginJSON(c.pendingStatePath, state); err != nil {
		return LoginResult{}, errors.New("could not save pending second-factor state")
	}
	return LoginResult{
		Status: LoginStatusNeedsSecondFactor, PendingStatePath: c.pendingStatePath,
		Strategy: factor.Strategy, SafeIdentifier: factor.SafeIdentifier,
	}, nil
}

func selectLoginFactor(factors []clerkFactor) (clerkFactor, bool) {
	for _, strategy := range []string{"email_code", "totp", "phone_code"} {
		for _, factor := range factors {
			if factor.Strategy == strategy {
				return factor, true
			}
		}
	}
	return clerkFactor{}, false
}

// CompleteLogin resumes the pending sign-in from disk and submits a
// second-factor code. The code is never persisted or included in errors.
func (c *ClerkLogin) CompleteLogin(ctx context.Context, code string) (LoginResult, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return LoginResult{}, errors.New("second-factor code is required")
	}
	state, err := readPendingLoginState(c.pendingStatePath, c.sessionPath, c.cookieJarPath)
	if err != nil {
		return LoginResult{}, errors.New("pending second-factor state is missing or invalid")
	}
	if state.UserID == "" {
		return LoginResult{}, errors.New("pending second-factor state has no pinned account")
	}
	if state.SessionPath != c.sessionPath || state.CookieJarPath != c.cookieJarPath ||
		state.WebOrigin != c.webOrigin || state.ClerkBase != c.clerkBase || state.ClerkQuery != c.clerkQuery || state.UserAgent != c.userAgent {
		return LoginResult{}, errors.New("pending second-factor state targets different files or request context")
	}
	if state.CookieJar.Version != 1 || state.CookieJar.Browser == "" || state.CookieJar.OS == "" {
		return LoginResult{}, errors.New("pending second-factor cookie jar is invalid")
	}
	if err := validateLoginCookies(state.CookieJar.Cookies, c.webOrigin, c.clerkBase); err != nil {
		return LoginResult{}, errors.New("pending second-factor cookie jar is invalid")
	}
	c.browser, c.os = state.CookieJar.Browser, state.CookieJar.OS
	c.cookies = append([]LoginCookie(nil), state.CookieJar.Cookies...)
	var verification clerkSignInResponse
	if err := c.clerkForm(ctx, "/v1/client/sign_ins/"+url.PathEscape(state.SignInAttemptID)+"/attempt_second_factor", url.Values{"strategy": {state.Strategy}, "code": {code}}, &verification); err != nil {
		return LoginResult{}, err
	}
	sessionID := verification.Response.CreatedSessionID
	if sessionID == "" {
		return LoginResult{}, errors.New("second-factor attempt did not create a session")
	}
	uid := state.UserID
	if verification.Response.CreatedUserID != "" {
		if uid != "" && verification.Response.CreatedUserID != uid {
			return LoginResult{}, errors.New("signed-in account changed")
		}
		uid = verification.Response.CreatedUserID
	}
	if err := c.finishLogin(ctx, sessionID, uid, state.Email); err != nil {
		return LoginResult{}, err
	}
	removePending := c.removePending
	if removePending == nil {
		removePending = os.Remove
	}
	if err := removePending(c.pendingStatePath); err != nil && !os.IsNotExist(err) {
		return LoginResult{}, errors.New("could not clear pending second-factor state")
	}
	return LoginResult{Status: LoginStatusSuccess}, nil
}

func readPendingLoginState(path, sessionPath, cookieJarPath string) (pendingLoginState, error) {
	return readPendingLoginStateWithOps(path, sessionPath, cookieJarPath, os.Lstat, os.ReadFile)
}

func readPendingLoginStateWithOps(path, sessionPath, cookieJarPath string, lstat func(string) (os.FileInfo, error), readFile func(string) ([]byte, error)) (pendingLoginState, error) {
	var state pendingLoginState
	info, err := lstat(path)
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		return state, errors.New("pending state must be a private regular file")
	}
	if filepath.Dir(path) != filepath.Dir(sessionPath) || filepath.Dir(path) != filepath.Dir(cookieJarPath) {
		return state, errors.New("pending state is outside the session directory")
	}
	data, err := readFile(path)
	if err != nil {
		return state, err
	}
	if int64(len(data)) > defaultLoginMaxResponseBytes {
		return state, errors.New("pending state too large")
	}
	if err := decodeStrictJSON(data, &state, true); err != nil {
		return pendingLoginState{}, err
	}
	if state.Version != 1 || state.SignInAttemptID == "" || state.SessionPath == "" || state.CookieJarPath == "" || state.Email == "" {
		return pendingLoginState{}, errors.New("incomplete pending state")
	}
	switch state.Strategy {
	case "email_code", "totp", "phone_code":
	default:
		return pendingLoginState{}, errors.New("unsupported pending strategy")
	}
	return state, nil
}

func validateLoginCookies(cookies []LoginCookie, origins ...string) error {
	allowed := make(map[string]struct{}, len(origins))
	for _, raw := range origins {
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		allowed[strings.ToLower(u.Hostname())] = struct{}{}
	}
	if len(cookies) > 256 {
		return errors.New("too many cookies")
	}
	seen := make(map[string]struct{}, len(cookies))
	for _, cookie := range cookies {
		domain := strings.ToLower(strings.TrimPrefix(cookie.Domain, "."))
		if cookie.Name == "" || cookie.Value == "" || domain == "" || cookie.Path == "" || cookie.Path[0] != '/' || strings.ContainsAny(cookie.Name+cookie.Value, ";\r\n") {
			return errors.New("invalid cookie")
		}
		if cookie.HostOnly && cookie.ExactHostOnly {
			return errors.New("contradictory cookie host scope")
		}
		if _, ok := allowed[domain]; !ok {
			return errors.New("cookie domain is not an exact configured origin")
		}
		if !cookie.HostOnly && len(allowed) > 1 && !cookie.ExactHostOnly {
			return errors.New("domain cookie is not host-scoped")
		}
		key := domain + "\x00" + cookie.Path + "\x00" + cookie.Name
		if _, exists := seen[key]; exists {
			return errors.New("duplicate cookie")
		}
		seen[key] = struct{}{}
	}
	return nil
}

func (c *ClerkLogin) bootstrap(ctx context.Context) error {
	if err := c.webRequest(ctx, http.MethodGet, "/sign-in", nil, "text/html"); err != nil {
		return err
	}
	if err := c.webRequest(ctx, http.MethodGet, "/api/auth/session", nil, "application/json"); err != nil {
		return err
	}
	var environment map[string]any
	if err := c.clerkRequest(ctx, http.MethodGet, "/v1/environment", nil, &environment); err != nil {
		return err
	}
	var client map[string]any
	return c.clerkRequest(ctx, http.MethodGet, "/v1/client", nil, &client)
}

type clerkSignInResponse struct {
	Response struct {
		ID                     string        `json:"id"`
		Status                 string        `json:"status"`
		CreatedSessionID       string        `json:"created_session_id"`
		CreatedUserID          string        `json:"created_user_id"`
		SupportedSecondFactors []clerkFactor `json:"supported_second_factors"`
	} `json:"response"`
	Client struct {
		SignIn struct {
			ID string `json:"id"`
		} `json:"sign_in"`
	} `json:"client"`
}

type clerkFactor struct {
	Strategy       string `json:"strategy"`
	EmailAddressID string `json:"email_address_id"`
	PhoneNumberID  string `json:"phone_number_id"`
	SafeIdentifier string `json:"safe_identifier"`
}

func (c *ClerkLogin) clerkForm(ctx context.Context, path string, form url.Values, target any) error {
	return c.clerkRequest(ctx, http.MethodPost, path, strings.NewReader(form.Encode()), target)
}

func (c *ClerkLogin) clerkRequest(ctx context.Context, method, path string, body io.Reader, target any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.clerkBase+path+"?"+c.clerkQuery, body)
	if err != nil {
		return errors.New("could not create Clerk request")
	}
	c.setHeaders(req, true)
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return c.doJSON(req, target)
}

func (c *ClerkLogin) webRequest(ctx context.Context, method, path string, body io.Reader, contentType string) error {
	req, err := http.NewRequestWithContext(ctx, method, c.webOrigin+path, body)
	if err != nil {
		return errors.New("could not create web request")
	}
	c.setHeaders(req, false)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = c.readBounded(resp.Body)
	if err != nil {
		return errors.New("could not read web response")
	}
	return nil
}

func (c *ClerkLogin) setHeaders(req *http.Request, clerk bool) {
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Origin", c.webOrigin)
	req.Header.Set("Referer", c.webOrigin+"/")
	if clerk {
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Site", "same-site")
	}
	if value := c.cookieHeader(req.URL); value != "" {
		req.Header.Set("Cookie", value)
	}
}

func (c *ClerkLogin) cookieHeader(u *url.URL) string {
	nowMS := c.now().UnixMilli()
	cookies := make([]LoginCookie, 0, len(c.cookies))
	for _, cookie := range c.cookies {
		if cookie.ExpiresAt > 0 && cookie.ExpiresAt <= nowMS {
			continue
		}
		if !loginCookieMatchesExactHost(cookie, u) {
			continue
		}
		cookies = append(cookies, cookie)
	}
	sort.SliceStable(cookies, func(i, j int) bool { return len(cookies[i].Path) > len(cookies[j].Path) })
	parts := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		parts = append(parts, cookie.Name+"="+cookie.Value)
	}
	return strings.Join(parts, "; ")
}

func loginCookieMatchesExactHost(cookie LoginCookie, u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	domain := strings.ToLower(strings.TrimPrefix(cookie.Domain, "."))
	if host != domain {
		return false
	}
	return loginCookieMatches(cookie, u)
}

func loginCookieMatches(cookie LoginCookie, u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	domain := strings.ToLower(strings.TrimPrefix(cookie.Domain, "."))
	if cookie.HostOnly {
		if host != domain {
			return false
		}
	} else if host != domain && !strings.HasSuffix(host, "."+domain) {
		return false
	}
	path := cookie.Path
	if path == "" {
		path = "/"
	}
	if u.Path != path && !strings.HasPrefix(u.Path, strings.TrimRight(path, "/")+"/") {
		return false
	}
	return !cookie.Secure || u.Scheme == "https"
}

func (c *ClerkLogin) do(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctxErr := req.Context().Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, errors.New("login HTTP request failed")
	}
	if resp == nil || resp.Body == nil {
		return nil, errors.New("login HTTP transport returned an invalid response")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		return nil, errors.New("login redirect refused")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, fmt.Errorf("login HTTP status %d", resp.StatusCode)
	}
	if err := c.captureCookies(req.URL, resp); err != nil {
		resp.Body.Close()
		return nil, errors.New("login response contained an invalid cookie")
	}
	return resp, nil
}

func (c *ClerkLogin) captureCookies(u *url.URL, resp *http.Response) error {
	for _, parsed := range resp.Cookies() {
		if err := c.captureCookie(u, parsed); err != nil {
			return err
		}
	}
	return nil
}

func (c *ClerkLogin) captureCookie(u *url.URL, parsed *http.Cookie) error {
	if parsed.Name == "" || strings.ContainsAny(parsed.Name, "=;\r\n") || strings.ContainsAny(parsed.Value, ";\r\n") {
		return errors.New("invalid cookie")
	}
	domain := parsed.Domain
	hostOnly := domain == ""
	if hostOnly {
		domain = u.Hostname()
	} else {
		domain = strings.TrimPrefix(strings.ToLower(domain), ".")
		host := strings.ToLower(u.Hostname())
		if domain != host {
			return errors.New("parent-domain cookies are not accepted")
		}
	}
	path := parsed.Path
	if path == "" || path[0] != '/' {
		path = loginDefaultCookiePath(u.Path)
	}
	deleted := parsed.MaxAge < 0 || (!parsed.Expires.IsZero() && !parsed.Expires.After(c.now()))
	if parsed.Value == "" && !deleted {
		return errors.New("empty cookie value")
	}
	expires := int64(0)
	if deleted {
		expires = -1
	} else if parsed.MaxAge > 0 {
		expires = c.now().Add(time.Duration(parsed.MaxAge) * time.Second).UnixMilli()
	} else if !parsed.Expires.IsZero() {
		expires = parsed.Expires.UnixMilli()
	}
	cookie := LoginCookie{
		Name: parsed.Name, Value: parsed.Value, Domain: domain, Path: path,
		HostOnly: hostOnly, ExactHostOnly: !hostOnly, Secure: parsed.Secure, HTTPOnly: parsed.HttpOnly, ExpiresAt: expires,
	}
	c.cookies = deleteLoginCookie(c.cookies, cookie)
	if deleted {
		return nil
	}
	c.cookies = append(c.cookies, cookie)
	return nil
}

func loginDefaultCookiePath(requestPath string) string {
	if requestPath == "" || requestPath[0] != '/' || requestPath == "/" {
		return "/"
	}
	if index := strings.LastIndex(requestPath, "/"); index > 0 {
		return requestPath[:index]
	}
	return "/"
}

func deleteLoginCookie(cookies []LoginCookie, target LoginCookie) []LoginCookie {
	kept := cookies[:0]
	for _, cookie := range cookies {
		if cookie.Name != target.Name || !strings.EqualFold(cookie.Domain, target.Domain) || cookie.Path != target.Path {
			kept = append(kept, cookie)
		}
	}
	return kept
}

func (c *ClerkLogin) readBounded(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, c.maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > c.maxResponseBytes {
		return nil, errors.New("login response too large")
	}
	return data, nil
}

func (c *ClerkLogin) doJSON(req *http.Request, target any) error {
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := c.readBounded(resp.Body)
	if err != nil {
		return errors.New("could not read Clerk response")
	}
	if err := decodeStrictJSON(data, target, false); err != nil {
		return errors.New("Clerk returned invalid JSON")
	}
	return nil
}

func selectFinishedClientCookie(cookies []LoginCookie, clerkBase string, now time.Time) string {
	clerkURL, _ := url.Parse(clerkBase + "/v1/client")
	selected := ""
	for _, cookie := range cookies {
		if cookie.Name == "__client" && cookie.Value != "" && !cookie.Expired(now) && loginCookieMatchesExactHost(cookie, clerkURL) {
			selected = cookie.Value
		}
	}
	return selected
}

// selectStrictFinishedRootCredential uses the legacy selection order only to
// propose a candidate. Chat's complete-shape validator is the authority:
// duplicate, non-root, wrong-host, and mixed Clerk/wallet credentials fail closed.
func selectStrictFinishedRootCredential(cookies []LoginCookie, clerkBase, apiBase string, now time.Time) (LoginCookie, error) {
	clerkURL, clerkErr := url.Parse(strings.TrimRight(clerkBase, "/") + "/v1/client")
	apiURL, apiErr := url.Parse(strings.TrimRight(apiBase, "/") + "/api/inference/chat/agents/ad-hoc")
	if clerkErr != nil || apiErr != nil || clerkURL.Hostname() == "" || apiURL.Hostname() == "" {
		return LoginCookie{}, errors.New("Clerk login returned an unsupported client cookie shape")
	}
	var selected LoginCookie
	for _, cookie := range cookies {
		if cookie.Name == "__client" && cookie.Value != "" && !cookie.Expired(now) && loginCookieMatchesExactHost(cookie, clerkURL) {
			selected = cookie
		}
	}
	session := Session{Client: selected.Value, UserAgent: "login"}
	jar := LoginCookieJar{Cookies: append([]LoginCookie(nil), cookies...)}
	if err := validateChatCredentialShape(session, jar, true, clerkBase, apiBase, now); err != nil {
		return LoginCookie{}, errors.New("Clerk login returned an unsupported client cookie shape")
	}
	return selected, nil
}

func selectStrictFinishedClientCookie(cookies []LoginCookie, clerkBase, apiBase string, now time.Time) (string, error) {
	selected, err := selectStrictFinishedRootCredential(cookies, clerkBase, apiBase, now)
	return selected.Value, err
}

// finishedRootCredential validates the complete login shape and returns the
// exact live root credential selected for Clerk requests.
func (c *ClerkLogin) finishedRootCredential() (LoginCookie, error) {
	selected, err := selectStrictFinishedRootCredential(c.cookies, c.clerkBase, c.clerkBase, c.now())
	if err != nil {
		return LoginCookie{}, err
	}
	// Startup applies this validation to the complete persisted jar, including
	// expired entries and cookies on the web origin. Reject anything it cannot
	// load rather than reporting a successful but unusable login.
	if err := validateLoginCookies(c.cookies, c.webOrigin, c.clerkBase); err != nil {
		return LoginCookie{}, errors.New("Clerk login returned an invalid cookie jar")
	}
	return selected, nil
}

// validateExpectedFinishedRootCredential samples the clock once and checks the
// exact touch credential's presence, value, metadata, expiry, and complete jar
// validity immediately before a persistence commit.
func (c *ClerkLogin) validateExpectedFinishedRootCredential(expected LoginCookie) error {
	now := c.now()
	present := false
	matchedNameAndValue := false
	for _, cookie := range c.cookies {
		if cookie.Name != expected.Name || cookie.Value != expected.Value {
			continue
		}
		matchedNameAndValue = true
		// Struct equality additionally checks domain, path, host scope,
		// Secure, HTTPOnly, and expiry metadata.
		if cookie == expected {
			present = true
			break
		}
	}
	if !present {
		if matchedNameAndValue {
			return errors.New("Clerk root client credential metadata changed before persistence")
		}
		return errors.New("Clerk root client credential missing or rotated before persistence")
	}
	if expected.Expired(now) {
		return errors.New("Clerk root client credential expired before persistence")
	}
	if _, err := selectStrictFinishedRootCredential(c.cookies, c.clerkBase, c.clerkBase, now); err != nil {
		return err
	}
	jar := c.cookieJar()
	if jar.Version != 1 || jar.Browser == "" || jar.OS == "" {
		return errors.New("Clerk login returned an invalid cookie jar")
	}
	if err := validateLoginCookies(c.cookies, c.webOrigin, c.clerkBase); err != nil {
		return errors.New("Clerk login returned an invalid cookie jar")
	}
	return nil
}

func (c *ClerkLogin) validateFinishedCredentialShape() (string, error) {
	// ClerkLogin has no API-base setting. Using ClerkBase for both origins is
	// conservative here: Chat counts every live credential cookie, so any
	// additional API/upstream-host __client still makes the shape ambiguous.
	selected, err := c.finishedRootCredential()
	return selected.Value, err
}

func (c *ClerkLogin) finishLogin(ctx context.Context, sessionID, uid, email string) error {
	finishCredential, err := c.finishedRootCredential()
	if err != nil {
		return err
	}
	if err := c.webRequest(ctx, http.MethodPost, "/sign-in/continue", bytes.NewReader([]byte("[]")), "text/plain;charset=UTF-8"); err != nil {
		return err
	}
	touchCredential, err := c.finishedRootCredential()
	if err != nil {
		return err
	}
	if touchCredential != finishCredential {
		return errors.New("Clerk root client credential changed before touch")
	}
	var touched struct {
		Response struct {
			LastActiveToken struct {
				JWT string `json:"jwt"`
			} `json:"last_active_token"`
		} `json:"response"`
	}
	if err := c.clerkForm(ctx, "/v1/client/sessions/"+url.PathEscape(sessionID)+"/touch", url.Values{"active_organization_id": {""}, "intent": {"select_session"}}, &touched); err != nil {
		return err
	}
	token := touched.Response.LastActiveToken.JWT
	if token == "" {
		return errors.New("Clerk touch response has no session token")
	}
	claims, err := jwtClaims(token)
	if err != nil {
		return errors.New("Clerk returned an invalid session token")
	}
	if claims.Subject == "" || (uid != "" && claims.Subject != uid) {
		return errors.New("signed-in account changed")
	}
	uid = claims.Subject
	clientCredential, err := c.finishedRootCredential()
	if err != nil {
		return err
	}
	// The touch JWT was issued for touchCredential. Never pair it with a root
	// credential rotated, deleted, or replaced while finishing the login.
	if clientCredential != touchCredential {
		return errors.New("Clerk root client credential changed during touch")
	}
	return c.finishLoginPersistenceExpected(Session{
		Client: clientCredential.Value, UserAgent: c.userAgent, SessionID: sessionID,
		UID: uid, Email: email, Access: token, Expires: claims.Expires * 1000,
	}, touchCredential)
}

func (c *ClerkLogin) cookieJar() LoginCookieJar {
	cookies := append([]LoginCookie(nil), c.cookies...)
	sort.Slice(cookies, func(i, j int) bool {
		if cookies[i].Domain != cookies[j].Domain {
			return cookies[i].Domain < cookies[j].Domain
		}
		if cookies[i].Path != cookies[j].Path {
			return cookies[i].Path < cookies[j].Path
		}
		return cookies[i].Name < cookies[j].Name
	})
	return LoginCookieJar{Version: 1, Browser: c.browser, OS: c.os, Cookies: cookies}
}

func (c *ClerkLogin) saveCookieJar(path string) error {
	return writePrivateLoginJSON(path, c.cookieJar())
}

type loginStateFile interface {
	Name() string
	Write([]byte) (int, error)
	Sync() error
	Close() error
	Chmod(os.FileMode) error
}

type loginStateOps struct {
	lstat      func(string) (os.FileInfo, error)
	marshal    func(any) ([]byte, error)
	createTemp func(string, string) (loginStateFile, error)
	remove     func(string) error
	rename     func(string, string) error
}

func defaultLoginStateOps() loginStateOps {
	return loginStateOps{
		lstat:   os.Lstat,
		marshal: json.Marshal,
		createTemp: func(dir, pattern string) (loginStateFile, error) {
			return os.CreateTemp(dir, pattern)
		},
		remove: os.Remove,
		rename: os.Rename,
	}
}

func writePrivateLoginBytes(path string, data []byte, mode os.FileMode) error {
	ops := defaultLoginStateOps()
	ops.marshal = func(any) ([]byte, error) { return data, nil }
	if err := writePrivateLoginJSONWithOps(path, json.RawMessage(data), ops); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func writePrivateLoginJSON(path string, value any) error {
	return writePrivateLoginJSONWithOps(path, value, defaultLoginStateOps())
}

func writePrivateLoginJSONWithOps(path string, value any, ops loginStateOps) error {
	dir := filepath.Dir(path)
	info, err := ops.lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
		return errors.New("login state parent must be a private real directory")
	}
	data, err := ops.marshal(value)
	if err != nil {
		return err
	}
	file, err := ops.createTemp(dir, ".login-state-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := file.Name()
	ok := false
	defer func() {
		_ = file.Close()
		if !ok {
			_ = ops.remove(temporaryPath)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := ops.rename(temporaryPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}
