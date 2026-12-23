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

type VeniceClient struct {
	SessionPath string
	ClerkBase   string
	APIBase     string
	HTTP        *http.Client
	Now         func() time.Time

	mu          sync.Mutex
	session     Session
	loaded      bool
	tokenFlight *tokenCall
	attFlight   *tokenCall
	attestation string
	attExpires  time.Time
}

type tokenCall struct {
	done  chan struct{}
	value string
	err   error
}

func NewVeniceClient(sessionPath, clerkBase, apiBase string, httpClient *http.Client) *VeniceClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Minute}
	}
	return &VeniceClient{SessionPath: sessionPath, ClerkBase: strings.TrimRight(clerkBase, "/"), APIBase: strings.TrimRight(apiBase, "/"), HTTP: httpClient, Now: time.Now}
}

func (c *VeniceClient) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *VeniceClient) loadSession() (Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded {
		return c.session, nil
	}
	s, err := LoadSession(c.SessionPath)
	if err != nil {
		return Session{}, err
	}
	c.session, c.loaded = s, true
	return s, nil
}

func (c *VeniceClient) saveSessionLocked() error {
	return SaveSession(c.SessionPath, c.session)
}

func (c *VeniceClient) do(req *http.Request, session Session) (*http.Response, error) {
	req.Header.Set("User-Agent", session.UserAgent)
	req.Header.Set("Origin", "https://venice.ai")
	req.Header.Set("Referer", "https://venice.ai/")
	req.Header.Set("Cookie", sessionCookie(session))
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	c.captureCookies(resp)
	return resp, nil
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
	changed := false
	for _, raw := range resp.Header.Values("Set-Cookie") {
		for _, item := range []struct {
			name string
			dst  *string
		}{{"__client", &c.session.Client}, {"__venice-auth.session-token", &c.session.VeniceAuth}} {
			if !strings.HasPrefix(raw, item.name+"=") {
				continue
			}
			value := strings.SplitN(strings.TrimPrefix(raw, item.name+"="), ";", 2)[0]
			if value != "" && value != *item.dst {
				*item.dst = value
				changed = true
			}
		}
	}
	if changed && c.loaded {
		_ = c.saveSessionLocked()
	}
}

func (c *VeniceClient) ensureIdentity(ctx context.Context, session *Session) error {
	if session.VeniceAuth != "" && session.Client == "" {
		return errors.New("wallet session identity lookup is not implemented")
	}
	u := c.ClerkBase + "/v1/client" + clerkVersion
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&data); err != nil {
		return err
	}
	sessions := append(data.Response.Sessions, data.Client.Sessions...)
	var chosen *clerkSession
	for i := range sessions {
		if sessions[i].Status != "active" {
			continue
		}
		if session.UID != "" {
			if sessions[i].User.ID == session.UID {
				chosen = &sessions[i]
				break
			}
			continue
		}
		if chosen == nil {
			chosen = &sessions[i]
		}
	}
	if chosen == nil {
		if session.UID != "" {
			return errors.New("signed-in account changed")
		}
		return errors.New("no active Venice session")
	}
	session.SessionID = chosen.ID
	session.UID = chosen.User.ID
	return nil
}

type clerkSession struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	User   struct {
		ID string `json:"id"`
	} `json:"user"`
}

func (c *VeniceClient) mintToken(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	session := c.session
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
	if !force && session.Access != "" && session.Expires > c.now().Add(15*time.Second).UnixMilli() {
		access := session.Access
		c.mu.Unlock()
		return access, nil
	}
	if c.tokenFlight != nil {
		flight := c.tokenFlight
		c.mu.Unlock()
		select {
		case <-flight.done:
			return flight.value, flight.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	flight := &tokenCall{done: make(chan struct{})}
	c.tokenFlight = flight
	c.mu.Unlock()

	flight.value, flight.err = c.mintTokenUncached(ctx, force)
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
	c.mu.Lock()
	session := c.session
	c.mu.Unlock()
	if session.SessionID == "" {
		if err := c.ensureIdentity(ctx, &session); err != nil {
			return "", err
		}
		c.mu.Lock()
		c.mergeIdentityLocked(session)
		c.mu.Unlock()
	}
	for attempt := 0; ; attempt++ {
		session = c.currentSession()
		u := c.ClerkBase + "/v1/client/sessions/" + url.PathEscape(session.SessionID) + "/tokens" + clerkVersion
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
			if err := c.ensureIdentity(ctx, &session); err != nil {
				return "", err
			}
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
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&data)
		resp.Body.Close()
		if err != nil || data.JWT == "" {
			return "", errors.New("token mint returned no JWT")
		}
		claims, err := jwtClaims(data.JWT)
		if err != nil {
			return "", err
		}
		if session.UID != "" && claims.Subject != "" && claims.Subject != session.UID {
			return "", errors.New("signed-in account changed")
		}
		c.mu.Lock()
		c.session.Access = data.JWT
		c.session.Expires = claims.Expires * 1000
		err = c.saveSessionLocked()
		c.mu.Unlock()
		return data.JWT, err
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
	if c.attestation != "" && c.attExpires.After(c.now()) {
		value := c.attestation
		c.mu.Unlock()
		return value, nil
	}
	if c.attFlight != nil {
		flight := c.attFlight
		c.mu.Unlock()
		select {
		case <-flight.done:
			return flight.value, flight.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	flight := &tokenCall{done: make(chan struct{})}
	c.attFlight = flight
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.APIBase+"/api/app/user/client_attestation/mint", bytes.NewReader([]byte(`{"env":{}}`)))
	if err == nil {
		req.Header.Set("Content-Type", "application/json")
		var resp *http.Response
		resp, err = c.do(req, session)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var data struct {
					Token string `json:"token"`
				}
				if decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&data); decodeErr == nil && data.Token != "" {
					c.mu.Lock()
					c.attestation = data.Token
					c.attExpires = c.now().Add(5 * time.Minute)
					c.mu.Unlock()
					flight.value = data.Token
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
	flight.err = err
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
	session, err := c.loadSession()
	if err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		access, err := c.mintToken(ctx, attempt > 0)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.APIBase+"/api/inference/chat/agents/ad-hoc", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Venice-Middleface-Version", "0.1.1128")
		req.Header.Set("X-Venice-Request-Timestamp-Ms", fmt.Sprint(c.now().UnixMilli()))
		if access != "" {
			req.Header.Set("Authorization", "Bearer "+access)
		}
		attestation, attErr := c.attestationToken(ctx, c.currentSession())
		if attErr != nil {
			return nil, attErr
		}
		if attestation != "" {
			req.Header.Set("X-Venice-Client-Attestation", attestation)
		}
		resp, err := c.do(req, c.currentSession())
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && session.Client != "" {
			resp.Body.Close()
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			defer resp.Body.Close()
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			return nil, fmt.Errorf("Venice HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
		}
		return resp.Body, nil
	}
}
