package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoginBlockerExactHostDomainCookieSurvivesCaptureAndMultiOriginRestore(t *testing.T) {
	login := &ClerkLogin{
		now:       time.Now,
		webOrigin: "https://venice.ai",
		clerkBase: "https://clerk.venice.ai",
	}
	from, _ := url.Parse("https://clerk.venice.ai/v1/environment")
	if err := login.captureCookie(from, &http.Cookie{
		Name: "ancillary", Value: "secret", Domain: "clerk.venice.ai",
		Path: "/", Secure: true, HttpOnly: true, MaxAge: 60,
	}); err != nil {
		t.Fatalf("capture exact-host Domain cookie: %v", err)
	}
	jar := login.cookieJar()
	if len(jar.Cookies) != 1 || jar.Cookies[0].HostOnly || !jar.Cookies[0].ExactHostOnly {
		t.Fatalf("capture did not preserve wire metadata and exact-host scope: %+v", jar.Cookies)
	}
	if jar.Cookies[0].Domain != "clerk.venice.ai" || !jar.Cookies[0].Secure || !jar.Cookies[0].HTTPOnly || jar.Cookies[0].ExpiresAt == 0 {
		t.Fatalf("capture lost cookie metadata: %+v", jar.Cookies[0])
	}
	data, err := json.Marshal(jar)
	if err != nil {
		t.Fatal(err)
	}
	var restored LoginCookieJar
	if err := decodeStrictJSON(data, &restored, true); err != nil {
		t.Fatalf("restore exact-host scope metadata: %v", err)
	}
	origins := []string{"https://venice.ai", "https://clerk.venice.ai", "https://outerface.venice.ai"}
	if err := validateLoginCookies(restored.Cookies, origins...); err != nil {
		t.Fatalf("captured cookie rejected by startup validation: %v", err)
	}
}

func TestLoginBlockerLegacyUnmarkedDomainCookieRemainsRejected(t *testing.T) {
	cookie := LoginCookie{Name: "ancillary", Value: "secret", Domain: "venice.ai", Path: "/", HostOnly: false}
	if err := validateLoginCookies([]LoginCookie{cookie}, "https://venice.ai", "https://clerk.venice.ai", "https://outerface.venice.ai"); err == nil {
		t.Fatal("legacy parent-domain cookie accepted")
	}
	exactButUnmarked := cookie
	exactButUnmarked.Domain = "clerk.venice.ai"
	if err := validateLoginCookies([]LoginCookie{exactButUnmarked}, "https://venice.ai", "https://clerk.venice.ai", "https://outerface.venice.ai"); err == nil {
		t.Fatal("ambiguous legacy domain cookie accepted in multi-origin jar")
	}
	contradictory := exactButUnmarked
	contradictory.HostOnly = true
	contradictory.ExactHostOnly = true
	if err := validateLoginCookies([]LoginCookie{contradictory}, "https://clerk.venice.ai"); err == nil {
		t.Fatal("contradictory cookie host scope accepted")
	}
	markedUnconfigured := cookie
	markedUnconfigured.Domain = "attacker.invalid"
	markedUnconfigured.ExactHostOnly = true
	if err := validateLoginCookies([]LoginCookie{markedUnconfigured}, "https://venice.ai", "https://clerk.venice.ai", "https://outerface.venice.ai"); err == nil {
		t.Fatal("marked cookie escaped exact configured-origin validation")
	}
}

func TestLoginBlockerMarkedNestedOriginCookieOnlyReplaysToCaptureHost(t *testing.T) {
	cookie := LoginCookie{
		Name: "ancillary", Value: "secret", Domain: "venice.ai", Path: "/",
		HostOnly: false, ExactHostOnly: true,
	}
	origins := []string{"https://venice.ai", "https://clerk.venice.ai", "https://outerface.venice.ai"}
	if err := validateLoginCookies([]LoginCookie{cookie}, origins...); err != nil {
		t.Fatalf("marked exact capture host rejected: %v", err)
	}
	login := &ClerkLogin{now: time.Now, cookies: []LoginCookie{cookie}}
	for _, raw := range []string{
		"https://clerk.venice.ai/v1/client",
		"https://sub.venice.ai/",
		"https://attacker.invalid/",
	} {
		u, _ := url.Parse(raw)
		if got := login.cookieHeader(u); got != "" {
			t.Fatalf("marked cookie replayed to %s: %q", raw, got)
		}
	}
	exact, _ := url.Parse("https://venice.ai/sign-in")
	if got := login.cookieHeader(exact); got != "ancillary=secret" {
		t.Fatalf("marked cookie missing from capture host: %q", got)
	}
}

func TestLoginBlockerPendingRestoreAndRotationPreserveExactHostScope(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.factors = []map[string]any{{"strategy": "totp"}}
	first := f.client(t)
	pending, err := first.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(pending.PendingStatePath)
	if err != nil {
		t.Fatal(err)
	}
	var state pendingLoginState
	if err := decodeStrictJSON(data, &state, true); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, cookie := range state.CookieJar.Cookies {
		if cookie.Name == "clerk_ancillary" {
			found = true
			if cookie.HostOnly || !cookie.ExactHostOnly || cookie.Domain != "127.0.0.1" || !cookie.HTTPOnly || cookie.ExpiresAt == 0 {
				t.Fatalf("pending cookie metadata = %+v", cookie)
			}
		}
	}
	if !found {
		t.Fatal("pending state omitted exact-host Domain cookie")
	}
	second := f.client(t)
	if result, err := second.CompleteLogin(context.Background(), "123456"); err != nil || result.Status != LoginStatusSuccess {
		t.Fatalf("pending restore result=%q err=%v", result.Status, err)
	}

	from, _ := url.Parse(f.clerk.URL + "/v1/client")
	if err := second.captureCookie(from, &http.Cookie{Name: "clerk_ancillary", Value: "rotated", Domain: "127.0.0.1", Path: "/v1", MaxAge: 60}); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, cookie := range second.cookies {
		if cookie.Name == "clerk_ancillary" {
			count++
			if cookie.Value != "rotated" || !cookie.ExactHostOnly {
				t.Fatalf("rotated cookie = %+v", cookie)
			}
		}
	}
	if count != 1 {
		t.Fatalf("rotation left %d ancillary cookies", count)
	}
	if err := second.captureCookie(from, &http.Cookie{Name: "clerk_ancillary", Value: "", Domain: "127.0.0.1", Path: "/v1", MaxAge: -1}); err != nil {
		t.Fatal(err)
	}
	for _, cookie := range second.cookies {
		if cookie.Name == "clerk_ancillary" {
			t.Fatalf("deleted cookie remains: %+v", cookie)
		}
	}
}

func TestLoginBlockerDomainCookieOnlyReplaysToConfiguredExactHost(t *testing.T) {
	dir := privateSessionDir(t)
	sessionPath := dir + "/session.json"
	if err := SaveSession(sessionPath, Session{Client: "old", UserAgent: "agent"}); err != nil {
		t.Fatal(err)
	}
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{
		Name: "__client", Value: "secret", Domain: "clerk.example.test",
		Path: "/", HostOnly: false, ExactHostOnly: true, Secure: true, HTTPOnly: true,
	}}}
	data, err := json.Marshal(jar)
	if err != nil {
		t.Fatal(err)
	}
	jarPath := sessionPath + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(sessionPath, "https://clerk.example.test", "https://api.example.test", nil)
	if err := client.LoadLoginCookieJar(jarPath, "https://web.example.test", "https://clerk.example.test", "https://api.example.test"); err != nil {
		t.Fatalf("load exact-host Domain cookie: %v", err)
	}
	exact, _ := url.Parse("https://clerk.example.test/v1/client")
	if got := client.cookieHeaderForRequest(exact, client.currentSession()); got != "__client=secret" {
		t.Fatalf("exact configured host cookie = %q, want __client=secret", got)
	}
	subdomain, _ := url.Parse("https://sub.clerk.example.test/v1/client")
	if got := client.cookieHeaderForRequest(subdomain, client.currentSession()); got != "" {
		t.Fatalf("cookie replayed to unconfigured subdomain: %q", got)
	}
	unconfigured, _ := url.Parse("https://clerk.example.test.evil.invalid/v1/client")
	if got := client.cookieHeaderForRequest(unconfigured, client.currentSession()); got != "" {
		t.Fatalf("cookie replayed to unconfigured host: %q", got)
	}
	if got := client.currentSession().Client; got != "secret" {
		t.Fatalf("exact configured host scalar = %q, want secret", got)
	}
}

func TestLoginBlockerSingleOriginDomainCookieCannotReplayToSubdomain(t *testing.T) {
	dir := privateSessionDir(t)
	sessionPath := dir + "/session.json"
	if err := SaveSession(sessionPath, Session{Client: "old", UserAgent: "agent"}); err != nil {
		t.Fatal(err)
	}
	jar := LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: []LoginCookie{{
		Name: "__client", Value: "secret", Domain: "clerk.example.test",
		Path: "/", HostOnly: false, Secure: true,
	}}}
	data, err := json.Marshal(jar)
	if err != nil {
		t.Fatal(err)
	}
	jarPath := sessionPath + ".cookies.json"
	if err := os.WriteFile(jarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewVeniceClient(sessionPath, "https://clerk.example.test", "https://clerk.example.test", nil)
	if err := client.LoadLoginCookieJar(jarPath, "https://clerk.example.test"); err != nil {
		t.Fatal(err)
	}
	subdomain, _ := url.Parse("https://sub.clerk.example.test/v1/client")
	if got := client.cookieHeaderForRequest(subdomain, client.currentSession()); got != "" {
		t.Fatalf("single-origin domain cookie replayed to subdomain: %q", got)
	}
}

func TestLoginBlockerLoginDomainCookieRequiresExactConfiguredHost(t *testing.T) {
	login := &ClerkLogin{
		now:       time.Now,
		webOrigin: "https://web.example.test",
		clerkBase: "https://clerk.example.test",
	}
	from, _ := url.Parse("https://clerk.example.test/v1/environment")
	if err := login.captureCookie(from, &http.Cookie{
		Name: "ancillary", Value: "secret", Domain: "clerk.example.test", Path: "/",
	}); err != nil {
		t.Fatalf("capture configured exact host: %v", err)
	}
	if got := login.cookieHeader(from); got != "ancillary=secret" {
		t.Fatalf("configured exact host cookie = %q", got)
	}
	subdomain, _ := url.Parse("https://sub.clerk.example.test/v1/environment")
	if got := login.cookieHeader(subdomain); got != "" {
		t.Fatalf("login replayed cookie to unconfigured subdomain: %q", got)
	}
}

func TestLoginBlockerRuntimeCapturePreservesExactHostDomainCookie(t *testing.T) {
	client := NewVeniceClient("", "https://clerk.example.test", "https://api.example.test", nil)
	client.loginJarLoaded = true
	from, _ := url.Parse("https://clerk.example.test/v1/client")
	client.mu.Lock()
	changed := client.captureLoginCookie(from, &http.Cookie{
		Name: "ancillary", Value: "secret", Domain: "clerk.example.test",
		Path: "/", Secure: true, HttpOnly: true, MaxAge: 60,
	})
	client.mu.Unlock()
	if !changed || len(client.loginJar.Cookies) != 1 {
		t.Fatalf("runtime capture changed=%v cookies=%+v", changed, client.loginJar.Cookies)
	}
	cookie := client.loginJar.Cookies[0]
	if cookie.HostOnly || !cookie.ExactHostOnly || cookie.Domain != "clerk.example.test" || !cookie.Secure || !cookie.HTTPOnly || cookie.ExpiresAt == 0 {
		t.Fatalf("runtime capture did not preserve wire metadata and exact-host scope: %+v", cookie)
	}
	if err := validateLoginCookies(client.loginJar.Cookies, "https://web.example.test", "https://clerk.example.test", "https://api.example.test"); err != nil {
		t.Fatalf("runtime-captured cookie rejected at startup: %v", err)
	}
}

func TestLoginBlockerLegacyMatcherStillRejectsUnrelatedHost(t *testing.T) {
	cookie := LoginCookie{Name: "ancillary", Value: "secret", Domain: "clerk.example.test", Path: "/", HostOnly: false}
	unrelated, _ := url.Parse("https://unrelated.invalid/")
	if loginCookieMatches(cookie, unrelated) {
		t.Fatal("legacy matcher accepted unrelated host")
	}
}

func TestLoginBlockerJarSaveAndRestoreFailureRemainsFailClosed(t *testing.T) {
	dir := privateSessionDir(t)
	login := &ClerkLogin{sessionPath: dir + "/session.json", cookieJarPath: dir + "/cookies.json"}
	login.saveJar = func(string) error { return errors.New("injected save failure") }
	login.removeFile = func(string) error { return errors.New("injected restore failure") }
	err := login.finishLoginPersistence(Session{})
	if err == nil || !strings.Contains(err.Error(), "could not save or restore login cookie jar") {
		t.Fatalf("persistence error = %v", err)
	}
}

func TestLoginBlockerFinishedClientCookieRequiresExactClerkHost(t *testing.T) {
	now := time.Now()
	parentOnly := []LoginCookie{
		{Name: "__client", Value: "parent", Domain: "example.test", Path: "/", HostOnly: false},
	}
	if got := selectFinishedClientCookie(parentOnly, "https://clerk.example.test", now); got != "" {
		t.Fatalf("selected parent-domain client = %q, want empty", got)
	}
	cookies := []LoginCookie{
		{Name: "__client", Value: "parent", Domain: "example.test", Path: "/", HostOnly: false},
		{Name: "__client", Value: "exact", Domain: "clerk.example.test", Path: "/", HostOnly: false, ExactHostOnly: true},
	}
	if got := selectFinishedClientCookie(cookies, "https://clerk.example.test", now); got != "exact" {
		t.Fatalf("selected client = %q, want exact", got)
	}
}
