package main

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestFocusedReviewRejectsPublicSuffixAndCrossOriginCookies(t *testing.T) {
	login := &ClerkLogin{now: time.Now, webOrigin: "https://venice.ai", clerkBase: "https://clerk.venice.ai"}
	from, _ := url.Parse("https://clerk.venice.ai/v1/client")
	if err := login.captureCookie(from, &http.Cookie{Name: "__client", Value: "secret", Domain: "ai", Path: "/", Secure: true}); err == nil {
		t.Fatal("public suffix cookie accepted")
	}
	if err := validateLoginCookies([]LoginCookie{{Name: "__client", Value: "secret", Domain: "venice.ai", Path: "/"}}, "https://venice.ai", "https://clerk.venice.ai", "https://outerface.venice.ai"); err == nil {
		t.Fatal("cross-origin parent domain accepted")
	}
}

func TestFocusedReviewEpochAndEmptyCookiesAreDeletedNotPersisted(t *testing.T) {
	resp := http.Response{Header: http.Header{"Set-Cookie": []string{"a=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/v1"}}}
	parsed := resp.Cookies()[0]
	u, _ := url.Parse("https://clerk.test/v1/client")
	login := &ClerkLogin{now: time.Now, webOrigin: "https://venice.ai", clerkBase: "https://clerk.test"}
	login.cookies = []LoginCookie{{Name: "a", Value: "old", Domain: "clerk.test", Path: "/v1", HostOnly: true}}
	if err := login.captureCookie(u, parsed); err != nil {
		t.Fatal(err)
	}
	if len(login.cookies) != 0 || login.cookieHeader(u) != "" {
		t.Fatalf("epoch deletion left cookies: %+v", login.cookies)
	}
	if err := login.captureCookie(u, &http.Cookie{Name: "empty", Value: "", Path: "/"}); err == nil {
		t.Fatal("empty non-deletion cookie accepted")
	}

	client := NewVeniceClient("", "https://clerk.test", "https://outerface.venice.ai", nil)
	client.loginJarLoaded = true
	client.loginJar.Cookies = []LoginCookie{{Name: "a", Value: "old", Domain: "clerk.test", Path: "/v1", HostOnly: true}}
	client.mu.Lock()
	changed := client.captureLoginCookie(u, parsed)
	client.mu.Unlock()
	if !changed || len(client.loginJar.Cookies) != 0 {
		t.Fatalf("upstream epoch deletion failed: changed=%v cookies=%+v", changed, client.loginJar.Cookies)
	}
}
