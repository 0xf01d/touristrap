package main

import (
	"testing"
	"time"
)

func TestReview6FixStrictSelectorRejectsCredentialShapes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	root := LoginCookie{Name: "__client", Value: "root", Domain: "clerk.test", Path: "/", HostOnly: true}
	for _, test := range []struct {
		name    string
		cookies []LoginCookie
	}{
		{name: "missing", cookies: nil},
		{name: "expired root", cookies: []LoginCookie{{Name: "__client", Value: "root", Domain: "clerk.test", Path: "/", HostOnly: true, ExpiresAt: now.Add(-time.Second).UnixMilli()}}},
		{name: "non-root", cookies: []LoginCookie{{Name: "__client", Value: "root", Domain: "clerk.test", Path: "/v1", HostOnly: true}}},
		{name: "wrong host", cookies: []LoginCookie{{Name: "__client", Value: "root", Domain: "api.test", Path: "/", HostOnly: true}}},
		{name: "duplicate root", cookies: []LoginCookie{root, root}},
		{name: "same value duplicate root", cookies: []LoginCookie{root, root}},
		{name: "mixed wallet", cookies: []LoginCookie{root, {Name: "__venice-auth.session-token", Value: "wallet", Domain: "api.test", Path: "/", HostOnly: true}}},
		{name: "upstream host credential", cookies: []LoginCookie{root, {Name: "__client", Value: "upstream", Domain: "api.test", Path: "/", HostOnly: true}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			value, err := selectStrictFinishedClientCookie(test.cookies, "https://clerk.test", "https://api.test", now)
			if err == nil || value != "" {
				t.Fatalf("value=%q err=%v, want fail closed", value, err)
			}
		})
	}

	ancillary := LoginCookie{Name: "device", Value: "ancillary", Domain: "clerk.test", Path: "/v1/client", HostOnly: true}
	expiredDuplicate := root
	expiredDuplicate.Value = "expired"
	expiredDuplicate.ExpiresAt = now.Add(-time.Second).UnixMilli()
	cookies := []LoginCookie{root, ancillary, expiredDuplicate}
	value, err := selectStrictFinishedClientCookie(cookies, "https://clerk.test", "https://api.test", now)
	if err != nil || value != "root" {
		t.Fatalf("valid root plus ancillary/expired cookies: value=%q err=%v", value, err)
	}
	if err := validateChatCredentialShape(Session{Client: value, UserAgent: "agent"}, LoginCookieJar{Cookies: cookies}, true, "https://clerk.test", "https://api.test", now); err != nil {
		t.Fatalf("valid strict selector result is rejected by Chat shape validation: %v", err)
	}
	if _, err := selectStrictFinishedClientCookie([]LoginCookie{root}, "https://clerk.test\x7f", "https://api.test", now); err == nil {
		t.Fatal("malformed Clerk origin accepted")
	}
	if _, err := selectStrictFinishedClientCookie([]LoginCookie{root}, "https://clerk.test", "https://api.test\x7f", now); err == nil {
		t.Fatal("malformed API origin accepted")
	}
}
