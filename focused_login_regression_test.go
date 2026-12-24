package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestFocusedReviewPendingIdentityAndContextArePinned(t *testing.T) {
	t.Run("completion cannot replace pending account", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.factors = []map[string]any{{"strategy": "totp"}}
		f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
			switch r.URL.Path {
			case "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor":
				loginTestWriteJSON(w, map[string]any{"response": map[string]any{"status": "needs_second_factor", "created_user_id": "user-victim-A", "supported_second_factors": f.factors}})
				return true
			case "/v1/client/sign_ins/sign_in_test_123/attempt_second_factor":
				loginTestWriteJSON(w, map[string]any{"response": map[string]any{"status": "complete", "created_session_id": "sess_test_123", "created_user_id": "user-victim-B"}})
				return true
			}
			return false
		}
		f.jwt = loginTestJWT(t, "user-victim-B", time.Now().Add(time.Hour).Unix())
		if _, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.client(t).CompleteLogin(context.Background(), "123456"); err == nil || !strings.Contains(err.Error(), "account") {
			t.Fatalf("account replacement error = %v", err)
		}
	})

	t.Run("completion cannot replace request context", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		f.factors = []map[string]any{{"strategy": "totp"}}
		firstCfg := f.config()
		firstCfg.ClerkQuery = "version=first"
		firstCfg.UserAgent = "first-agent"
		f.query = "version=first"
		first, err := NewClerkLogin(firstCfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := first.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential"); err != nil {
			t.Fatal(err)
		}
		secondCfg := f.config()
		secondCfg.ClerkQuery = "version=second"
		secondCfg.UserAgent = "second-agent"
		second, err := NewClerkLogin(secondCfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := second.CompleteLogin(context.Background(), "123456"); err == nil || !strings.Contains(err.Error(), "context") {
			t.Fatalf("context replacement error = %v", err)
		}
	})
}

func TestFocusedReviewFinishLoginSelectsClerkUnexpiredCookie(t *testing.T) {
	now := time.Now()
	cookies := []LoginCookie{
		{Name: "__client", Value: "clerk-good", Domain: "clerk.test", Path: "/", HostOnly: true},
		{Name: "__client", Value: "venice-other-account", Domain: "venice.ai", Path: "/", HostOnly: true},
		{Name: "__client", Value: "expired", Domain: "clerk.test", Path: "/", HostOnly: true, ExpiresAt: now.Add(-time.Hour).UnixMilli()},
	}
	if got := selectFinishedClientCookie(cookies, "https://clerk.test", now); got != "clerk-good" {
		t.Fatalf("selected client = %q", got)
	}
}
