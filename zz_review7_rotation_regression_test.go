package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"
)

// A touch JWT authenticates the exact root __client generation sent on that
// request. Any change to that credential before persistence must fail closed;
// parsing JWT claims cannot prove which cookie generation issued the token.
func TestReview7TouchRootCredentialChangeFailsClosed(t *testing.T) {
	for _, secondFactor := range []bool{false, true} {
		for _, test := range []struct {
			name   string
			cookie string
		}{
			{name: "rotation", cookie: "__client=cookie-final; Path=/; HttpOnly"},
			{name: "deletion", cookie: "__client=; Path=/; Max-Age=0; HttpOnly"},
			{name: "same-value path replacement", cookie: "__client=cookie-client; Path=/v1/client/sessions; HttpOnly"},
			{name: "same-value root metadata replacement", cookie: "__client=cookie-client; Path=/; HttpOnly; Max-Age=7200"},
		} {
			t.Run(fmt.Sprintf("secondFactor=%v/%s", secondFactor, test.name), func(t *testing.T) {
				now := time.Unix(1_800_000_000, 0)
				f := newFakeLoginProtocol(t)
				if secondFactor {
					f.factors = []map[string]any{{"strategy": "totp"}}
				}
				cfg := f.config()
				cfg.Now = func() time.Time { return now }
				client, err := NewClerkLogin(cfg)
				if err != nil {
					t.Fatal(err)
				}
				var result LoginResult
				var oldSession, oldJar review6LoginFileState
				var pendingBefore review6LoginFileState
				pendingPath := ""
				if secondFactor {
					result, err = client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
					if err != nil || result.Status != LoginStatusNeedsSecondFactor {
						t.Fatalf("pending login: result=%q err=%v", result.Status, err)
					}
					pendingPath = result.PendingStatePath
					pendingBefore = review6ReadLoginFileState(t, pendingPath)
					oldSession, oldJar = review6SeedPriorLoginFiles(t, f, 0o640)
					client, err = NewClerkLogin(cfg)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					oldSession, oldJar = review6SeedPriorLoginFiles(t, f, 0o640)
				}
				var touchGeneration string
				f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path != "/v1/client/sessions/sess_test_123/touch" {
						return false
					}
					touchGeneration = review7CookieValue(r.Header.Get("Cookie"), "__client")
					w.Header().Add("Set-Cookie", test.cookie)
					jwt := review7GenerationJWT(t, "user_test_123", touchGeneration, now.Add(time.Hour).Unix())
					loginTestWriteJSON(w, map[string]any{"response": map[string]any{"last_active_token": map[string]any{"jwt": jwt}}})
					return true
				}
				if secondFactor {
					result, err = client.CompleteLogin(context.Background(), "123456")
				} else {
					result, err = client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
				}
				if err == nil || result.Status == LoginStatusSuccess {
					t.Fatalf("post-touch credential change succeeded: result=%q err=%v", result.Status, err)
				}
				if touchGeneration != "cookie-client" {
					t.Fatalf("touch generation=%q, want cookie-client", touchGeneration)
				}
				review6RequireLoginFileState(t, f.sessionPath, oldSession)
				review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
				if secondFactor {
					review6RequireLoginFileState(t, pendingPath, pendingBefore)
				}
			})
		}
	}
}

func TestReview7FinishRootCredentialChangeFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name   string
		web    bool
		cookie string
	}{
		{name: "continue rotation", web: true, cookie: "__client=cookie-final; Path=/; HttpOnly"},
		{name: "touch same-value root replacement", cookie: "__client=cookie-client; Path=/; HttpOnly; Max-Age=7200"},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			f := newFakeLoginProtocol(t)
			oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
			cfg := f.config()
			cfg.Now = func() time.Time { return now }
			client, err := NewClerkLogin(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if test.web {
				f.webHook = func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path != "/sign-in/continue" {
						return false
					}
					w.Header().Add("Set-Cookie", test.cookie)
					_, _ = io.WriteString(w, "continue-response")
					return true
				}
			} else {
				f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path != "/v1/client/sessions/sess_test_123/touch" {
						return false
					}
					w.Header().Add("Set-Cookie", test.cookie)
					loginTestWriteJSON(w, map[string]any{"response": map[string]any{"last_active_token": map[string]any{"jwt": f.jwt}}})
					return true
				}
			}
			result, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
			if err == nil || result.Status == LoginStatusSuccess {
				t.Fatalf("credential change during finish succeeded: result=%q err=%v", result.Status, err)
			}
			review6RequireLoginFileState(t, f.sessionPath, oldSession)
			review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
		})
	}
}

func TestReview7TouchRootCredentialChangePreservesAbsentPriorFiles(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/client/sessions/sess_test_123/touch" {
			return false
		}
		w.Header().Add("Set-Cookie", "__client=cookie-final; Path=/; HttpOnly")
		loginTestWriteJSON(w, map[string]any{"response": map[string]any{"last_active_token": map[string]any{"jwt": f.jwt}}})
		return true
	}
	result, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err == nil || result.Status == LoginStatusSuccess {
		t.Fatalf("rotation succeeded without prior files: result=%q err=%v", result.Status, err)
	}
	for _, path := range []string{f.sessionPath, f.sessionPath + ".cookies.json"} {
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("failed rotation created %s: %v", path, statErr)
		}
	}
}
