package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Closing review7 probe: bind synthetic JWTs to the exact __client cookie that
// authenticated their issuance. A successful login must survive normal startup
// and emit one generation, not merely pass structural shape validation.
func review7GenerationJWT(t *testing.T, subject, generation string, expires int64) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload, err := json.Marshal(map[string]any{"sub": subject, "generation": generation, "exp": expires})
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".synthetic"
}

func review7TokenGeneration(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("malformed synthetic token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Generation string `json:"generation"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Generation
}

func review7CookieValue(header, name string) string {
	for _, part := range strings.Split(header, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && kv[0] == name {
			return kv[1]
		}
	}
	return ""
}

// Run a successful login (direct or 2FA) through the real persisted files,
// normal startup and Chat. The fake token endpoint binds every JWT to the exact
// cookie generation presented on that mint request.
func TestReview7ClosingSuccessfulLoginsStartAndChat(t *testing.T) {
	for _, secondFactor := range []bool{false, true} {
		t.Run(fmt.Sprintf("secondFactor=%v", secondFactor), func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			f := newFakeLoginProtocol(t)
			if secondFactor {
				f.factors = []map[string]any{{"strategy": "totp"}}
			}
			// Keep one root generation throughout touch so the touch JWT and
			// persisted root cookie are the same generation.
			f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/v1/client/sessions/sess_test_123/touch" {
					return false
				}
				generation := review7CookieValue(r.Header.Get("Cookie"), "__client")
				f.jwt = review7GenerationJWT(t, "user_test_123", generation, now.Add(time.Hour).Unix())
				loginTestWriteJSON(w, map[string]any{"response": map[string]any{"last_active_token": map[string]any{"jwt": f.jwt}}})
				return true
			}
			cfg := f.config()
			cfg.Now = func() time.Time { return now }
			login, err := NewClerkLogin(cfg)
			if err != nil {
				t.Fatal(err)
			}
			result, err := login.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
			if err != nil {
				t.Fatal(err)
			}
			if secondFactor {
				if result.Status != LoginStatusNeedsSecondFactor {
					t.Fatalf("pending status=%q", result.Status)
				}
				second, err := NewClerkLogin(cfg)
				if err != nil {
					t.Fatal(err)
				}
				result, err = second.CompleteLogin(context.Background(), "123456")
				if err != nil {
					t.Fatal(err)
				}
			}
			if result.Status != LoginStatusSuccess {
				t.Fatalf("login status=%q", result.Status)
			}
			saved, err := LoadSession(f.sessionPath)
			if err != nil {
				t.Fatal(err)
			}
			if got := review7TokenGeneration(t, saved.Access); got != saved.Client {
				t.Fatalf("saved generation mismatch cookie=%q jwt=%q", saved.Client, got)
			}

			var chats, mints atomic.Int32
			var chatCookie, chatAuth string
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/client/sessions/sess_test_123/tokens":
					mints.Add(1)
					generation := review7CookieValue(r.Header.Get("Cookie"), "__client")
					jwt := review7GenerationJWT(t, "user_test_123", generation, now.Add(time.Hour).Unix())
					loginTestWriteJSON(w, map[string]any{"jwt": jwt})
				case "/api/app/user/client_attestation/mint":
					generation := review7CookieValue(r.Header.Get("Cookie"), "__client")
					loginTestWriteJSON(w, map[string]any{"token": "attestation-for-" + generation})
				case "/api/inference/chat/agents/ad-hoc":
					chats.Add(1)
					chatCookie, chatAuth = r.Header.Get("Cookie"), r.Header.Get("Authorization")
					_, _ = io.WriteString(w, "ok")
				default:
					http.NotFound(w, r)
				}
			}))
			defer api.Close()
			upstream := NewVeniceClient(f.sessionPath, api.URL, api.URL, api.Client())
			upstream.Now = func() time.Time { return now }
			if err := loadOptionalLoginJar(upstream, f.sessionPath, f.web.URL, api.URL); err != nil {
				t.Fatalf("startup rejected successful login: %v", err)
			}
			body, err := upstream.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
			if body != nil {
				body.Close()
			}
			if err != nil {
				t.Fatalf("Chat rejected successful login: %v", err)
			}
			cookieGeneration := review7CookieValue(chatCookie, "__client")
			jwtGeneration := review7TokenGeneration(t, strings.TrimPrefix(chatAuth, "Bearer "))
			if chats.Load() != 1 || cookieGeneration == "" || cookieGeneration != jwtGeneration {
				t.Fatalf("mismatched successful-login Chat: chats=%d cookie=%q jwt=%q", chats.Load(), cookieGeneration, jwtGeneration)
			}
			fmt.Printf("REVIEW7 VALID secondFactor=%v startup=ok chats=%d mints=%d generation=%q tuple=matched\n", secondFactor, chats.Load(), mints.Load(), cookieGeneration)
		})
	}
}

func TestReview7ClosingTouchRotationFailsClosedAndPreservesPriorFiles(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := newFakeLoginProtocol(t)
	oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
	jwtBefore := review7GenerationJWT(t, "user_test_123", "cookie-client", now.Add(time.Hour).Unix())
	f.jwt = jwtBefore
	var touchCookie string
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/client/sessions/sess_test_123/touch" {
			return false
		}
		touchCookie = r.Header.Get("Cookie")
		// The JWT authenticates cookie-client. Rotating the response root to
		// cookie-final must not persist that JWT with the new generation.
		w.Header().Add("Set-Cookie", "__client=cookie-final; Path=/; HttpOnly")
		loginTestWriteJSON(w, map[string]any{"response": map[string]any{"last_active_token": map[string]any{"jwt": jwtBefore}}})
		return true
	}
	cfg := f.config()
	cfg.Now = func() time.Time { return now }
	login, err := NewClerkLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := login.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err == nil || result.Status == LoginStatusSuccess {
		t.Fatalf("post-touch root rotation succeeded: result=%q err=%v", result.Status, err)
	}
	if got := review7CookieValue(touchCookie, "__client"); got != "cookie-client" {
		t.Fatalf("touch request generation=%q, want cookie-client", got)
	}
	review6RequireLoginFileState(t, f.sessionPath, oldSession)
	review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
	fmt.Printf("REVIEW7 ROTATION rejected touchRequestGeneration=%q; prior session/jar bytes and modes preserved\n", review7CookieValue(touchCookie, "__client"))
}

// Convert the two original complete exploit reproducers to the required
// desired behavior: fail before finish/touch and preserve exact prior files.
func TestReview7ClosingOriginalCompleteDuplicatesFailClosed(t *testing.T) {
	for _, test := range []struct {
		name      string
		duplicate string
	}{
		{name: "different narrow and root", duplicate: "narrow"},
		{name: "same value narrow and root", duplicate: "cookie-client"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFakeLoginProtocol(t)
			oldSession, oldJar := review6SeedPriorLoginFiles(t, f, 0o640)
			var touches atomic.Int32
			f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path == "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor" {
					w.Header().Add("Set-Cookie", "__client="+test.duplicate+"; Path=/v1/client/sessions; HttpOnly")
				}
				if r.URL.Path == "/v1/client/sessions/sess_test_123/touch" {
					touches.Add(1)
				}
				return false
			}
			result, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
			if err == nil || result.Status == LoginStatusSuccess {
				t.Fatalf("ambiguous original login succeeded: result=%q err=%v", result.Status, err)
			}
			if touches.Load() != 0 || review6CountLoginPath(f, "/sign-in/continue") != 0 {
				t.Fatalf("original ambiguity reached finish: touches=%d continue=%d", touches.Load(), review6CountLoginPath(f, "/sign-in/continue"))
			}
			review6RequireLoginFileState(t, f.sessionPath, oldSession)
			review6RequireLoginFileState(t, f.sessionPath+".cookies.json", oldJar)
			fmt.Printf("REVIEW7 ORIGINAL duplicate=%q rejected before continue/touch; prior bytes/modes preserved\n", test.duplicate)
		})
	}
}
