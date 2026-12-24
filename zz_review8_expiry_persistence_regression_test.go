package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Review8 persistence-boundary regressions. All credentials and servers are
// synthetic loopback fixtures; no live account or external network is used.
type review8ExpiryFixture struct {
	f             *fakeLoginProtocol
	login         *ClerkLogin
	base          time.Time
	current       time.Time
	secondFactor  bool
	seedPrior     bool
	pendingPath   string
	oldSession    review6LoginFileState
	oldJar        review6LoginFileState
	pendingBefore review6LoginFileState
}

func review8ExpiryInstallRoot(t *testing.T, f *fakeLoginProtocol, base time.Time, expiring bool) {
	t.Helper()
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/v1/client":
			cookie := "__client=cookie-client; Path=/; HttpOnly"
			if expiring {
				cookie += "; Max-Age=3600"
			}
			w.Header().Add("Set-Cookie", cookie)
			loginTestWriteJSON(w, map[string]any{"client": "test"})
			return true
		case "/v1/client/sessions/sess_test_123/touch":
			generation := review7CookieValue(r.Header.Get("Cookie"), "__client")
			jwt := review7GenerationJWT(t, "user_test_123", generation, base.Add(3*time.Hour).Unix())
			loginTestWriteJSON(w, map[string]any{"response": map[string]any{"last_active_token": map[string]any{"jwt": jwt}}})
			return true
		}
		return false
	}
}

func newReview8ExpiryFixture(t *testing.T, secondFactor, seedPrior, expiring bool) *review8ExpiryFixture {
	t.Helper()
	fx := &review8ExpiryFixture{
		f: newFakeLoginProtocol(t), base: time.Unix(1_800_000_000, 0),
		secondFactor: secondFactor, seedPrior: seedPrior,
	}
	fx.current = fx.base
	if secondFactor {
		fx.f.factors = []map[string]any{{"strategy": "totp"}}
	}
	review8ExpiryInstallRoot(t, fx.f, fx.base, expiring)
	cfg := fx.f.config()
	cfg.Now = func() time.Time { return fx.current }
	login, err := NewClerkLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fx.login = login
	if secondFactor {
		result, loginErr := login.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
		if loginErr != nil || result.Status != LoginStatusNeedsSecondFactor {
			t.Fatalf("pending result=%q err=%v", result.Status, loginErr)
		}
		fx.pendingPath = result.PendingStatePath
		fx.pendingBefore = review6ReadLoginFileState(t, fx.pendingPath)
		if seedPrior {
			fx.oldSession, fx.oldJar = review6SeedPriorLoginFiles(t, fx.f, 0o640)
		}
		fx.login, err = NewClerkLogin(cfg)
		if err != nil {
			t.Fatal(err)
		}
	} else if seedPrior {
		fx.oldSession, fx.oldJar = review6SeedPriorLoginFiles(t, fx.f, 0o640)
	}
	return fx
}

func (fx *review8ExpiryFixture) run() (LoginResult, error) {
	if fx.secondFactor {
		return fx.login.CompleteLogin(context.Background(), "123456")
	}
	return fx.login.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
}

func (fx *review8ExpiryFixture) mutateRoot(mutation string) {
	if mutation == "startup-profile" {
		fx.login.browser = ""
		return
	}
	if mutation == "deletion" {
		kept := fx.login.cookies[:0]
		for _, cookie := range fx.login.cookies {
			if cookie.Name != "__client" || cookie.Path != "/" {
				kept = append(kept, cookie)
			}
		}
		fx.login.cookies = kept
		return
	}
	for i := range fx.login.cookies {
		cookie := &fx.login.cookies[i]
		if cookie.Name != "__client" || cookie.Path != "/" {
			continue
		}
		switch mutation {
		case "rotation":
			cookie.Value = "cookie-rotated"
		case "metadata":
			cookie.HTTPOnly = !cookie.HTTPOnly
		case "shape":
			fx.login.cookies = append(fx.login.cookies, LoginCookie{Name: "__client", Value: "narrow", Domain: cookie.Domain, Path: "/v1/client/sessions", HostOnly: true})
		case "startup-jar":
			for i := range fx.login.cookies {
				if fx.login.cookies[i].Name == "clerk_ancillary" {
					fx.login.cookies[i].Domain = "invalid.example"
				}
			}
		}
	}
}

func (fx *review8ExpiryFixture) requirePriorFiles(t *testing.T) {
	t.Helper()
	if fx.seedPrior {
		review6RequireLoginFileState(t, fx.f.sessionPath, fx.oldSession)
		review6RequireLoginFileState(t, fx.f.sessionPath+".cookies.json", fx.oldJar)
	} else {
		for _, path := range []string{fx.f.sessionPath, fx.f.sessionPath + ".cookies.json"} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("failed login created %s: %v", path, err)
			}
		}
	}
	if fx.secondFactor {
		review6RequireLoginFileState(t, fx.pendingPath, fx.pendingBefore)
	}
}

func TestReview8ExpiryBeforeSessionCommitRestoresJarDirectAnd2FA(t *testing.T) {
	for _, secondFactor := range []bool{false, true} {
		for _, mutation := range []string{"expiry", "rotation", "deletion", "metadata", "shape", "startup-jar", "startup-profile"} {
			for _, seedPrior := range []bool{false, true} {
				t.Run(fmt.Sprintf("secondFactor=%v/%s/prior=%v", secondFactor, mutation, seedPrior), func(t *testing.T) {
					fx := newReview8ExpiryFixture(t, secondFactor, seedPrior, true)
					jarCalls, sessionCalls := 0, 0
					fx.login.saveJar = func(path string) error {
						jarCalls++
						if err := fx.login.saveCookieJarFile(path); err != nil {
							return err
						}
						if mutation == "expiry" {
							fx.current = fx.base.Add(2 * time.Hour)
						} else {
							fx.mutateRoot(mutation)
						}
						return nil
					}
					fx.login.saveSession = func(path string, session Session) error {
						sessionCalls++
						return SaveSession(path, session)
					}
					result, err := fx.run()
					if err == nil || result.Status == LoginStatusSuccess {
						t.Fatalf("pre-session %s succeeded: result=%q err=%v", mutation, result.Status, err)
					}
					if jarCalls != 1 || sessionCalls != 0 {
						t.Fatalf("pre-session %s commits jar=%d session=%d", mutation, jarCalls, sessionCalls)
					}
					fx.requirePriorFiles(t)
				})
			}
		}
	}
}

func TestReview8ExpectedCredentialRejectsExactExpiryDeadline(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	expected := LoginCookie{Name: "__client", Value: "cookie-client", Domain: "clerk.test", Path: "/", HostOnly: true, ExpiresAt: now.UnixMilli()}
	login := &ClerkLogin{
		now: func() time.Time { return now }, webOrigin: "https://clerk.test", clerkBase: "https://clerk.test",
		browser: "chrome_test", os: "test-os", cookies: []LoginCookie{expected},
	}
	if err := login.validateExpectedFinishedRootCredential(expected); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("root accepted at exact expiry deadline: %v", err)
	}
	expected.ExpiresAt = now.Add(time.Millisecond).UnixMilli()
	login.cookies = []LoginCookie{expected}
	if err := login.validateExpectedFinishedRootCredential(expected); err != nil {
		t.Fatalf("root rejected one millisecond before deadline: %v", err)
	}
	rotated := expected
	rotated.Value = "cookie-rotated"
	login.cookies = []LoginCookie{rotated}
	if err := login.validateExpectedFinishedRootCredential(expected); err == nil || !strings.Contains(err.Error(), "missing or rotated") {
		t.Fatalf("rotated root error = %v", err)
	}
	metadata := expected
	metadata.HTTPOnly = true
	login.cookies = []LoginCookie{metadata}
	if err := login.validateExpectedFinishedRootCredential(expected); err == nil || !strings.Contains(err.Error(), "metadata changed") {
		t.Fatalf("same-value metadata replacement error = %v", err)
	}
}

func TestReview8PreSessionRejectionKeepsRollbackError(t *testing.T) {
	fx := newReview8ExpiryFixture(t, false, false, true)
	fx.login.saveJar = func(path string) error {
		if err := fx.login.saveCookieJarFile(path); err != nil {
			return err
		}
		fx.current = fx.base.Add(2 * time.Hour)
		if err := SaveSession(fx.login.sessionPath, Session{Client: "partial", UserAgent: "partial"}); err != nil {
			t.Fatal(err)
		}
		return nil
	}
	fx.login.removeFile = func(path string) error {
		if path == fx.login.sessionPath {
			return errors.New("injected restore failure")
		}
		return os.Remove(path)
	}
	result, err := fx.run()
	if err == nil || result.Status == LoginStatusSuccess || !strings.Contains(err.Error(), "restore prior credentials") {
		t.Fatalf("pre-session rollback error weakened: result=%q err=%v", result.Status, err)
	}
}

func TestReview8ValidNonExpiringPersistenceControlDirectAnd2FA(t *testing.T) {
	for _, secondFactor := range []bool{false, true} {
		t.Run(fmt.Sprintf("secondFactor=%v", secondFactor), func(t *testing.T) {
			fx := newReview8ExpiryFixture(t, secondFactor, true, false)
			result, err := fx.run()
			if err != nil || result.Status != LoginStatusSuccess {
				t.Fatalf("valid non-expiring login result=%q err=%v", result.Status, err)
			}
			review8RequireStartupChat(t, fx.f, fx.current)
			if fx.secondFactor {
				if _, statErr := os.Stat(fx.pendingPath); !os.IsNotExist(statErr) {
					t.Fatalf("successful login did not clear pending state: %v", statErr)
				}
			}
		})
	}
}

func TestReview8ExpiryBeforeJarCommitFailsClosedDirectAnd2FA(t *testing.T) {
	for _, secondFactor := range []bool{false, true} {
		for _, mutation := range []string{"expiry", "rotation", "metadata"} {
			for _, seedPrior := range []bool{false, true} {
				t.Run(fmt.Sprintf("secondFactor=%v/%s/prior=%v", secondFactor, mutation, seedPrior), func(t *testing.T) {
					fx := newReview8ExpiryFixture(t, secondFactor, seedPrior, true)
					jarCalls := 0
					fx.login.lstatFile = func(path string) (os.FileInfo, error) {
						if path == fx.login.cookieJarPath {
							if mutation == "expiry" {
								fx.current = fx.base.Add(2 * time.Hour)
							} else {
								fx.mutateRoot(mutation)
							}
						}
						return os.Lstat(path)
					}
					fx.login.saveJar = func(path string) error {
						jarCalls++
						return fx.login.saveCookieJarFile(path)
					}
					result, err := fx.run()
					if err == nil || result.Status == LoginStatusSuccess {
						t.Fatalf("pre-jar %s succeeded: result=%q err=%v", mutation, result.Status, err)
					}
					if jarCalls != 0 {
						t.Fatalf("pre-jar %s reached jar commit %d times", mutation, jarCalls)
					}
					fx.requirePriorFiles(t)
				})
			}
		}
	}
}
