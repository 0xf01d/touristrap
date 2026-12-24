package main

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoginBlockerDirectLoginRequiresPinnedMatchingAccount(t *testing.T) {
	for _, test := range []struct {
		name      string
		createdID string
		subject   string
	}{
		{name: "missing created user", createdID: "", subject: "user-victim-B"},
		{name: "created user and JWT subject differ", createdID: "user-expected-A", subject: "user-victim-B"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFakeLoginProtocol(t)
			f.jwt = loginTestJWT(t, test.subject, time.Now().Add(time.Hour).Unix())
			f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/v1/client/sign_ins/sign_in_test_123/attempt_first_factor" {
					return false
				}
				loginTestWriteJSON(w, map[string]any{"response": map[string]any{
					"status": "complete", "created_session_id": "sess_test_123", "created_user_id": test.createdID,
				}})
				return true
			}
			result, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
			if err == nil || !strings.Contains(err.Error(), "account") {
				t.Fatalf("login result=%q err=%v, want account consistency error", result.Status, err)
			}
			if _, statErr := os.Stat(f.sessionPath); !os.IsNotExist(statErr) {
				t.Fatalf("failed login saved a session: %v", statErr)
			}
			if _, statErr := os.Stat(f.sessionPath + ".cookies.json"); !os.IsNotExist(statErr) {
				t.Fatalf("failed login saved a cookie jar: %v", statErr)
			}
		})
	}
}

func TestLoginBlockerDirectLoginAcceptsExactPinnedAccount(t *testing.T) {
	f := newFakeLoginProtocol(t)
	result, err := f.client(t).Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
	if err != nil || result.Status != LoginStatusSuccess {
		t.Fatalf("valid direct login result=%q err=%v", result.Status, err)
	}
	session, err := LoadSession(f.sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if session.UID != "user_test_123" || session.Email != "person@example.test" {
		t.Fatalf("valid direct login saved wrong account: %+v", session)
	}
}
