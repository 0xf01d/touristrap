package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSecurityMintRejectsMissingOrMismatchedJWTSubject(t *testing.T) {
	for _, test := range []struct {
		name    string
		subject string
		uid     string
	}{
		{name: "missing subject with pinned UID", subject: "", uid: "expected-user"},
		{name: "missing subject without pinned UID", subject: "", uid: ""},
		{name: "mismatched subject", subject: "other-user", uid: "expected-user"},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := `{"exp":` + fmt.Sprint(time.Now().Add(time.Hour).Unix()) + `}`
			if test.subject != "" {
				payload = `{"sub":"` + test.subject + `","exp":` + fmt.Sprint(time.Now().Add(time.Hour).Unix()) + `}`
			}
			token := "e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".signature"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jwt":"` + token + `"}`))
			}))
			defer server.Close()
			client := NewVeniceClient(privateSessionDir(t)+"/session.json", server.URL, "", server.Client())
			client.session = Session{Client: "cookie", UserAgent: "agent", SessionID: "session", UID: test.uid}
			client.loaded = true
			client.writeLoginJar = func(string, any) error { return nil }
			if _, err := client.mintToken(context.Background(), true); err == nil || !strings.Contains(err.Error(), "account") {
				t.Fatalf("mint error = %v", err)
			}
		})
	}
}

func TestSecurityFreshLoginRejectsMissingOrMismatchedUserIdentity(t *testing.T) {
	for _, test := range []struct {
		name      string
		createdID string
		subject   string
	}{
		{name: "missing created user and JWT subject", createdID: "", subject: ""},
		{name: "created user missing JWT subject", createdID: "user_test_123", subject: ""},
		{name: "created user mismatch", createdID: "user_test_123", subject: "other-user"},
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
			client := f.client(t)
			_, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
			if err == nil || !strings.Contains(err.Error(), "account") {
				t.Fatalf("login error = %v", err)
			}
		})
	}
}
