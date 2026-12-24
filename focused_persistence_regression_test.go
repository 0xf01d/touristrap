package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestFocusedReviewLoginPersistenceDoesNotPartiallyCommit(t *testing.T) {
	t.Run("session failure removes new jar", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		client := f.client(t)
		client.saveSession = func(string, Session) error { return errors.New("injected session failure") }
		_, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
		if err == nil || !strings.Contains(err.Error(), "save login session") {
			t.Fatalf("login error = %v", err)
		}
		if _, statErr := os.Stat(f.sessionPath); !os.IsNotExist(statErr) {
			t.Fatalf("partial session exists: %v", statErr)
		}
		if _, statErr := os.Stat(f.sessionPath + ".cookies.json"); !os.IsNotExist(statErr) {
			t.Fatalf("partial jar exists: %v", statErr)
		}
	})

	t.Run("jar failure leaves no session", func(t *testing.T) {
		f := newFakeLoginProtocol(t)
		client := f.client(t)
		client.saveJar = func(string) error { return errors.New("injected jar failure") }
		_, err := client.Login(context.Background(), "person@example.test", "test-password-not-a-real-credential")
		if err == nil || !strings.Contains(err.Error(), "save login cookie jar") {
			t.Fatalf("login error = %v", err)
		}
		if _, statErr := os.Stat(f.sessionPath); !os.IsNotExist(statErr) {
			t.Fatalf("partial session exists: %v", statErr)
		}
	})
}
