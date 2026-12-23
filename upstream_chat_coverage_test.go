package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCoverageChatLoadSessionError(t *testing.T) {
	client := NewVeniceClient(t.TempDir()+"/missing.json", "http://clerk.test", "http://api.test", nil)
	if _, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"}); err == nil {
		t.Fatal("Chat with missing session unexpectedly succeeded")
	}
}

func TestCoverageChatMintAndAttestationErrors(t *testing.T) {
	t.Run("mint", func(t *testing.T) {
		want := errors.New("chat mint transport failure")
		httpClient := &http.Client{Transport: coverageRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, want
		})}
		client := coverageLoadedClient(t, coverageTokenSession(), "http://clerk.test", "http://api.test", httpClient)
		path := client.SessionPath
		client = NewVeniceClient(path, "http://clerk.test", "http://api.test", httpClient)
		if _, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"}); !errors.Is(err, want) {
			t.Fatalf("Chat mint error = %v, want %v", err, want)
		}
	})

	t.Run("attestation", func(t *testing.T) {
		jwt := coverageJWT("user-id", 2_000_000_000)
		mux := http.NewServeMux()
		mux.HandleFunc("/v1/client/sessions/", func(w http.ResponseWriter, req *http.Request) {
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		})
		mux.HandleFunc("/api/app/user/client_attestation/mint", func(w http.ResponseWriter, req *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("test server does not support hijacking")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		})
		server := httptest.NewServer(mux)
		defer server.Close()
		client := NewVeniceClient(coverageSessionPath(t, coverageTokenSession()), server.URL, server.URL, server.Client())
		_, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if err == nil || strings.Contains(err.Error(), "Venice HTTP") {
			t.Fatalf("Chat attestation error = %v", err)
		}
	})
}

func TestCoverageChatTransportAndStatusErrors(t *testing.T) {
	newClient := func(t *testing.T, handler http.Handler) *VeniceClient {
		t.Helper()
		jwt := coverageJWT("user-id", 2_000_000_000)
		mux := http.NewServeMux()
		mux.HandleFunc("/v1/client/sessions/", func(w http.ResponseWriter, req *http.Request) {
			_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
		})
		mux.HandleFunc("/api/app/user/client_attestation/mint", func(w http.ResponseWriter, req *http.Request) {
			_, _ = io.WriteString(w, `{}`)
		})
		mux.Handle("/api/inference/chat/agents/ad-hoc", handler)
		server := httptest.NewServer(mux)
		t.Cleanup(server.Close)
		return NewVeniceClient(coverageSessionPath(t, coverageTokenSession()), server.URL, server.URL, server.Client())
	}

	t.Run("chat transport", func(t *testing.T) {
		client := newClient(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			hj := w.(http.Hijacker)
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		}))
		if _, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"}); err == nil {
			t.Fatal("Chat transport failure unexpectedly succeeded")
		}
	})

	t.Run("non-2xx response includes trimmed body", func(t *testing.T) {
		client := newClient(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "  upstream detail\n")
		}))
		_, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
		if err == nil || err.Error() != "Venice HTTP 502: upstream detail" {
			t.Fatalf("Chat status error = %v", err)
		}
	})
}

func TestCoverageChatRetriesUnauthorizedAndRefreshesToken(t *testing.T) {
	firstJWT := coverageJWT("user-id", 2_000_000_000)
	secondJWT := coverageJWT("user-id", 2_000_000_100)
	var mints, attestations, chats atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client/sessions/", func(w http.ResponseWriter, req *http.Request) {
		call := mints.Add(1)
		jwt := firstJWT
		if call > 1 {
			jwt = secondJWT
		}
		_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
	})
	mux.HandleFunc("/api/app/user/client_attestation/mint", func(w http.ResponseWriter, req *http.Request) {
		attestations.Add(1)
		_, _ = io.WriteString(w, `{"token":"attestation-token"}`)
	})
	mux.HandleFunc("/api/inference/chat/agents/ad-hoc", func(w http.ResponseWriter, req *http.Request) {
		call := chats.Add(1)
		if got := req.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("chat Content-Type = %q", got)
		}
		if got := req.Header.Get("X-Venice-Middleface-Version"); got != "0.1.1128" {
			t.Errorf("middleface version = %q", got)
		}
		if got := req.Header.Get("X-Venice-Request-Timestamp-Ms"); got != "1900000000000" {
			t.Errorf("request timestamp = %q", got)
		}
		if got := req.Header.Get("X-Venice-Client-Attestation"); got != "attestation-token" {
			t.Errorf("attestation header = %q", got)
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Error(err)
		}
		if !strings.Contains(string(body), `"modelId":"model"`) {
			t.Errorf("chat body = %s", body)
		}
		if call == 1 {
			if got := req.Header.Get("Authorization"); got != "Bearer "+firstJWT {
				t.Errorf("first Authorization = %q", got)
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if got := req.Header.Get("Authorization"); got != "Bearer "+secondJWT {
			t.Errorf("retry Authorization = %q", got)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "successful retry")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := NewVeniceClient(coverageSessionPath(t, coverageTokenSession()), server.URL, server.URL, server.Client())
	client.Now = func() time.Time { return time.Unix(1_900_000_000, 0) }

	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	data, err := io.ReadAll(body)
	body.Close()
	if err != nil || string(data) != "successful retry" {
		t.Fatalf("Chat response = %q, %v", data, err)
	}
	if mints.Load() != 2 || attestations.Load() != 1 || chats.Load() != 2 {
		t.Fatalf("mints=%d attestations=%d chats=%d, want 2,1,2", mints.Load(), attestations.Load(), chats.Load())
	}
}

func TestCoverageChatUnauthorizedWithoutClientDoesNotRetry(t *testing.T) {
	var chats atomic.Int32
	jwt := coverageJWT("user-id", 2_000_000_000)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client/sessions/", func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
	})
	mux.HandleFunc("/api/app/user/client_attestation/mint", func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	})
	mux.HandleFunc("/api/inference/chat/agents/ad-hoc", func(w http.ResponseWriter, req *http.Request) {
		chats.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	session := coverageTokenSession()
	session.Client = ""
	session.VeniceAuth = "wallet"
	// Wallet-only sessions bypass Clerk minting and have no client cookie, so a
	// 401 is returned directly instead of entering the cookie-session retry.
	client := NewVeniceClient(coverageSessionPath(t, session), server.URL, server.URL, server.Client())
	_, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err == nil || !strings.Contains(err.Error(), "Venice HTTP 401") {
		t.Fatalf("Chat error = %v", err)
	}
	if chats.Load() != 1 {
		t.Fatalf("chat requests = %d, want 1", chats.Load())
	}
}

func TestCoverageChatRejectsNilContextAtRequestConstruction(t *testing.T) {
	session := coverageTokenSession()
	session.Access = "cached-access-token"
	session.Expires = time.Unix(2_000_000_000, 0).UnixMilli()
	client := coverageLoadedClient(t, session, "http://clerk.test", "%", nil)
	client.Now = func() time.Time { return time.Unix(1_900_000_000, 0) }
	if _, err := client.Chat(nil, UpstreamRequest{ModelID: "model"}); err == nil || !strings.Contains(err.Error(), "nil Context") {
		t.Fatalf("Chat nil-context error = %v", err)
	}
}

func TestCoverageChatReturnsStatusErrorOnSecondUnauthorized(t *testing.T) {
	jwt := coverageJWT("user-id", 2_000_000_000)
	var mints, chats atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client/sessions/", func(w http.ResponseWriter, req *http.Request) {
		mints.Add(1)
		_, _ = io.WriteString(w, `{"jwt":"`+jwt+`"}`)
	})
	mux.HandleFunc("/api/app/user/client_attestation/mint", func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	})
	mux.HandleFunc("/api/inference/chat/agents/ad-hoc", func(w http.ResponseWriter, req *http.Request) {
		chats.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := NewVeniceClient(coverageSessionPath(t, coverageTokenSession()), server.URL, server.URL, server.Client())
	_, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err == nil || !strings.Contains(err.Error(), "Venice HTTP 401") {
		t.Fatalf("Chat repeated-401 error = %v", err)
	}
	if mints.Load() != 2 || chats.Load() != 2 {
		t.Fatalf("mints=%d chats=%d, want 2 and 2", mints.Load(), chats.Load())
	}
}

func TestCoverageChatOmitsEmptyAuthorizationAndAttestation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/app/user/client_attestation/mint", func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	})
	mux.HandleFunc("/api/inference/chat/agents/ad-hoc", func(w http.ResponseWriter, req *http.Request) {
		if got := req.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want empty", got)
		}
		if got := req.Header.Get("X-Venice-Client-Attestation"); got != "" {
			t.Errorf("attestation = %q, want empty", got)
		}
		_, _ = io.WriteString(w, "wallet response")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := NewVeniceClient(coverageSessionPath(t, Session{VeniceAuth: "wallet", UserAgent: "agent"}), server.URL, server.URL, server.Client())
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	body.Close()
}
