package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testSessionFile(t *testing.T) string {
	t.Helper()
	path := privateSessionPath(t)
	if err := SaveSession(path, Session{Client: "cookie", UserAgent: "test-agent", SessionID: "session-id", UID: "user-id"}); err != nil {
		t.Fatal(err)
	}
	return path
}

func signedTestJWT(t *testing.T, subject string, expires int64) string {
	t.Helper()
	header := base64Raw(`{"alg":"none","typ":"JWT"}`)
	claims := base64Raw(fmt.Sprintf(`{"sub":%q,"exp":%d}`, subject, expires))
	return header + "." + claims + ".signature"
}

func base64Raw(s string) string {
	return strings.TrimRight(strings.ReplaceAll(strings.ReplaceAll(encodeBase64(s), "+", "-"), "/", "_"), "=")
}

func encodeBase64(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out strings.Builder
	data := []byte(s)
	for i := 0; i < len(data); i += 3 {
		var n uint32
		remain := len(data) - i
		n = uint32(data[i]) << 16
		if remain > 1 {
			n |= uint32(data[i+1]) << 8
		}
		if remain > 2 {
			n |= uint32(data[i+2])
		}
		out.WriteByte(alphabet[(n>>18)&63])
		out.WriteByte(alphabet[(n>>12)&63])
		if remain > 1 {
			out.WriteByte(alphabet[(n>>6)&63])
		} else {
			out.WriteByte('=')
		}
		if remain > 2 {
			out.WriteByte(alphabet[n&63])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}

func TestVeniceClientAuthFlowAndSingleFlight(t *testing.T) {
	var mints, attestations, chats atomic.Int32
	jwt := signedTestJWT(t, "user-id", time.Now().Add(time.Hour).Unix())
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "__client=cookie" {
			t.Errorf("missing session cookie: %q", r.Header.Get("Cookie"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"response":{"sessions":[{"id":"session-id","status":"active","user":{"id":"user-id"}}]}}`))
	})
	mux.HandleFunc("/v1/client/sessions/session-id/tokens", func(w http.ResponseWriter, r *http.Request) {
		mints.Add(1)
		time.Sleep(20 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]string{"jwt": jwt})
	})
	mux.HandleFunc("/api/app/user/client_attestation/mint", func(w http.ResponseWriter, r *http.Request) {
		attestations.Add(1)
		time.Sleep(20 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "attestation"})
	})
	mux.HandleFunc("/api/inference/chat/agents/ad-hoc", func(w http.ResponseWriter, r *http.Request) {
		chats.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+jwt {
			t.Errorf("wrong auth: %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("X-Venice-Client-Attestation") != "attestation" {
			t.Errorf("missing attestation")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: response.completed\ndata: {}\n\ndata: [DONE]\n\n"))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := NewVeniceClient(testSessionFile(t), server.URL, server.URL, server.Client())

	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model", Messages: []UpstreamMessage{}})
			if err == nil {
				body.Close()
			}
			errs <- err
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if mints.Load() != 1 || attestations.Load() != 1 || chats.Load() != n {
		t.Fatalf("mints=%d attestations=%d chats=%d; want 1,1,%d", mints.Load(), attestations.Load(), chats.Load(), n)
	}
}

func TestVeniceClientRefreshesExpiredToken(t *testing.T) {
	path := testSessionFile(t)
	s, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Access = "expired"
	s.Expires = 1
	if err := SaveSession(path, s); err != nil {
		t.Fatal(err)
	}
	jwt := signedTestJWT(t, "user-id", time.Now().Add(time.Hour).Unix())
	var mints atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client/sessions/session-id/tokens", func(w http.ResponseWriter, r *http.Request) {
		mints.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"jwt": jwt})
	})
	mux.HandleFunc("/api/app/user/client_attestation/mint", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) })
	mux.HandleFunc("/api/inference/chat/agents/ad-hoc", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+jwt {
			t.Errorf("expired token reused")
		}
		_, _ = w.Write([]byte("event: response.completed\ndata: {}\n\n"))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := NewVeniceClient(path, server.URL, server.URL, server.Client())
	body, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	if mints.Load() != 1 {
		t.Fatalf("mints=%d", mints.Load())
	}
	stored, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Access != jwt {
		t.Fatal("new token not persisted")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%o", info.Mode().Perm())
	}
}

func TestVeniceClientRejectsUnexpectedStatus(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client/sessions/session-id/tokens", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"jwt": signedTestJWT(t, "user-id", time.Now().Add(time.Hour).Unix())})
	})
	mux.HandleFunc("/api/app/user/client_attestation/mint", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) })
	mux.HandleFunc("/api/inference/chat/agents/ad-hoc", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := NewVeniceClient(testSessionFile(t), server.URL, server.URL, server.Client())
	_, err := client.Chat(context.Background(), UpstreamRequest{ModelID: "model"})
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected status error, got %v", err)
	}
}

func TestJWTRejectsMalformed(t *testing.T) {
	if _, err := jwtClaims("not-a-jwt"); err == nil {
		t.Fatal("expected malformed JWT error")
	}
}

var _ = io.EOF
