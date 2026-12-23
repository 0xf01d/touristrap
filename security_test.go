package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigRequiresLoopbackAndAPIKey(t *testing.T) {
	_, err := LoadConfig(Config{Listen: "0.0.0.0:3456", APIKey: ""})
	if err == nil {
		t.Fatal("expected non-loopback without key to be rejected")
	}
	_, err = LoadConfig(Config{Listen: "127.0.0.1:3456", APIKey: ""})
	if err == nil {
		t.Fatal("expected missing API key to be rejected")
	}
	cfg, err := LoadConfig(Config{Listen: "127.0.0.1:0", APIKey: "test-key-1234567", SessionFile: "session.json"})
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.MaxBodyBytes != 1<<20 || cfg.MaxUpstreamBytes != 4<<20 || cfg.MaxConcurrent != 4 {
		t.Fatalf("unsafe default limits: %+v", cfg)
	}
}

func TestServerAuthenticationAndOrigin(t *testing.T) {
	cfg, err := LoadConfig(Config{Listen: "127.0.0.1:0", APIKey: "secret-key-123456", SessionFile: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(cfg, nil)
	tests := []struct {
		name, auth, origin, host string
		want                     int
	}{
		{"no auth", "", "", "127.0.0.1", http.StatusUnauthorized},
		{"wrong auth", "Bearer wrong", "", "127.0.0.1", http.StatusUnauthorized},
		{"hostile origin", "Bearer secret-key-123456", "https://evil.example", "127.0.0.1", http.StatusForbidden},
		{"hostile host", "Bearer secret-key-123456", "", "evil.example", http.StatusForbidden},
		{"valid", "Bearer secret-key-123456", "", "127.0.0.1", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "http://"+tt.host+"/v1/chat/completions", nil)
			r.Header.Set("Authorization", tt.auth)
			r.Header.Set("Origin", tt.origin)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Fatalf("got %d want %d; body=%s", w.Code, tt.want, w.Body.String())
			}
		})
	}
}

func TestSessionFilePermissionsAndAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "private", "session.json")
	s := Session{Client: "cookie-value", UserAgent: "test-agent"}
	if err := SaveSession(path, s); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("session mode = %o, want 600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode = %o, want 700", dirInfo.Mode().Perm())
	}
	loaded, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Client != s.Client || loaded.UserAgent != s.UserAgent {
		t.Fatalf("round trip mismatch: %+v", loaded)
	}
}

func TestSessionRejectsSymlinkAndPermissiveFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"client":"x","userAgent":"a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "session.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(link); err == nil {
		t.Fatal("expected symlink session to be rejected")
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(target); err == nil {
		t.Fatal("expected group/other-readable session to be rejected")
	}
}
