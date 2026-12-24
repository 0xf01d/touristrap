package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeCurl writes an executable shell script that records its argv, environment,
// stdin and the private header file curl would read, then runs tail.
func fakeCurl(t *testing.T, tail string) (bin, captureDir string) {
	t.Helper()
	dir := t.TempDir()
	captureDir = filepath.Join(dir, "capture")
	if err := os.Mkdir(captureDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, "fakecurl")
	script := "#!/bin/sh\nset -e\nCAP='" + captureDir + "'\n" + curlCapturePrelude + tail
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, captureDir
}

const curlCapturePrelude = `
: > "$CAP/argv"
for a in "$@"; do printf '%s\n' "$a" >> "$CAP/argv"; done
prev=
for a in "$@"; do
  if [ "$prev" = "-H" ]; then
    case "$a" in
      @*) f=${a#@}
          cp "$f" "$CAP/headers"
          stat -c '%a' "$f" > "$CAP/header_mode"
          stat -c '%a' "$(dirname "$f")" > "$CAP/dir_mode"
          printf '%s' "$f" > "$CAP/header_path"
          ;;
    esac
  fi
  prev=$a
done
env > "$CAP/env"
`

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func readTestLines(t *testing.T, path string) []string {
	t.Helper()
	content := readTestFile(t, path)
	return strings.Split(strings.TrimRight(content, "\n"), "\n")
}

func hasTestArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

// argAfter returns the argument following flag.
func argAfter(args []string, flag string) (string, bool) {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

func requireArgs(t *testing.T, args []string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !hasTestArg(args, w) {
			t.Errorf("argv missing %q; argv=%q", w, args)
		}
	}
}

func requireNoArgs(t *testing.T, args []string, unwanted ...string) {
	t.Helper()
	for _, w := range unwanted {
		if hasTestArg(args, w) {
			t.Errorf("argv must not contain %q; argv=%q", w, args)
		}
	}
}

func TestCurlTransportStockRequest(t *testing.T) {
	bin, capture := fakeCurl(t, `
cat > "$CAP/stdin"
printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Test: yes\r\n\r\nhello'
`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		"https://outerface.venice.ai/api/v1/chat", strings.NewReader("ping"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "agent-x")
	req.Header.Set("Cookie", "secret-cookie")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Custom", "v1")

	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Test"); got != "yes" {
		t.Errorf("X-Test = %q, want yes", got)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	if string(body) != "hello" {
		t.Errorf("body = %q, want hello", body)
	}

	args := readTestLines(t, filepath.Join(capture, "argv"))
	if args[0] != "-q" {
		t.Errorf("first argv = %q, want -q (disable curlrc)", args[0])
	}
	requireArgs(t, args, "-sS", "--http1.1", "--no-buffer", "--proto", "=https",
		"-D", "-", "-X", http.MethodPost, "--data-binary", "@-")
	requireNoArgs(t, args, "-L", "--location", "--tlsv1.3", "-k", "--insecure")
	if got := args[len(args)-1]; got != "https://outerface.venice.ai/api/v1/chat" {
		t.Errorf("last argv = %q, want request URL", got)
	}
	if ua, ok := argAfter(args, "-A"); !ok || ua != "agent-x" {
		t.Errorf("-A = %q, %v; want agent-x", ua, ok)
	}
	headerRef, ok := argAfter(args, "-H")
	if !ok || !strings.HasPrefix(headerRef, "@") {
		t.Fatalf("-H = %q, %v; want @file", headerRef, ok)
	}
	for _, a := range args {
		if strings.Contains(a, "secret-cookie") {
			t.Errorf("credential leaked into argv: %q", a)
		}
	}

	haderPath := strings.TrimPrefix(headerRef, "@")
	if got := readTestFile(t, filepath.Join(capture, "header_path")); got != haderPath {
		t.Errorf("header path mismatch: %q vs %q", got, haderPath)
	}
	headers := readTestFile(t, filepath.Join(capture, "headers"))
	for _, want := range []string{"Cookie: secret-cookie", "Content-Type: application/json", "X-Custom: v1", "Expect:"} {
		if !strings.Contains(headers, want) {
			t.Errorf("header file missing %q; content=%q", want, headers)
		}
	}
	if strings.Contains(headers, "agent-x") || strings.Contains(strings.ToLower(headers), "user-agent") {
		t.Errorf("user agent must travel via -A, not the header file: %q", headers)
	}
	if got := strings.TrimSpace(readTestFile(t, filepath.Join(capture, "header_mode"))); got != "600" {
		t.Errorf("header file mode = %s, want 600", got)
	}
	if got := strings.TrimSpace(readTestFile(t, filepath.Join(capture, "dir_mode"))); got != "700" {
		t.Errorf("header dir mode = %s, want 700", got)
	}
	if env := readTestFile(t, filepath.Join(capture, "env")); strings.Contains(env, "secret-cookie") {
		t.Errorf("credential leaked into environment: %q", env)
	}
	if got := readTestFile(t, filepath.Join(capture, "stdin")); got != "ping" {
		t.Errorf("stdin = %q, want ping", got)
	}

	// The header file is removed once curl has read its headers, and on every exit.
	if _, err := os.Stat(haderPath); !os.IsNotExist(err) {
		t.Errorf("header file still exists after response head: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(haderPath)); !os.IsNotExist(err) {
		t.Errorf("header dir still exists after response head: %v", err)
	}
}

func TestCurlTransportValidatesURLBeforeExec(t *testing.T) {
	tp, err := NewCurlTransport(CurlConfig{Binary: filepath.Join(t.TempDir(), "must-not-run")})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		url     string
		wantErr string
	}{
		{"plain http", "http://outerface.venice.ai/api", "https"},
		{"no scheme", "outerface.venice.ai/api", "https"},
		{"unknown host", "https://evil.example.com/api", "not allowed"},
		{"suffix trick", "https://outerface.venice.ai.evil.com/api", "not allowed"},
		{"userinfo trick", "https://outerface.venice.ai@evil.com/api", "not allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tp.RoundTrip(req)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestCurlTransportConfigurableAllowedHosts(t *testing.T) {
	bin, _ := fakeCurl(t, `printf 'HTTP/1.1 204 No Content\r\n\r\n'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, AllowedHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1:8443/x", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("allowed custom host rejected: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want 204", resp.StatusCode)
	}

	req, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/x", nil)
	if _, err := tp.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("default host must be rejected when AllowHosts is customized, got %v", err)
	}
}

func TestCurlTransportImpersonateArgs(t *testing.T) {
	bin, capture := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\n\r\nok'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, Impersonate: true})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost,
		"https://outerface.venice.ai/api/v1/chat", strings.NewReader("{}"))
	req.Header.Set("User-Agent", "Mozilla/5.0 fingerprint")
	req.Header.Set("Accept", "text/html fingerprint")
	req.Header.Set("Accept-Language", "en-US fingerprint")
	req.Header.Set("Sec-Ch-Ua", `"Chromium";v="131"`)
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Cookie", "secret-cookie")
	req.Header.Set("Content-Type", "application/json")

	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	args := readTestLines(t, filepath.Join(capture, "argv"))
	requireArgs(t, args, "-sS", "--no-buffer", "--proto", "=https", "-D", "-", "-X", http.MethodPost, "-H")
	requireNoArgs(t, args, "--http1.1", "-A", "--tlsv1.3", "-L", "--location")
	for _, a := range args {
		if strings.Contains(a, "secret-token") || strings.Contains(a, "secret-cookie") || strings.Contains(a, "fingerprint") {
			t.Errorf("credential/fingerprint override leaked into argv: %q", a)
		}
	}
	headers := readTestFile(t, filepath.Join(capture, "headers"))
	for _, want := range []string{"Authorization: Bearer secret-token", "Cookie: secret-cookie", "Content-Type: application/json", "Expect:"} {
		if !strings.Contains(headers, want) {
			t.Errorf("impersonate header file missing API header %q; content=%q", want, headers)
		}
	}
	for _, dropped := range []string{"fingerprint", "Sec-Ch-Ua", "User-Agent", "Accept-Language"} {
		if strings.Contains(headers, dropped) {
			t.Errorf("impersonate mode must not override wrapper fingerprint header %q; content=%q", dropped, headers)
		}
	}
	if strings.Contains(headers, "Accept:") {
		t.Errorf("impersonate mode must not override wrapper Accept header; content=%q", headers)
	}
}

func TestCurlTransportStockTLSArgs(t *testing.T) {
	bin, capture := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\n\r\nok'`)
	// Measured 2026-12-02 (vednix PROTOCOL.md): only --tlsv1.3 --curves X25519
	// passed; time/IP dependent, so the caller chooses and can override.
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TLSArgs: OpenSSLTLSArgs()})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://clerk.venice.ai/v1/client", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	args := readTestLines(t, filepath.Join(capture, "argv"))
	requireArgs(t, args, "--tlsv1.3", "--curves", "X25519", "--http1.1")
	requireNoArgs(t, args, "--data-binary")
	if got, _ := argAfter(args, "--curves"); got != "X25519" {
		t.Errorf("--curves = %q, want X25519; argv=%q", got, args)
	}
}

func TestCurlTransportTLSArgsOverrideAndEmpty(t *testing.T) {
	bin, capture := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\n\r\nok'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TLSArgs: []string{"--tls-max", "1.2"}})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://clerk.venice.ai/v1/client", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	args := readTestLines(t, filepath.Join(capture, "argv"))
	requireArgs(t, args, "--tls-max", "1.2")
	requireNoArgs(t, args, "--tlsv1.3", "--curves")

	// Empty override sends no extra TLS flags at all.
	tp, err = NewCurlTransport(CurlConfig{Binary: bin, TLSArgs: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err = tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	args = readTestLines(t, filepath.Join(capture, "argv"))
	requireNoArgs(t, args, "--tlsv1.3", "--curves", "--tls-max")
}

func TestCurlTransportImpersonateRejectsTLSArgs(t *testing.T) {
	// The wrapper owns the ClientHello; extra TLS flags would fight its fingerprint.
	bin, _ := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\n\r\nok'`)
	if _, err := NewCurlTransport(CurlConfig{Binary: bin, Impersonate: true, TLSArgs: OpenSSLTLSArgs()}); err == nil {
		t.Fatal("expected error: TLSArgs must not be combined with Impersonate")
	}
}

func TestCurlTransportMissingBinary(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-curl")
	tp, err := NewCurlTransport(CurlConfig{Binary: missing})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/x", nil)
	_, err = tp.RoundTrip(req)
	if err == nil {
		t.Fatal("expected error for missing binary")
	}
	if !strings.Contains(err.Error(), missing) {
		t.Errorf("error should name the binary: %v", err)
	}
}

func TestCurlTransportMalformedHead(t *testing.T) {
	bin, _ := fakeCurl(t, `printf 'this is not http\r\n\r\nbody'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/x", nil)
	_, err = tp.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "unexpected response head") {
		t.Errorf("error = %v, want unexpected response head", err)
	}
}

func TestCurlTransportNoResponseHead(t *testing.T) {
	bin, _ := fakeCurl(t, `exit 0`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/x", nil)
	_, err = tp.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "no response") {
		t.Errorf("error = %v, want no response", err)
	}
}

func TestNewCurlTransportRequiresBinary(t *testing.T) {
	if _, err := NewCurlTransport(CurlConfig{}); err == nil {
		t.Fatal("expected error for empty Binary")
	}
}

func TestCurlTransportContextAlreadyCancelled(t *testing.T) {
	bin, _ := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\n\r\nok'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://outerface.venice.ai/x", nil)
	_, err = tp.RoundTrip(req)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func TestCurlTransportInterimHeads(t *testing.T) {
	bin, _ := fakeCurl(t, `
printf 'HTTP/1.1 100 Continue\r\n\r\n'
printf 'HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n'
printf 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n{"ok":true}'
`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://outerface.venice.ai/api", strings.NewReader("{}"))
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("status = %d, want final 200 (interim heads skipped)", resp.StatusCode)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 2 {
		t.Errorf("Set-Cookie values = %v, want 2", got)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != `{"ok":true}` {
		t.Errorf("body = %q", body)
	}
}

func TestCurlTransportNon2xxReturnedAsResponse(t *testing.T) {
	for _, code := range []int{301, 403, 500} {
		bin, capture := fakeCurl(t, `printf 'HTTP/1.1 `+strconv.Itoa(code)+` Nope\r\nContent-Type: text/html\r\nLocation: https://evil.example/\r\n\r\nblocked'`)
		tp, err := NewCurlTransport(CurlConfig{Binary: bin})
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
		resp, err := tp.RoundTrip(req)
		if err != nil {
			t.Fatalf("code %d: RoundTrip returned error %v; non-2xx must be a response", code, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != code {
			t.Errorf("status = %d, want %d", resp.StatusCode, code)
		}
		if string(body) != "blocked" {
			t.Errorf("code %d body = %q", code, body)
		}
		// A 301 must not be followed: no second request, no -L in argv.
		args := readTestLines(t, filepath.Join(capture, "argv"))
		requireNoArgs(t, args, "-L", "--location")
	}
}

func TestCurlTransportExitErrorIncludesBoundedStderr(t *testing.T) {
	bin, _ := fakeCurl(t, `
i=0
while [ $i -lt 200 ]; do printf '0123456789abcdef%.0s' $(seq 1 8); i=$((i+1)); done >&2
printf 'HTTP/1.1 200 OK\r\n\r\nx'
exit 7
`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, MaxStderrBytes: 100})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("head was delivered; RoundTrip should succeed: %v", err)
	}
	defer resp.Body.Close()
	// The head arrived, so curl's exit status surfaces when the body ends.
	_, err = io.ReadAll(resp.Body)
	if err == nil {
		t.Fatal("expected error for curl exit 7")
	}
	if !strings.Contains(err.Error(), "code 7") {
		t.Errorf("error = %v, want exit code 7", err)
	}
	if len(err.Error()) > 400 {
		t.Errorf("stderr not bounded in error: %d bytes: %.200q", len(err.Error()), err.Error())
	}
	if !strings.Contains(err.Error(), "truncated") {
		t.Errorf("error should note truncation: %v", err)
	}
}

func TestCurlTransportExitErrorBeforeHead(t *testing.T) {
	bin, _ := fakeCurl(t, `printf 'curl: (6) Could not resolve host' >&2; exit 6`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	_, err = tp.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "code 6") || !strings.Contains(err.Error(), "Could not resolve host") {
		t.Errorf("error = %v, want exit code 6 with stderr", err)
	}
}

func TestCurlTransportHeaderBound(t *testing.T) {
	bin, _ := fakeCurl(t, `
printf 'HTTP/1.1 200 OK\r\nX-Big: '
i=0
while [ $i -lt 200 ]; do printf 'aaaaaaaaaa'; i=$((i+1)); done
printf '\r\n\r\nbody'
`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, MaxHeaderBytes: 100})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	_, err = tp.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Errorf("error = %v, want header bound exceeded", err)
	}
}

func TestCurlTransportRejectsCRLFHeaderValues(t *testing.T) {
	bin, capture := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\n\r\nok'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		key   string
		value string
	}{
		{"CRLF injection", "X-Evil", "good\r\nInjected: yes"},
		{"LF injection", "Cookie", "a=1\nAuthorization: Bearer x"},
		{"CR only", "X-Evil", "a\rb"},
		{"invalid header name", "Bad Header", "v"},
		{"invalid header name colon", "X:Injected", "v"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
			// Construct the invalid header directly; http.Header.Set would allow these.
			req.Header[tc.key] = []string{tc.value}
			_, err := tp.RoundTrip(req)
			if err == nil {
				t.Fatalf("expected rejection of %q: %q", tc.key, tc.value)
			}
			if _, statErr := os.Stat(filepath.Join(capture, "argv")); statErr == nil {
				t.Errorf("curl must not be exec'd for invalid headers")
			}
		})
	}
}

func TestCurlTransportRejectsCRLFUserAgent(t *testing.T) {
	bin, _ := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\n\r\nok'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	req.Header["User-Agent"] = []string{"agent\r\nX-Injected: 1"}
	if _, err := tp.RoundTrip(req); err == nil {
		t.Fatal("expected rejection of CRLF in User-Agent")
	}
}

func TestCurlTransportMalformedHeaderLine(t *testing.T) {
	bin, _ := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\nno-colon-here\r\n\r\nbody'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	_, err = tp.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "malformed response header") {
		t.Errorf("error = %v, want malformed response header", err)
	}
}

func TestCurlTransportCleanupOnExecAndHeadErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		tail string
	}{
		{"malformed head", `printf 'garbage\r\n\r\n'`},
		{"no head", `exit 0`},
		{"nonzero exit", `printf 'boom' >&2; exit 3`},
		{"oversized head", `printf 'HTTP/1.1 200 OK\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, capture := fakeCurl(t, tc.tail)
			tempParent := t.TempDir()
			maxHeader := int64(0)
			if tc.name == "oversized head" {
				maxHeader = 40
			}
			tp, err := NewCurlTransport(CurlConfig{Binary: bin, TempDir: tempParent, MaxHeaderBytes: maxHeader})
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
			req.Header.Set("Cookie", "secret-cookie")
			resp, err := tp.RoundTrip(req)
			if err == nil {
				resp.Body.Close()
				t.Fatal("expected error")
			}
			entries, readErr := os.ReadDir(tempParent)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(entries) != 0 {
				names := []string{}
				for _, e := range entries {
					names = append(names, e.Name())
				}
				t.Errorf("private header dir leaked after error: %v", names)
			}
			// The header file curl read must be gone too.
			headerPath := readTestFile(t, filepath.Join(capture, "header_path"))
			if _, statErr := os.Stat(headerPath); !os.IsNotExist(statErr) {
				t.Errorf("header file %q still exists after error: %v", headerPath, statErr)
			}
		})
	}
}

func TestCurlTransportMissingBinaryCleansUp(t *testing.T) {
	tempParent := t.TempDir()
	missing := filepath.Join(t.TempDir(), "no-such-curl")
	tp, err := NewCurlTransport(CurlConfig{Binary: missing, TempDir: tempParent})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	req.Header.Set("Cookie", "secret-cookie")
	if _, err := tp.RoundTrip(req); err == nil {
		t.Fatal("expected start error")
	}
	entries, _ := os.ReadDir(tempParent)
	if len(entries) != 0 {
		t.Errorf("private header dir leaked after start failure: %v", entries)
	}
}

// pidAlive reports whether a process with this pid still exists.
func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func waitForPidExit(t *testing.T, pid int, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !pidAlive(pid) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("%s (pid %d) still alive after 5s", what, pid)
}

func TestCurlTransportCancellationKillsProcess(t *testing.T) {
	bin, capture := fakeCurl(t, `
echo $$ > "$CAP/pid"
printf 'HTTP/1.1 200 OK\r\n\r\n'
# Stream slowly forever; ignore nothing, just never finish.
while true; do printf 'chunk\n'; sleep 0.05; done
`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TempDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://outerface.venice.ai/api", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(readTestFile(t, filepath.Join(capture, "pid"))))
	if err != nil {
		t.Fatalf("fake curl pid: %v", err)
	}
	if !pidAlive(pid) {
		t.Fatal("fake curl should be running")
	}
	// Read some of the stream, then cancel.
	buf := make([]byte, 5)
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		t.Fatalf("initial read: %v", err)
	}
	cancel()
	_, readErr := io.ReadAll(resp.Body)
	if !errors.Is(readErr, context.Canceled) {
		t.Errorf("read error = %v, want context.Canceled", readErr)
	}
	resp.Body.Close()
	waitForPidExit(t, pid, "curl after context cancellation")
}

func TestCurlTransportCancellationBeforeHead(t *testing.T) {
	bin, capture := fakeCurl(t, `
echo $$ > "$CAP/pid"
sleep 30
printf 'HTTP/1.1 200 OK\r\n\r\nlate'
`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://outerface.venice.ai/api", nil)
	errCh := make(chan error, 1)
	go func() {
		_, err := tp.RoundTrip(req)
		errCh <- err
	}()
	// Wait until the fake curl is definitely running before cancelling.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(capture, "pid")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fake curl never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(readTestFile(t, filepath.Join(capture, "pid"))))
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("RoundTrip error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RoundTrip did not return after cancellation")
	}
	waitForPidExit(t, pid, "curl cancelled before response head")
}

func TestCurlTransportBodyCloseKillsProcess(t *testing.T) {
	bin, capture := fakeCurl(t, `
echo $$ > "$CAP/pid"
printf 'HTTP/1.1 200 OK\r\n\r\n'
while true; do printf 'chunk\n'; sleep 0.05; done
`)
	tempParent := t.TempDir()
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TempDir: tempParent})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(readTestFile(t, filepath.Join(capture, "pid"))))
	if !pidAlive(pid) {
		t.Fatal("fake curl should be streaming")
	}
	// Close without draining: must kill curl and reap it.
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	waitForPidExit(t, pid, "curl after Body.Close")
	// Close is idempotent.
	if err := resp.Body.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if _, err := resp.Body.Read(make([]byte, 1)); err == nil {
		t.Error("read after Close must fail")
	}
	entries, _ := os.ReadDir(tempParent)
	if len(entries) != 0 {
		t.Errorf("private header dir leaked after Close: %v", entries)
	}
}

func TestCurlTransportBodyBound(t *testing.T) {
	bin, capture := fakeCurl(t, `
echo $$ > "$CAP/pid"
printf 'HTTP/1.1 200 OK\r\n\r\n'
while true; do printf '0123456789'; done
`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, MaxBodyBytes: 1000})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	_, err = io.ReadAll(resp.Body)
	if err == nil || !strings.Contains(err.Error(), "exceeds 1000") {
		t.Errorf("error = %v, want body bound exceeded", err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(readTestFile(t, filepath.Join(capture, "pid"))))
	waitForPidExit(t, pid, "curl after body bound exceeded")
}

func TestCurlTransportHeaderFileRemovedWhenHeadArrives(t *testing.T) {
	// The fake curl blocks after printing the head until the header file is
	// gone, proving removal happens as soon as the head is parsed, not only at
	// process exit.
	bin, _ := fakeCurl(t, `
printf 'HTTP/1.1 200 OK\r\n\r\nbody'
f=$(cat "$CAP/header_path")
i=0
while [ -e "$f" ] && [ $i -lt 500 ]; do sleep 0.01; i=$((i+1)); done
if [ -e "$f" ]; then echo "header file was not removed" >&2; exit 9; fi
printf 'more'
`)
	tempParent := t.TempDir()
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TempDir: tempParent})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "bodymore" {
		t.Errorf("body = %q, want bodymore", body)
	}
	entries, _ := os.ReadDir(tempParent)
	if len(entries) != 0 {
		t.Errorf("private header dir leaked: %v", entries)
	}
}

// TestCurlTransportRealCurlAgainstLocalTLS runs the real stock curl binary
// against a local httptest TLS server. No Venice host is contacted; the server
// certificate is trusted only for this test via CURL_CA_BUNDLE, which the
// transport inherits from the environment like any other curl setting.
func TestCurlTransportRealCurlAgainstLocalTLS(t *testing.T) {
	curlPath, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("stock curl not installed")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 {
			t.Errorf("proto major = %d, want HTTP/1.1", r.ProtoMajor)
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != "ping-body" {
			t.Errorf("server received body %q", body)
		}
		if r.Header.Get("X-Api-Key") != "test-key" {
			t.Errorf("server received X-Api-Key %q", r.Header.Get("X-Api-Key"))
		}
		if r.UserAgent() != "local-test-agent" {
			t.Errorf("server received User-Agent %q", r.UserAgent())
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("local-response"))
	}))
	defer server.Close()

	// Trust only this test server's certificate for this curl invocation.
	certFile := filepath.Join(t.TempDir(), "ca.pem")
	pem := pemEncodeCertificate(t, server.Certificate())
	if err := os.WriteFile(certFile, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURL_CA_BUNDLE", certFile)

	host, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	tp, err := NewCurlTransport(CurlConfig{
		Binary:       curlPath,
		AllowedHosts: []string{host},
		TempDir:      t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	url := "https://" + net.JoinHostPort(host, port) + "/api"
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader("ping-body"))
	req.Header.Set("User-Agent", "local-test-agent")
	req.Header.Set("X-Api-Key", "test-key")
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip against local TLS server: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if resp.ProtoMajor != 1 {
		t.Errorf("response proto = %s, want HTTP/1.x", resp.Proto)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "local-response" {
		t.Errorf("body = %q, want local-response", body)
	}
}

func pemEncodeCertificate(t *testing.T, cert *x509.Certificate) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func TestNewCurlTransportConfigValidation(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "curl")
	for _, tc := range []struct {
		name string
		cfg  CurlConfig
	}{
		{"empty binary", CurlConfig{}},
		{"empty host entry", CurlConfig{Binary: bin, AllowedHosts: []string{""}}},
		{"host with scheme", CurlConfig{Binary: bin, AllowedHosts: []string{"https://x.example"}}},
		{"host with port", CurlConfig{Binary: bin, AllowedHosts: []string{"x.example:443"}}},
		{"host with userinfo", CurlConfig{Binary: bin, AllowedHosts: []string{"u@x.example"}}},
		{"host with path", CurlConfig{Binary: bin, AllowedHosts: []string{"x.example/"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewCurlTransport(tc.cfg); err == nil {
				t.Errorf("expected config error for %+v", tc.cfg)
			}
		})
	}
}

func TestNewCurlTransportDefaults(t *testing.T) {
	tp, err := NewCurlTransport(CurlConfig{Binary: "/bin/true"})
	if err != nil {
		t.Fatal(err)
	}
	if tp.maxHeader != DefaultCurlMaxHeaderBytes || tp.maxStderr != DefaultCurlMaxStderrBytes || tp.maxBody != DefaultCurlMaxBodyBytes {
		t.Errorf("defaults not applied: %+v", tp)
	}
	if tp.waitDelay != DefaultCurlWaitDelay {
		t.Errorf("waitDelay = %v", tp.waitDelay)
	}
	hosts := DefaultCurlAllowedHosts()
	if len(hosts) != 2 || hosts[0] != "outerface.venice.ai" || hosts[1] != "clerk.venice.ai" {
		t.Errorf("DefaultCurlAllowedHosts = %v", hosts)
	}
	// Mutating the returned slice must not affect the defaults.
	hosts[0] = "evil.example"
	if DefaultCurlAllowedHosts()[0] != "outerface.venice.ai" {
		t.Error("DefaultCurlAllowedHosts exposes mutable shared state")
	}
	if _, ok := tp.allowedHosts["outerface.venice.ai"]; !ok {
		t.Error("default allow-list not applied")
	}
	if got := OpenSSLTLSArgs(); len(got) != 3 || got[0] != "--tlsv1.3" || got[1] != "--curves" || got[2] != "X25519" {
		t.Errorf("OpenSSLTLSArgs = %v", got)
	}
}

func TestCurlTransportRejectsNilURLAndBadMethod(t *testing.T) {
	tp, err := NewCurlTransport(CurlConfig{Binary: "/bin/true"})
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Method: http.MethodGet, Header: http.Header{}}
	if _, err := tp.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "nil URL") {
		t.Errorf("nil URL error = %v", err)
	}
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/x", nil)
	req2.Method = "BAD METHOD"
	if _, err := tp.RoundTrip(req2); err == nil || !strings.Contains(err.Error(), "invalid HTTP method") {
		t.Errorf("bad method error = %v", err)
	}
	req3, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/x", nil)
	req3.Method = ""
	// Empty method defaults to GET; /bin/true emits no head, so the failure
	// must be "no response head", not "invalid HTTP method".
	if _, err := tp.RoundTrip(req3); err == nil || !strings.Contains(err.Error(), "no response head") {
		t.Errorf("empty method should default to GET, got %v", err)
	}
}

func TestParseCurlHeadUnit(t *testing.T) {
	// Incomplete input needs more data.
	if head, consumed, err := parseCurlHead([]byte("HTTP/1.1 200 OK\r\nX: 1\r\n")); err != nil || head != nil || consumed != 0 {
		t.Errorf("partial head = %v, %d, %v", head, consumed, err)
	}
	// Two heads in one buffer: interim skipped, body offset correct.
	buf := []byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nX-A: b\r\n\r\nBODY")
	head, consumed, err := parseCurlHead(buf)
	if err != nil {
		t.Fatal(err)
	}
	if head == nil || head.code != 201 || head.major != 1 || head.minor != 1 {
		t.Fatalf("head = %+v", head)
	}
	if head.header.Get("X-A") != "b" {
		t.Errorf("header = %v", head.header)
	}
	if string(buf[consumed:]) != "BODY" {
		t.Errorf("rest = %q", buf[consumed:])
	}
	if head.status != "201 Created" || head.proto != "HTTP/1.1" {
		t.Errorf("status/proto = %q %q", head.status, head.proto)
	}
	// Status line without a reason phrase.
	head, _, err = parseCurlHead([]byte("HTTP/2 204\r\n\r\n"))
	if err != nil || head.code != 204 || head.status != "204" || head.major != 2 {
		t.Errorf("reason-less head = %+v, %v", head, err)
	}
	// Bad status line.
	if _, _, err := parseCurlHead([]byte("NOPE\r\n\r\n")); err == nil {
		t.Error("expected error for bad status line")
	}
	// Header line without a colon.
	if _, _, err := parseCurlHead([]byte("HTTP/1.1 200 OK\r\nbad\r\n\r\n")); err == nil {
		t.Error("expected error for colon-less header")
	}
	// Empty header name (colon at position 0).
	if _, _, err := parseCurlHead([]byte("HTTP/1.1 200 OK\r\n: v\r\n\r\n")); err == nil {
		t.Error("expected error for empty header name")
	}
	// Header name that is not a valid token.
	if _, _, err := parseCurlHead([]byte("HTTP/1.1 200 OK\r\nBad Name: v\r\n\r\n")); err == nil {
		t.Error("expected error for invalid header name")
	}
}

func TestValidTokenUnit(t *testing.T) {
	for _, ok := range []string{"GET", "X-Custom-Header", "content-type", "*"} {
		if !validToken(ok) {
			t.Errorf("validToken(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a:b", "a\rb", "a\nb", "a(b", string([]byte{0x7f})} {
		if validToken(bad) {
			t.Errorf("validToken(%q) = true", bad)
		}
	}
}

func TestCurlWaitErrorUnit(t *testing.T) {
	stderr := &limitedBuffer{limit: 10}
	stderr.Write([]byte("short"))
	err := curlWaitError(errors.New("signal: killed"), stderr)
	if !strings.Contains(err.Error(), "wait for curl") {
		t.Errorf("non-exit error = %v", err)
	}
	// ExitError path is covered end-to-end by TestCurlTransportExitError*; here
	// only the truncation marker formatting is exercised directly.
	big := &limitedBuffer{limit: 4}
	big.Write([]byte("0123456789"))
	if got := big.String(); !strings.Contains(got, "0123") || !strings.Contains(got, "truncated") {
		t.Errorf("limitedBuffer.String = %q", got)
	}
	if n, _ := big.Write([]byte("more")); n != 4 {
		t.Errorf("limitedBuffer.Write n = %d", n)
	}
}

func TestWriteCurlHeaderFileModesAndCleanup(t *testing.T) {
	parent := t.TempDir()
	hf, err := writeCurlHeaderFile(parent, []byte("A: b\n"))
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(hf.path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("header file mode = %o, want 600", fi.Mode().Perm())
	}
	di, err := os.Stat(hf.dir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("header dir mode = %o, want 700", di.Mode().Perm())
	}
	if got := readTestFile(t, hf.path); got != "A: b\n" {
		t.Errorf("content = %q", got)
	}
	hf.remove()
	hf.remove() // idempotent
	if _, err := os.Stat(hf.dir); !os.IsNotExist(err) {
		t.Errorf("dir not removed: %v", err)
	}
	entries, _ := os.ReadDir(parent)
	if len(entries) != 0 {
		t.Errorf("leftovers in parent: %v", entries)
	}
}

func TestWriteCurlHeaderFileFailurePaths(t *testing.T) {
	boom := errors.New("boom")
	base := defaultCurlFileOps()
	realDir := t.TempDir()

	t.Run("mkdirTemp fails", func(t *testing.T) {
		ops := base
		ops.mkdirTemp = func(dir, pattern string) (string, error) { return "", boom }
		if _, err := writeCurlHeaderFileWith(ops, realDir, []byte("x")); !errors.Is(err, boom) {
			t.Errorf("err = %v", err)
		}
	})

	// Each later failure must clean up the directory it created.
	for _, tc := range []struct {
		name     string
		sabotage func(*curlFileOps)
	}{
		{"chmod fails", func(ops *curlFileOps) {
			ops.chmod = func(name string, mode os.FileMode) error { return boom }
		}},
		{"open fails", func(ops *curlFileOps) {
			ops.openFile = func(name string, flag int, perm os.FileMode) (*os.File, error) { return nil, boom }
		}},
		{"write fails", func(ops *curlFileOps) {
			// A read-only file descriptor makes Write fail.
			ops.openFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				return os.OpenFile(name, os.O_RDONLY|os.O_CREATE, perm)
			}
		}},
		{"close fails", func(ops *curlFileOps) {
			ops.closeFile = func(f *os.File) error { return boom }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			ops := base
			ops.mkdirTemp = func(dir, pattern string) (string, error) {
				return os.MkdirTemp(parent, pattern)
			}
			tc.sabotage(&ops)
			_, err := writeCurlHeaderFileWith(ops, parent, []byte("A: b\n"))
			if err == nil {
				t.Fatal("expected error")
			}
			entries, _ := os.ReadDir(parent)
			if len(entries) != 0 {
				t.Errorf("private dir leaked after %s: %v", tc.name, entries)
			}
		})
	}
}

func TestCurlTransportHeaderFileWriteError(t *testing.T) {
	// An unwritable TempDir parent must fail before curl is exec'd.
	parent := filepath.Join(t.TempDir(), "does-not-exist", "nested")
	bin, capture := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\n\r\nok'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TempDir: parent})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	_, err = tp.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "write private header file") {
		t.Errorf("error = %v, want header file write failure", err)
	}
	if _, statErr := os.Stat(filepath.Join(capture, "argv")); statErr == nil {
		t.Error("curl must not run when the header file cannot be written")
	}
}

func TestCurlTransportStartErrorClosesRequestBody(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-curl")
	tp, err := NewCurlTransport(CurlConfig{Binary: missing})
	if err != nil {
		t.Fatal(err)
	}
	body := &trackingReadCloser{Reader: strings.NewReader("payload")}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://outerface.venice.ai/api", body)
	if _, err := tp.RoundTrip(req); err == nil {
		t.Fatal("expected start error")
	}
	if !body.closed {
		t.Error("request body must be closed when curl fails to start")
	}
}

type trackingReadCloser struct {
	io.Reader
	closed bool
}

func (t *trackingReadCloser) Close() error {
	t.closed = true
	return nil
}

func TestParseCurlHeadInterimOnlyNeedsMore(t *testing.T) {
	// Only an interim head so far: parser consumes it and asks for more data.
	head, consumed, err := parseCurlHead([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if head != nil {
		t.Errorf("head = %+v, want nil until a final head arrives", head)
	}
	if consumed == 0 {
		t.Error("interim head bytes should be reported as consumed")
	}
}

func TestCurlBodyReadPaths(t *testing.T) {
	newBody := func(reader io.Reader, waitErr error) *curlBody {
		pr, pw := io.Pipe()
		_ = pw.Close()
		waitCh := make(chan error, 1)
		waitCh <- waitErr
		waitDone := make(chan struct{})
		close(waitDone)
		return &curlBody{
			reader:   reader,
			pr:       pr,
			max:      0,
			kill:     func() {},
			waitCh:   waitCh,
			waitDone: waitDone,
			cleanup:  func() {},
			ctx:      context.Background(),
		}
	}

	t.Run("clean EOF", func(t *testing.T) {
		b := newBody(strings.NewReader("abc"), nil)
		out, err := io.ReadAll(b)
		if err != nil || string(out) != "abc" {
			t.Errorf("out=%q err=%v", out, err)
		}
		b.Close()
	})

	t.Run("wait error surfaces at EOF", func(t *testing.T) {
		b := newBody(strings.NewReader("abc"), errors.New("curl exited with code 7"))
		_, err := io.ReadAll(b)
		if err == nil || !strings.Contains(err.Error(), "code 7") {
			t.Errorf("err = %v", err)
		}
		b.Close()
	})

	t.Run("non-EOF read error", func(t *testing.T) {
		boom := errors.New("pipe boom")
		b := newBody(&failingReader{err: boom}, nil)
		_, err := io.ReadAll(b)
		if !errors.Is(err, boom) {
			t.Errorf("err = %v, want pipe boom", err)
		}
		b.Close()
	})

	t.Run("non-EOF read error with cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		b := newBody(&failingReader{err: errors.New("pipe boom")}, nil)
		b.ctx = ctx
		_, err := io.ReadAll(b)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		b.Close()
	})

	t.Run("EOF with cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		b := newBody(strings.NewReader(""), nil)
		b.ctx = ctx
		_, err := io.ReadAll(b)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		b.Close()
	})

	t.Run("body bound", func(t *testing.T) {
		b := newBody(strings.NewReader("abcdef"), nil)
		b.max = 3
		killed := false
		b.kill = func() { killed = true }
		_, err := io.ReadAll(b)
		if err == nil || !strings.Contains(err.Error(), "exceeds 3") {
			t.Errorf("err = %v", err)
		}
		if !killed {
			t.Error("body bound must kill curl")
		}
		b.Close()
	})

	t.Run("finish waits for running child", func(t *testing.T) {
		// waitCh not yet ready and waitDone not closed: finish must block until
		// the child reports, then record the status.
		pr, pw := io.Pipe()
		_ = pw.Close()
		waitCh := make(chan error, 1)
		waitDone := make(chan struct{})
		b := &curlBody{
			reader:   strings.NewReader(""),
			pr:       pr,
			kill:     func() {},
			waitCh:   waitCh,
			waitDone: waitDone,
			cleanup:  func() {},
			ctx:      context.Background(),
		}
		go func() {
			waitCh <- errors.New("late exit")
			close(waitDone)
		}()
		_, err := io.ReadAll(b)
		if err == nil || !strings.Contains(err.Error(), "late exit") {
			t.Errorf("err = %v, want late exit", err)
		}
		b.Close()
	})
}

type failingReader struct{ err error }

func (f *failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestCurlTransportHeaderBoundIncompleteHead(t *testing.T) {
	// No terminating blank line: the bound must fire on the buffered partial
	// head, not only on complete heads.
	bin, _ := fakeCurl(t, `
printf 'HTTP/1.1 200 OK\r\nX-Big: '
i=0
while [ $i -lt 100 ]; do printf 'aaaaaaaaaa'; i=$((i+1)); done
sleep 30
`)
	tempParent := t.TempDir()
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TempDir: tempParent, MaxHeaderBytes: 100, WaitDelay: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	_, err = tp.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Errorf("error = %v, want header bound exceeded", err)
	}
	entries, _ := os.ReadDir(tempParent)
	if len(entries) != 0 {
		t.Errorf("private header dir leaked: %v", entries)
	}
}
