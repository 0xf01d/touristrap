package main

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCurlTransportScrubsEnvironmentAndHardensCurlConfig(t *testing.T) {
	bin, capture := fakeCurl(t, `
printf '%s\n' "$HOME" > "$CAP/home_during"
printf '%s\n' "$CURL_HOME" > "$CAP/curl_home_during"
stat -c '%a' "$HOME" > "$CAP/home_mode_during"
find "$HOME" -mindepth 1 -maxdepth 1 -printf '%f\n' > "$CAP/home_entries_during"
printf 'HTTP/1.1 204 No Content\r\n\r\n'`)
	maliciousHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(maliciousHome, ".curlrc"), []byte("location\ninsecure\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", maliciousHome)
	t.Setenv("CURL_HOME", maliciousHome)
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
	t.Setenv("https_proxy", "http://proxy.invalid:8080")
	t.Setenv("ALL_PROXY", "http://proxy.invalid:8080")
	t.Setenv("NO_PROXY", "*")
	t.Setenv("VENICE_PROXY_API_KEY", "secret-api-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-aws-key")
	t.Setenv("CURL_CA_BUNDLE", "/tmp/test-ca.pem")
	t.Setenv("SSL_CERT_FILE", "/tmp/test-cert.pem")
	t.Setenv("SSL_CERT_DIR", "/tmp/test-certs")
	t.Setenv("PATH", os.Getenv("PATH"))

	tp, err := NewCurlTransport(CurlConfig{Binary: bin, Impersonate: true})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://outerface.venice.ai/api", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	env := readTestFile(t, filepath.Join(capture, "env"))
	for _, unwanted := range []string{"HTTPS_PROXY=", "https_proxy=", "ALL_PROXY=", "all_proxy=", "NO_PROXY=", "no_proxy=", "VENICE_PROXY_API_KEY=", "AWS_SECRET_ACCESS_KEY=", "secret-api-key", "secret-aws-key", maliciousHome} {
		if strings.Contains(env, unwanted) {
			t.Errorf("environment contains forbidden value %q", unwanted)
		}
	}
	for _, wanted := range []string{"CURL_CA_BUNDLE=/tmp/test-ca.pem", "SSL_CERT_FILE=/tmp/test-cert.pem", "SSL_CERT_DIR=/tmp/test-certs", "PATH="} {
		if !strings.Contains(env, wanted) {
			t.Errorf("environment missing allowed value %q:\n%s", wanted, env)
		}
	}
	home := strings.TrimSpace(readTestFile(t, filepath.Join(capture, "home_during")))
	curlHome := strings.TrimSpace(readTestFile(t, filepath.Join(capture, "curl_home_during")))
	if home == "" || home == maliciousHome || curlHome != home {
		t.Errorf("HOME=%q CURL_HOME=%q, want same private directory", home, curlHome)
	}
	headerPath := readTestFile(t, filepath.Join(capture, "header_path"))
	if home == filepath.Dir(headerPath) {
		t.Error("HOME must be a separate empty directory, not the non-empty header directory")
	}
	if got := strings.TrimSpace(readTestFile(t, filepath.Join(capture, "home_mode_during"))); got != "700" {
		t.Errorf("private home mode = %s, want 700", got)
	}
	if entries := readTestFile(t, filepath.Join(capture, "home_entries_during")); entries != "" {
		t.Errorf("private home was not empty during exec: %q", entries)
	}
	if _, statErr := os.Stat(home); !os.IsNotExist(statErr) {
		t.Errorf("private home still exists after cleanup: %v", statErr)
	}

	args := readTestLines(t, filepath.Join(capture, "argv"))
	requireArgs(t, args, "--disable", "--no-location", "--no-insecure", "--noproxy", "*", "--suppress-connect-headers")
	if got, _ := argAfter(args, "--noproxy"); got != "*" {
		t.Errorf("--noproxy = %q, want *", got)
	}
}

func TestCurlTransportHardeningOverridesTLSArgs(t *testing.T) {
	bin, capture := fakeCurl(t, `printf 'HTTP/1.1 204 No Content\r\n\r\n'`)
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TLSArgs: []string{
		"--location", "--insecure", "--proxy", "http://proxy.invalid:8080", "--tls-max", "1.2",
	}})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://clerk.venice.ai/v1/client", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	args := readTestLines(t, filepath.Join(capture, "argv"))
	last := func(flag string) int {
		index := -1
		for i, arg := range args {
			if arg == flag {
				index = i
			}
		}
		return index
	}
	for enabled, disabled := range map[string]string{"--location": "--no-location", "--insecure": "--no-insecure", "--proxy": "--noproxy"} {
		if last(enabled) > last(disabled) {
			t.Errorf("configurable %s appears after enforced %s; argv=%q", enabled, disabled, args)
		}
	}
}

func TestCurlTransportWrapperIgnoresCurlrcAndInheritedProxy(t *testing.T) {
	wrapper := "/opt/data/profiles/mistral5/cache/scratch/curl-impersonate-v2.5.0/curl_chrome131"
	if _, err := os.Stat(wrapper); err != nil {
		t.Skip("supplied wrapper unavailable")
	}
	var originHits atomic.Int32
	var redirectHits atomic.Int32
	var proxyHits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		_, _ = io.WriteString(w, "redirect-target")
	}))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Location", target.URL+"/landing")
		w.WriteHeader(http.StatusFound)
	}))
	defer origin.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "proxy forbidden", http.StatusForbidden)
	}))
	defer proxy.Close()

	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".curlrc"), []byte("location\ninsecure\nproxy = "+proxy.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("CURL_HOME", home)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	t.Setenv("all_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	ca := filepath.Join(t.TempDir(), "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw})
	if err := os.WriteFile(ca, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURL_CA_BUNDLE", ca)

	originURL, _ := url.Parse(origin.URL)
	tp, err := NewCurlTransport(CurlConfig{Binary: wrapper, Impersonate: true, AllowedHosts: []string{originURL.Hostname()}, WaitDelay: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, origin.URL+"/start", nil)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want origin 302 without following redirect; body=%q", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Location"); got != target.URL+"/landing" {
		t.Errorf("Location = %q", got)
	}
	if originHits.Load() != 1 || redirectHits.Load() != 0 || proxyHits.Load() != 0 {
		t.Errorf("origin hits=%d redirect hits=%d proxy hits=%d; want 1, 0, 0", originHits.Load(), redirectHits.Load(), proxyHits.Load())
	}
}

func TestParseCurlHeadSkipsProxyConnectHead(t *testing.T) {
	buf := []byte("HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r\n" +
		"HTTP/1.1 201 Created\r\nX-Origin: yes\r\n\r\nBODY")
	head, consumed, err := parseCurlHead(buf)
	if err != nil {
		t.Fatal(err)
	}
	if head == nil || head.code != http.StatusCreated {
		t.Fatalf("head = %+v, want final origin 201", head)
	}
	if got := head.header.Get("X-Origin"); got != "yes" {
		t.Errorf("X-Origin = %q, want yes", got)
	}
	if _, present := head.header["Proxy-Agent"]; present {
		t.Error("proxy headers leaked into origin response")
	}
	if got := string(buf[consumed:]); got != "BODY" {
		t.Errorf("remaining body = %q, want BODY", got)
	}
}

func TestParseCurlHeadConnectHeadNeedsFinalHead(t *testing.T) {
	head, _, err := parseCurlHead([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if head != nil {
		t.Fatalf("CONNECT head returned as final response: %+v", head)
	}
}

func TestCurlTransportPrivateHomeFailureCleansUp(t *testing.T) {
	original := makeCurlHome
	t.Cleanup(func() { makeCurlHome = original })
	boom := errors.New("home failure")
	makeCurlHome = func(string) (string, error) { return "", boom }

	bin, capture := fakeCurl(t, `printf 'HTTP/1.1 200 OK\r\n\r\nok'`)
	tempParent := t.TempDir()
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TempDir: tempParent})
	if err != nil {
		t.Fatal(err)
	}
	body := &trackingReadCloser{Reader: strings.NewReader("payload")}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://outerface.venice.ai/api", body)
	_, err = tp.RoundTrip(req)
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want home failure", err)
	}
	if !body.closed {
		t.Error("request body must close when private home creation fails")
	}
	if entries, _ := os.ReadDir(tempParent); len(entries) != 0 {
		t.Errorf("private files leaked after home failure: %v", entries)
	}
	if _, statErr := os.Stat(filepath.Join(capture, "argv")); statErr == nil {
		t.Error("curl must not run when private home creation fails")
	}
}

func TestMakeCurlHomeFailures(t *testing.T) {
	originalOps := curlHomeOps
	t.Cleanup(func() { curlHomeOps = originalOps })
	boom := errors.New("boom")

	t.Run("mkdir failure", func(t *testing.T) {
		curlHomeOps = originalOps
		curlHomeOps.mkdirTemp = func(string, string) (string, error) { return "", boom }
		if _, err := makeCurlHome(t.TempDir()); !errors.Is(err, boom) {
			t.Fatalf("error = %v, want mkdir failure", err)
		}
	})

	t.Run("chmod failure removes directory", func(t *testing.T) {
		curlHomeOps = originalOps
		curlHomeOps.mkdirTemp = func(string, string) (string, error) { return "/private/home", nil }
		curlHomeOps.chmod = func(string, os.FileMode) error { return boom }
		removed := ""
		curlHomeOps.remove = func(path string) error { removed = path; return nil }
		if _, err := makeCurlHome(t.TempDir()); !errors.Is(err, boom) {
			t.Fatalf("error = %v, want chmod failure", err)
		}
		if removed != "/private/home" {
			t.Errorf("removed = %q, want failed home directory", removed)
		}
	})

	t.Run("mode and empty directory", func(t *testing.T) {
		curlHomeOps = originalOps
		parent := t.TempDir()
		home, err := makeCurlHome(parent)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(home)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Errorf("mode = %o, want 700", info.Mode().Perm())
		}
		entries, err := os.ReadDir(home)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Errorf("home not empty: %v", entries)
		}
	})
}

type regressionBlockingBody struct {
	started   chan struct{}
	release   chan struct{}
	closed    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func newRegressionBlockingBody() *regressionBlockingBody {
	return &regressionBlockingBody{started: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
}

func (b *regressionBlockingBody) Read([]byte) (int, error) {
	b.startOnce.Do(func() { close(b.started) })
	<-b.release
	return 0, io.EOF
}

func (b *regressionBlockingBody) Close() error {
	b.closeOnce.Do(func() { close(b.release); close(b.closed) })
	return nil
}

func TestCurlTransportBodyCloseClosesBlockedRequestBody(t *testing.T) {
	bin, _ := fakeCurl(t, "printf 'HTTP/1.1 200 OK\\r\\n\\r\\n'\nsleep 30\n")
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, WaitDelay: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	body := newRegressionBlockingBody()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://outerface.venice.ai/api", body)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-body.started:
	case <-time.After(2 * time.Second):
		t.Fatal("request body copy did not start")
	}
	closeReturned := make(chan struct{})
	go func() {
		_ = resp.Body.Close()
		close(closeReturned)
	}()
	select {
	case <-closeReturned:
	case <-time.After(2 * time.Second):
		_ = body.Close()
		t.Fatal("response Body.Close blocked on request body")
	}
	select {
	case <-body.closed:
	default:
		t.Error("response Body.Close did not close the request body")
	}
}
