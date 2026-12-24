package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLILoginOptionsDefaults(t *testing.T) {
	opts, err := parseCLIFlags([]string{}, "/home/test", "env-key-123456", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.transport != "go" || opts.curlBinary != "" || opts.impersonate || opts.login || opts.completeLogin || opts.email != "" || opts.passwordFile != "" || opts.codeFile != "" {
		t.Fatalf("unexpected new defaults: %+v", opts)
	}
}

func TestCLILoginOptionsParse(t *testing.T) {
	dir := privateSessionDir(t)
	passwordFile := filepath.Join(dir, "password")
	codeFile := filepath.Join(dir, "code")
	if err := os.WriteFile(passwordFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codeFile, []byte("123456"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, err := parseCLIFlags([]string{
		"-login", "-email", "user@example.test", "-password-file", passwordFile,
		"-transport", "curl", "-curl-binary", "/opt/curl", "-impersonate",
	}, "/home/test", "env-key-123456", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.login || opts.email != "user@example.test" || opts.passwordFile != passwordFile || opts.password != "secret" || opts.transport != "curl" || opts.curlBinary != "/opt/curl" || !opts.impersonate {
		t.Fatalf("parsed login options = %+v", opts)
	}
	opts, err = parseCLIFlags([]string{"-complete-login", "-code-file", codeFile}, "/home/test", "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.completeLogin || opts.codeFile != codeFile || opts.code != "123456" {
		t.Fatalf("parsed completion options = %+v", opts)
	}
}

func TestCLILoginOptionsRejectInvalidCombinations(t *testing.T) {
	missing := filepath.Join(privateSessionDir(t), "missing")
	argsWithMissingSecrets := [][]string{
		{"-login", "-email", "user@example.test", "-password-file", missing},
		{"-complete-login", "-code-file", missing},
	}
	for _, args := range argsWithMissingSecrets {
		if _, err := parseCLIFlags(args, "/home/test", "", io.Discard); err == nil || !strings.Contains(err.Error(), "read") {
			t.Fatalf("secret read error not propagated for %v: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"-transport", "invalid"},
		{"-api-base", "http://example.com"},
		{"-clerk-base", "http://example.com"},
		{"-web-origin", "http://example.com"},
		{"-clerk-query", "%zz"},
		{"-transport", "curl"},
		{"-curl-binary", "/opt/curl"},
		{"-impersonate"},
		{"-login", "-complete-login"},
		{"-login"},
		{"-login", "-email", "user@example.test"},
		{"-complete-login"},
		{"-login", "-email", "user@example.test", "-password-file", "a", "-code-file", "b"},
	} {
		if _, err := parseCLIFlags(args, "/home/test", "", io.Discard); err == nil {
			t.Fatalf("invalid options accepted: %v", args)
		}
	}
}

func TestCLIReadSecretFilePermissionsAndContents(t *testing.T) {
	dir := privateSessionDir(t)
	path := filepath.Join(dir, "secret")
	if err := os.WriteFile(path, []byte("  secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readCLISecretFile(path)
	if err != nil || got != "  secret-value" {
		t.Fatalf("secret = %q, %v", got, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readCLISecretFile(path); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("permissive secret error = %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readCLISecretFile(link); err == nil {
		t.Fatal("symlink secret accepted")
	}
	large := filepath.Join(dir, "large")
	if err := os.WriteFile(large, make([]byte, 4097), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCLISecretFile(large); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("large secret error = %v", err)
	}
	if _, err := readCLISecretFile(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Fatalf("missing secret error = %v", err)
	}
	if err := os.WriteFile(path, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCLISecretFile(path); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty secret error = %v", err)
	}
}

func TestCLIReadSecretFileInjectedFailures(t *testing.T) {
	validInfo := fakeFileInfo{name: "secret", mode: 0o600, size: 6}
	want := errors.New("injected")
	if _, err := readCLISecretFileWith("x", func(string) (os.FileInfo, error) { return nil, want }, os.ReadFile); !errors.Is(err, want) {
		t.Fatalf("lstat error = %v", err)
	}
	if _, err := readCLISecretFileWith("x", func(string) (os.FileInfo, error) { return validInfo, nil }, func(string) ([]byte, error) { return nil, want }); !errors.Is(err, want) {
		t.Fatalf("read error = %v", err)
	}
	largeInfo := fakeFileInfo{name: "secret", mode: 0o600, size: maxCLISecretBytes + 1}
	if _, err := readCLISecretFileWith("x", func(string) (os.FileInfo, error) { return largeInfo, nil }, os.ReadFile); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("stat size error = %v", err)
	}
	if _, err := readCLISecretFileWith("x", func(string) (os.FileInfo, error) { return validInfo, nil }, func(string) ([]byte, error) { return make([]byte, maxCLISecretBytes+1), nil }); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("read size error = %v", err)
	}
}

func TestCLIBuildHTTPClientTransportSelection(t *testing.T) {
	client, err := buildCLIHTTPClient(cliOptions{transport: "go", webOrigin: "https://venice.ai", clerkBase: "https://clerk.venice.ai", apiBase: "https://outerface.venice.ai"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := client.Transport.(*http.Transport); !ok {
		t.Fatalf("go transport = %T", client.Transport)
	}
	if err := client.CheckRedirect(nil, nil); err == nil {
		t.Fatal("go client follows redirects")
	}
	client, err = buildCLIHTTPClient(cliOptions{transport: "", curlBinary: ""})
	if err != nil {
		t.Fatal(err)
	}
	client, err = buildCLIHTTPClient(cliOptions{transport: "curl", curlBinary: "/does/not/exist", webOrigin: "https://venice.ai", clerkBase: "https://clerk.venice.ai", apiBase: "https://outerface.venice.ai"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := client.Transport.(*CurlTransport); !ok {
		t.Fatalf("curl transport = %T", client.Transport)
	}
	tp := client.Transport.(*CurlTransport)
	for _, host := range []string{"venice.ai", "clerk.venice.ai", "outerface.venice.ai"} {
		if _, ok := tp.allowedHosts[host]; !ok {
			t.Fatalf("curl allowed hosts missing %s: %+v", host, tp.allowedHosts)
		}
	}
	if err := client.CheckRedirect(nil, nil); err == nil {
		t.Fatal("curl client follows redirects")
	}
	client, err = buildCLIHTTPClient(cliOptions{transport: "curl", curlBinary: "/opt/curl", impersonate: true, webOrigin: "https://venice.ai", clerkBase: "https://clerk.venice.ai", apiBase: "https://outerface.venice.ai"})
	if err != nil {
		t.Fatal(err)
	}
	tp = client.Transport.(*CurlTransport)
	if !tp.impersonate {
		t.Fatal("impersonate flag not propagated")
	}
	if _, err := buildCLIHTTPClient(cliOptions{transport: "curl", curlBinary: "/opt/curl", impersonate: true, tlsArgs: []string{"--tlsv1.3"}, webOrigin: "https://venice.ai", clerkBase: "https://clerk.venice.ai", apiBase: "https://outerface.venice.ai"}); err == nil {
		t.Fatal("impersonate accepted stock TLS args")
	}
	if _, err := buildCLIHTTPClient(cliOptions{transport: "curl", curlBinary: "/opt/curl", webOrigin: "://bad"}); err == nil {
		t.Fatal("invalid curl origin accepted")
	}
	hosts, err := cliCurlAllowedHosts("https://Venice.ai", "https://venice.ai", "https://clerk.venice.ai")
	if err != nil || len(hosts) != 2 || hosts[0] != "venice.ai" || hosts[1] != "clerk.venice.ai" {
		t.Fatalf("allowed hosts = %v, %v", hosts, err)
	}
	if _, err := cliCurlAllowedHosts(); err == nil {
		t.Fatal("empty curl origins accepted")
	}
	if _, err := cliCurlAllowedHosts("https://user@venice.ai"); err == nil {
		t.Fatal("curl origin userinfo accepted")
	}
	if _, err := buildCLIHTTPClient(cliOptions{transport: "invalid"}); err == nil {
		t.Fatal("invalid transport accepted")
	}
}

func TestCLIRunLoginUsesInjectedLogin(t *testing.T) {
	called := false
	deps := &fakeCLIDeps{login: func(ctx context.Context, opts cliOptions, client *http.Client) (LoginResult, error) {
		called = true
		if opts.email != "user@example.test" || opts.password != "secret" {
			t.Fatalf("login options = %+v", opts)
		}
		return LoginResult{Status: LoginStatusSuccess}, nil
	}}
	opts := cliOptions{login: true, email: "user@example.test", password: "secret", sessionPath: "session.json", transport: "go"}
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("login function not called")
	}
}

func TestCLIRunLoginReportsPendingAndCompletion(t *testing.T) {
	var output strings.Builder
	deps := &fakeCLIDeps{login: func(ctx context.Context, opts cliOptions, client *http.Client) (LoginResult, error) {
		return LoginResult{Status: LoginStatusNeedsSecondFactor, PendingStatePath: "session.json.2fa", Strategy: "email_code", SafeIdentifier: "u***@example.test"}, nil
	}}
	opts := cliOptions{login: true, email: "user@example.test", password: "secret", sessionPath: "session.json", transport: "go"}
	if err := runCLIWithDeps(context.Background(), opts, &output, deps); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "needs_second_factor") || !strings.Contains(output.String(), "session.json.2fa") || strings.Contains(output.String(), "secret") {
		t.Fatalf("pending output = %q", output.String())
	}
	called := false
	deps.login = func(ctx context.Context, opts cliOptions, client *http.Client) (LoginResult, error) {
		called = true
		if !opts.completeLogin || opts.code != "123456" {
			t.Fatalf("completion options = %+v", opts)
		}
		return LoginResult{Status: LoginStatusSuccess}, nil
	}
	opts = cliOptions{completeLogin: true, code: "123456", sessionPath: "session.json", transport: "go"}
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("completion function not called")
	}
}

func TestCLIRunLoginRejectsUnknownStatusAndErrors(t *testing.T) {
	opts := cliOptions{login: true, email: "user@example.test", password: "secret", sessionPath: "session.json", transport: "go"}
	deps := &fakeCLIDeps{login: func(context.Context, cliOptions, *http.Client) (LoginResult, error) {
		return LoginResult{Status: "unknown"}, nil
	}}
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err == nil || !strings.Contains(err.Error(), "unknown status") {
		t.Fatalf("unknown status error = %v", err)
	}
	deps.login = func(context.Context, cliOptions, *http.Client) (LoginResult, error) {
		return LoginResult{}, errors.New("login HTTP status 401")
	}
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("login error = %v", err)
	}
	deps.login = nil
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("missing login error = %v", err)
	}
	if err := runCLIWithDeps(context.Background(), cliOptions{transport: "invalid"}, io.Discard, deps); err == nil {
		t.Fatal("invalid runner transport accepted")
	}
}

func TestCLILoadOptionalCookieJar(t *testing.T) {
	dir := privateSessionDir(t)
	sessionPath := filepath.Join(dir, "session.json")
	client := NewVeniceClient(sessionPath, "https://clerk.test", "https://outerface.venice.ai", nil)
	if err := loadOptionalLoginJar(client, sessionPath, "https://clerk.test", "https://venice.ai"); err != nil {
		t.Fatalf("missing optional jar: %v", err)
	}
	want := errors.New("injected lstat")
	if err := loadOptionalLoginJarWithLstat(client, sessionPath, func(string) (os.FileInfo, error) { return nil, want }); !errors.Is(err, want) {
		t.Fatalf("lstat error = %v", err)
	}
	jarPath := sessionPath + ".cookies.json"
	if err := os.WriteFile(jarPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := loadOptionalLoginJar(client, sessionPath, "https://clerk.test"); err == nil {
		t.Fatal("invalid optional jar accepted")
	}
}

func TestCLIProductionLoginAgainstFakeServers(t *testing.T) {
	if _, err := (productionCLIDeps{}).Login(context.Background(), cliOptions{webOrigin: "://bad", clerkBase: "https://clerk.test", sessionPath: "session.json"}, nil); err == nil {
		t.Fatal("invalid production login config accepted")
	}
	f := newFakeLoginProtocol(t)
	opts := cliOptions{
		login: true, email: "person@example.test", password: "test-password-not-a-real-credential",
		sessionPath: f.sessionPath, transport: "go", webOrigin: f.web.URL, clerkBase: f.clerk.URL,
		userAgent: "login-test-agent", browser: "chrome_test", browserOS: "test-os",
	}
	var output strings.Builder
	if err := runCLIWithDeps(context.Background(), opts, &output, productionCLIDeps{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "login successful") {
		t.Fatalf("output = %q", output.String())
	}
	session, err := LoadSession(f.sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if session.Client != "cookie-client" || session.SessionID != "sess_test_123" || session.UID != "user_test_123" {
		t.Fatalf("session = %+v", session)
	}
	upstream := NewVeniceClient(f.sessionPath, f.clerk.URL, "https://outerface.invalid", f.web.Client())
	if err := loadOptionalLoginJar(upstream, f.sessionPath, f.web.URL, f.clerk.URL); err != nil {
		t.Fatal(err)
	}
	u := f.clerk.URL + "/v1/client"
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	if got := upstream.cookieHeaderForRequest(req.URL, upstream.currentSession()); !strings.Contains(got, "__client=cookie-client") || !strings.Contains(got, "clerk_ancillary=keep-me") {
		t.Fatalf("upstream cookies = %q", got)
	}
}

func TestCLIProductionCompleteLoginAgainstFakeServers(t *testing.T) {
	f := newFakeLoginProtocol(t)
	f.factors = []map[string]any{{"strategy": "totp", "safe_identifier": "p***@example.test"}}
	first := cliOptions{login: true, email: "person@example.test", password: "test-password-not-a-real-credential", sessionPath: f.sessionPath, transport: "go", webOrigin: f.web.URL, clerkBase: f.clerk.URL, userAgent: "login-test-agent", browser: "chrome_test", browserOS: "test-os"}
	if err := runCLIWithDeps(context.Background(), first, io.Discard, productionCLIDeps{}); err != nil {
		t.Fatal(err)
	}
	second := cliOptions{completeLogin: true, code: "123456", sessionPath: f.sessionPath, transport: "go", webOrigin: f.web.URL, clerkBase: f.clerk.URL, userAgent: "login-test-agent", browser: "chrome_test", browserOS: "test-os"}
	if err := runCLIWithDeps(context.Background(), second, io.Discard, productionCLIDeps{}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(f.sessionPath); err != nil {
		t.Fatal(err)
	}
}

func TestCLIRunServerErrorsAndSuccessPath(t *testing.T) {
	opts := cliOptions{listen: "127.0.0.1:0", apiKey: "long-enough-key", sessionPath: "session.json", transport: "go"}
	deps := &fakeCLIDeps{}
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err == nil || !strings.Contains(err.Error(), "API key") {
		t.Fatalf("config error = %v", err)
	}
	opts.apiKey = "01234567890123456789012345678901"
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err == nil || !strings.Contains(err.Error(), "load session") {
		t.Fatalf("session error = %v", err)
	}
	dir := privateSessionDir(t)
	opts.sessionPath = filepath.Join(dir, "session.json")
	if err := SaveSession(opts.sessionPath, Session{Client: "cookie", UserAgent: "agent"}); err != nil {
		t.Fatal(err)
	}
	deps.serverErr = errors.New("serve failed")
	opts.clerkQuery = "%zz"
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err == nil || !strings.Contains(err.Error(), "Clerk query") {
		t.Fatalf("query error = %v", err)
	}
	opts.clerkQuery = clerkVersion
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err == nil || !strings.Contains(err.Error(), "serve failed") {
		t.Fatalf("serve error = %v", err)
	}
	if err := os.WriteFile(opts.sessionPath+".cookies.json", []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runCLIWithDeps(context.Background(), opts, io.Discard, deps); err == nil || !strings.Contains(err.Error(), "load login cookie jar") {
		t.Fatalf("jar error = %v", err)
	}
}

type fakeFileInfo struct {
	name string
	mode os.FileMode
	size int64
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

type fakeCLIDeps struct {
	login     func(context.Context, cliOptions, *http.Client) (LoginResult, error)
	serverErr error
}

func (d *fakeCLIDeps) Login(ctx context.Context, opts cliOptions, client *http.Client) (LoginResult, error) {
	if d.login == nil {
		return LoginResult{}, errors.New("not implemented")
	}
	return d.login(ctx, opts, client)
}

func (d *fakeCLIDeps) LoadSession(path string) (Session, error) {
	return LoadSession(path)
}

func (d *fakeCLIDeps) NewUpstream(sessionPath, clerkBase, apiBase string, client *http.Client) *VeniceClient {
	return NewVeniceClient(sessionPath, clerkBase, apiBase, client)
}

func (d *fakeCLIDeps) NewHTTPServer(addr string, handler http.Handler) runHTTPServer {
	return fakeRunHTTPServer{server: &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: time.Second}, err: d.serverErr}
}
