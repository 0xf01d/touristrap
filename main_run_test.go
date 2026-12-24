package main

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type fakeRunDeps struct {
	loadSession func(string) (Session, error)
	client      *VeniceClient
	server      *http.Server
}

func (d *fakeRunDeps) LoadSession(path string) (Session, error) {
	if d.loadSession != nil {
		return d.loadSession(path)
	}
	return Session{Client: "cookie", UserAgent: "agent"}, nil
}

func (d *fakeRunDeps) NewUpstream(sessionPath, clerkBase, apiBase string, client *http.Client) *VeniceClient {
	d.client = NewVeniceClient(sessionPath, clerkBase, apiBase, client)
	return d.client
}

func (d *fakeRunDeps) NewHTTPServer(addr string, handler http.Handler) runHTTPServer {
	d.server = newRunHTTPServer(addr, handler)
	return fakeRunHTTPServer{server: d.server, err: errors.New("serve failed")}
}

type fakeRunHTTPServer struct {
	server *http.Server
	err    error
}

func (s fakeRunHTTPServer) ListenAndServe() error { return s.err }

func TestParseCLIFlagsDefaultsAndPrintKey(t *testing.T) {
	opts, err := parseCLIFlags([]string{}, "/home/test", "env-key-123456", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.listen != "127.0.0.1:3456" || opts.apiKey != "env-key-123456" || opts.clerkBase != "https://clerk.venice.ai" || opts.apiBase != "https://outerface.venice.ai" {
		t.Fatalf("defaults = %+v", opts)
	}
	if opts.sessionPath != "/home/test/.config/touristrap/session.json" {
		t.Fatalf("session path = %q", opts.sessionPath)
	}

	var output bytes.Buffer
	opts, err = parseCLIFlags([]string{"-print-key", "-listen", "[::1]:0", "-api-key", "flag-key-123456", "-session", "session.json", "-clerk-base", "http://127.0.0.1:8081", "-api-base", "http://127.0.0.1:8082"}, "/home/test", "env-key-123456", &output)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.printKey || opts.listen != "[::1]:0" || opts.apiKey != "flag-key-123456" || opts.sessionPath != "session.json" || opts.clerkBase != "http://127.0.0.1:8081" || opts.apiBase != "http://127.0.0.1:8082" {
		t.Fatalf("parsed options = %+v", opts)
	}
	key := strings.TrimSpace(output.String())
	if len(key) != 64 {
		t.Fatalf("printed key = %q", key)
	}
}

func TestParseCLIFlagsRejectsInvalidInput(t *testing.T) {
	if _, err := parseCLIFlags([]string{"-unknown"}, "", "", io.Discard); err == nil {
		t.Fatal("expected unknown flag error")
	}
}

const printKeyFailureHelper = "GO_TEST_PRINT_KEY_FAILURE_HELPER"

func TestParseCLIFlagsPrintKeyReturnsEntropyError(t *testing.T) {
	if os.Getenv(printKeyFailureHelper) == "1" {
		cryptorand.Reader = errorReader{err: errors.New("injected print-key entropy failure")}
		_, err := parseCLIFlags([]string{"-print-key"}, "", "", io.Discard)
		if err == nil || !strings.Contains(err.Error(), "injected print-key entropy failure") {
			os.Exit(90)
		}
		os.Exit(0)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestParseCLIFlagsPrintKeyReturnsEntropyError$")
	cmd.Env = append(os.Environ(), printKeyFailureHelper+"=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal("print-key entropy subprocess timed out")
	}
	if err != nil {
		t.Fatalf("print-key entropy failure was not returned: %v\n%s", err, output)
	}
}

func TestProductionRunDepsAdapters(t *testing.T) {
	deps := productionRunDeps{}
	path := privateSessionPath(t)
	want := Session{Client: "cookie", UserAgent: "agent"}
	if err := SaveSession(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := deps.LoadSession(path)
	if err != nil || got != want {
		t.Fatalf("LoadSession = %+v, %v", got, err)
	}
	client := deps.NewUpstream(path, "http://clerk.test/", "http://api.test/", nil)
	if client.SessionPath != path || client.ClerkBase != "http://clerk.test" || client.APIBase != "http://api.test" || client.HTTP == nil {
		t.Fatalf("NewUpstream = %#v", client)
	}
	server := deps.NewHTTPServer("127.0.0.1:0", http.NotFoundHandler())
	concrete, ok := server.(*http.Server)
	if !ok || concrete.Addr != "127.0.0.1:0" || concrete.Handler == nil {
		t.Fatalf("NewHTTPServer = %#v", server)
	}
}

func TestRunWithDependenciesConfigAndSessionErrors(t *testing.T) {
	deps := fakeRunDeps{}
	err := runWithDeps(cliOptions{listen: "bad", apiKey: "short", sessionPath: "unused"}, io.Discard, &deps)
	if err == nil || !strings.Contains(err.Error(), "invalid listen address") {
		t.Fatalf("config error = %v", err)
	}

	deps.loadSession = func(string) (Session, error) { return Session{}, errors.New("session failed") }
	err = runWithDeps(cliOptions{listen: "127.0.0.1:0", apiKey: "long-enough-key-123456", sessionPath: "session.json"}, io.Discard, &deps)
	if err == nil || !strings.Contains(err.Error(), "load session: session failed") {
		t.Fatalf("session error = %v", err)
	}
}

func TestRunWithDependenciesConstructsAndServes(t *testing.T) {
	session := Session{Client: "cookie", UserAgent: "agent"}
	deps := fakeRunDeps{loadSession: func(path string) (Session, error) {
		if path != "session.json" {
			t.Fatalf("session path = %q", path)
		}
		return session, nil
	}}
	var stderr bytes.Buffer
	err := runWithDeps(cliOptions{
		listen: "127.0.0.1:0", apiKey: "long-enough-key-123456", sessionPath: "session.json",
		clerkBase: "http://clerk.test", apiBase: "http://api.test",
	}, &stderr, &deps)
	if err == nil || err.Error() != "serve failed" {
		t.Fatalf("serve error = %v", err)
	}
	if deps.client == nil || deps.client.SessionPath != "session.json" || deps.client.ClerkBase != "http://clerk.test" || deps.client.APIBase != "http://api.test" {
		t.Fatalf("upstream = %#v", deps.client)
	}
	if deps.client.HTTP == nil || deps.client.HTTP.Timeout.String() != "15m0s" || deps.client.HTTP.CheckRedirect == nil {
		t.Fatalf("HTTP client = %#v", deps.client.HTTP)
	}
	if deps.server == nil || deps.server.Addr != "127.0.0.1:0" || deps.server.Handler == nil || deps.server.ReadHeaderTimeout.String() != "10s" || deps.server.ReadTimeout.String() != "30s" || deps.server.WriteTimeout.String() != "15m0s" || deps.server.IdleTimeout.String() != "1m0s" || deps.server.MaxHeaderBytes != 32<<10 {
		t.Fatalf("server = %#v", deps.server)
	}
	if !strings.Contains(stderr.String(), "touristrap listening on http://127.0.0.1:0") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	transport, ok := deps.client.HTTP.Transport.(*http.Transport)
	if !ok || transport.MaxIdleConns != 8 || transport.IdleConnTimeout.String() != "1m30s" || transport.TLSHandshakeTimeout.String() != "15s" || transport.ExpectContinueTimeout.String() != "2s" || transport.ForceAttemptHTTP2 {
		t.Fatalf("transport = %#v", deps.client.HTTP.Transport)
	}
	if err := deps.client.HTTP.CheckRedirect(nil, nil); err == nil || err.Error() != "redirects are disabled" {
		t.Fatalf("redirect error = %v", err)
	}
}
