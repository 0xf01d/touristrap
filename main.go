package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "touristrap:", err)
		os.Exit(1)
	}
}

type cliOptions struct {
	listen        string
	apiKey        string
	sessionPath   string
	clerkBase     string
	clerkQuery    string
	apiBase       string
	webOrigin     string
	printKey      bool
	transport     string
	curlBinary    string
	impersonate   bool
	tlsArgs       []string
	login         bool
	completeLogin bool
	email         string
	password      string
	passwordFile  string
	code          string
	codeFile      string
	userAgent     string
	browser       string
	browserOS     string
}

func parseCLIFlags(args []string, home, envAPIKey string, output io.Writer) (cliOptions, error) {
	var opts cliOptions
	flags := flag.NewFlagSet("touristrap", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.listen, "listen", "127.0.0.1:3456", "loopback listen address")
	flags.StringVar(&opts.apiKey, "api-key", envAPIKey, "client bearer token (or VENICE_PROXY_API_KEY)")
	flags.StringVar(&opts.sessionPath, "session", filepath.Join(home, ".config", "touristrap", "session.json"), "Venice session JSON file")
	flags.StringVar(&opts.clerkBase, "clerk-base", "https://clerk.venice.ai", "Clerk base URL")
	flags.StringVar(&opts.clerkQuery, "clerk-query", clerkVersion, "Clerk API/JS version query")
	flags.StringVar(&opts.apiBase, "api-base", "https://outerface.venice.ai", "Venice inference base URL")
	flags.BoolVar(&opts.printKey, "print-key", false, "generate and print a random client API key, then exit")
	flags.StringVar(&opts.webOrigin, "web-origin", "https://venice.ai", "Venice web origin")
	flags.StringVar(&opts.transport, "transport", "go", "upstream transport: go or curl")
	flags.StringVar(&opts.curlBinary, "curl-binary", "", "curl or curl-impersonate wrapper path (required for curl transport)")
	flags.BoolVar(&opts.impersonate, "impersonate", false, "use curl wrapper fingerprint without stock TLS/HTTP flags")
	flags.StringVar(&opts.userAgent, "user-agent", defaultLoginUserAgent, "browser User-Agent for upstream requests")
	flags.StringVar(&opts.browser, "browser", "chrome_131", "browser profile metadata")
	flags.StringVar(&opts.browserOS, "browser-os", "macos", "browser OS profile metadata")
	flags.BoolVar(&opts.login, "login", false, "perform Clerk email/password login and exit")
	flags.BoolVar(&opts.completeLogin, "complete-login", false, "complete pending second-factor login and exit")
	flags.StringVar(&opts.email, "email", "", "Venice account email for -login")
	flags.StringVar(&opts.passwordFile, "password-file", "", "0600 file containing the Venice password (never use argv)")
	flags.StringVar(&opts.codeFile, "code-file", "", "0600 file containing the second-factor code (never use argv)")
	var tlsArgs string
	flags.StringVar(&tlsArgs, "curl-tls-args", "", "space-separated extra stock-curl TLS flags")
	var err error
	if err = flags.Parse(args); err != nil {
		return cliOptions{}, err
	}
	opts.tlsArgs = strings.Fields(tlsArgs)
	for _, raw := range []string{opts.webOrigin, opts.clerkBase, opts.apiBase} {
		if _, err := loginBaseURL(raw); err != nil {
			return cliOptions{}, errors.New("upstream endpoints must use HTTPS, or HTTP only on loopback")
		}
	}
	probe := NewVeniceClient("", opts.clerkBase, opts.apiBase, nil)
	if err := probe.SetClerkQuery(opts.clerkQuery); err != nil {
		return cliOptions{}, err
	}
	opts.clerkQuery = probe.clerkQuery()
	if opts.transport != "" && opts.transport != "go" && opts.transport != "curl" {
		return cliOptions{}, errors.New("transport must be go or curl")
	}
	if opts.transport == "curl" && opts.curlBinary == "" {
		return cliOptions{}, errors.New("curl-binary is required for curl transport")
	}
	if opts.transport != "curl" && (opts.curlBinary != "" || opts.impersonate || len(opts.tlsArgs) > 0) {
		return cliOptions{}, errors.New("curl options require -transport curl")
	}
	if opts.login && opts.completeLogin {
		return cliOptions{}, errors.New("login and complete-login are mutually exclusive")
	}
	if opts.login {
		if opts.email == "" || opts.passwordFile == "" {
			return cliOptions{}, errors.New("login requires email and password-file")
		}
		if opts.codeFile != "" {
			return cliOptions{}, errors.New("code-file is only for complete-login")
		}
		opts.password, err = readCLISecretFile(opts.passwordFile)
		if err != nil {
			return cliOptions{}, fmt.Errorf("read password file: %w", err)
		}
	}
	if opts.completeLogin {
		if opts.codeFile == "" {
			return cliOptions{}, errors.New("complete-login requires code-file")
		}
		opts.code, err = readCLISecretFile(opts.codeFile)
		if err != nil {
			return cliOptions{}, fmt.Errorf("read code file: %w", err)
		}
		opts.code = strings.TrimSpace(opts.code)
	}
	if opts.printKey {
		key, err := randomKey()
		if err != nil {
			return cliOptions{}, err
		}
		fmt.Fprintln(output, key)
	}
	return opts, nil
}

type runHTTPServer interface {
	ListenAndServe() error
}

type runDeps interface {
	LoadSession(string) (Session, error)
	NewUpstream(string, string, string, *http.Client) *VeniceClient
	NewHTTPServer(string, http.Handler) runHTTPServer
}

type productionRunDeps struct{}

func (productionRunDeps) LoadSession(path string) (Session, error) {
	return LoadSession(path)
}

func (productionRunDeps) NewUpstream(sessionPath, clerkBase, apiBase string, client *http.Client) *VeniceClient {
	return NewVeniceClient(sessionPath, clerkBase, apiBase, client)
}

func (productionRunDeps) NewHTTPServer(addr string, handler http.Handler) runHTTPServer {
	return newRunHTTPServer(addr, handler)
}

func newRunHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      15 * time.Minute,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
}

func newRunHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: 15 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return errors.New("redirects are disabled") },
	}
}

func run() error {
	opts, err := parseCLIFlags(os.Args[1:], os.Getenv("HOME"), os.Getenv("VENICE_PROXY_API_KEY"), os.Stdout)
	if err != nil {
		return err
	}
	if opts.printKey {
		return nil
	}
	return runCLIWithDeps(context.Background(), opts, os.Stderr, productionCLIDeps{})
}

func runWithDeps(opts cliOptions, stderr io.Writer, deps runDeps) error {
	cfg, err := LoadConfig(Config{Listen: opts.listen, APIKey: opts.apiKey, SessionFile: opts.sessionPath})
	if err != nil {
		return err
	}
	if _, err := deps.LoadSession(cfg.SessionFile); err != nil {
		return fmt.Errorf("load session: %w", err)
	}
	upstream := deps.NewUpstream(cfg.SessionFile, opts.clerkBase, opts.apiBase, newRunHTTPClient())
	server := deps.NewHTTPServer(cfg.Listen, NewServer(cfg, upstream))
	fmt.Fprintf(stderr, "touristrap listening on http://%s (loopback, bearer auth required)\n", cfg.Listen)
	return server.ListenAndServe()
}

func randomKey() (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
