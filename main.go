package main

import (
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
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "touristrap:", err)
		os.Exit(1)
	}
}

type cliOptions struct {
	listen      string
	apiKey      string
	sessionPath string
	clerkBase   string
	apiBase     string
	printKey    bool
}

func parseCLIFlags(args []string, home, envAPIKey string, output io.Writer) (cliOptions, error) {
	var opts cliOptions
	flags := flag.NewFlagSet("touristrap", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.listen, "listen", "127.0.0.1:3456", "loopback listen address")
	flags.StringVar(&opts.apiKey, "api-key", envAPIKey, "client bearer token (or VENICE_PROXY_API_KEY)")
	flags.StringVar(&opts.sessionPath, "session", filepath.Join(home, ".config", "touristrap", "session.json"), "Venice session JSON file")
	flags.StringVar(&opts.clerkBase, "clerk-base", "https://clerk.venice.ai", "Clerk base URL")
	flags.StringVar(&opts.apiBase, "api-base", "https://outerface.venice.ai", "Venice inference base URL")
	flags.BoolVar(&opts.printKey, "print-key", false, "generate and print a random client API key, then exit")
	if err := flags.Parse(args); err != nil {
		return cliOptions{}, err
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
	return runWithDeps(opts, os.Stderr, productionRunDeps{})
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
