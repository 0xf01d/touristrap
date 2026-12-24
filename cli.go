package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const maxCLISecretBytes = 4096

type cliDeps interface {
	Login(context.Context, cliOptions, *http.Client) (LoginResult, error)
	LoadSession(string) (Session, error)
	NewUpstream(string, string, string, *http.Client) *VeniceClient
	NewHTTPServer(string, http.Handler) runHTTPServer
}

type productionCLIDeps struct{ productionRunDeps }

func (productionCLIDeps) Login(ctx context.Context, opts cliOptions, client *http.Client) (LoginResult, error) {
	login, err := NewClerkLogin(LoginConfig{
		HTTP: client, WebOrigin: opts.webOrigin, ClerkBase: opts.clerkBase,
		ClerkQuery:  opts.clerkQuery,
		SessionPath: opts.sessionPath, UserAgent: opts.userAgent,
		Browser: opts.browser, OS: opts.browserOS,
	})
	if err != nil {
		return LoginResult{}, err
	}
	if opts.completeLogin {
		return login.CompleteLogin(ctx, opts.code)
	}
	return login.Login(ctx, opts.email, opts.password)
}

func readCLISecretFile(path string) (string, error) {
	return readCLISecretFileWith(path, os.Lstat, os.ReadFile)
}

func readCLISecretFileWith(path string, lstat func(string) (os.FileInfo, error), readFile func(string) ([]byte, error)) (string, error) {
	info, err := lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		return "", errors.New("secret file must be a regular non-symlink file with mode 0600")
	}
	if info.Size() > maxCLISecretBytes {
		return "", errors.New("secret file too large")
	}
	data, err := readFile(path)
	if err != nil {
		return "", err
	}
	if len(data) > maxCLISecretBytes {
		return "", errors.New("secret file too large")
	}
	value := strings.TrimSuffix(string(data), "\n")
	value = strings.TrimSuffix(value, "\r")
	if strings.TrimSpace(value) == "" {
		return "", errors.New("secret file is empty")
	}
	return value, nil
}

func buildCLIHTTPClient(opts cliOptions) (*http.Client, error) {
	client := newRunHTTPClient()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	switch opts.transport {
	case "", "go":
		return client, nil
	case "curl":
		allowedHosts, err := cliCurlAllowedHosts(opts.webOrigin, opts.clerkBase, opts.apiBase)
		if err != nil {
			return nil, err
		}
		transport, err := NewCurlTransport(CurlConfig{
			Binary: opts.curlBinary, Impersonate: opts.impersonate,
			AllowedHosts: allowedHosts,
			TLSArgs:      opts.tlsArgs, MaxBodyBytes: defaultMaxUpstream,
		})
		if err != nil {
			return nil, err
		}
		client.Transport = transport
		return client, nil
	default:
		return nil, fmt.Errorf("unsupported transport %q", opts.transport)
	}
}

func cliCurlAllowedHosts(origins ...string) ([]string, error) {
	seen := make(map[string]struct{}, len(origins))
	hosts := make([]string, 0, len(origins))
	for _, raw := range origins {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil {
			return nil, errors.New("invalid upstream origin")
		}
		host := strings.ToLower(u.Hostname())
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		return nil, errors.New("curl transport requires upstream origins")
	}
	return hosts, nil
}

func loadOptionalLoginJar(client *VeniceClient, sessionPath string, origins ...string) error {
	return loadOptionalLoginJarWithLstat(client, sessionPath, os.Lstat, origins...)
}

func loadOptionalLoginJarWithLstat(client *VeniceClient, sessionPath string, lstat func(string) (os.FileInfo, error), origins ...string) error {
	path := sessionPath + ".cookies.json"
	if _, err := lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return client.LoadLoginCookieJar(path, origins...)
}

func runCLIWithDeps(ctx context.Context, opts cliOptions, output io.Writer, deps cliDeps) error {
	client, err := buildCLIHTTPClient(opts)
	if err != nil {
		return err
	}
	if opts.login || opts.completeLogin {
		result, err := deps.Login(ctx, opts, client)
		if err != nil {
			return err
		}
		switch result.Status {
		case LoginStatusSuccess:
			fmt.Fprintln(output, "login successful")
			return nil
		case LoginStatusNeedsSecondFactor:
			fmt.Fprintf(output, "needs_second_factor strategy=%s safe_identifier=%s state=%s\n", result.Strategy, result.SafeIdentifier, result.PendingStatePath)
			return nil
		default:
			return errors.New("login returned an unknown status")
		}
	}
	cfg, err := LoadConfig(Config{Listen: opts.listen, APIKey: opts.apiKey, SessionFile: opts.sessionPath})
	if err != nil {
		return err
	}
	if _, err := deps.LoadSession(cfg.SessionFile); err != nil {
		return fmt.Errorf("load session: %w", err)
	}
	upstream := deps.NewUpstream(cfg.SessionFile, opts.clerkBase, opts.apiBase, client)
	if err := upstream.SetClerkQuery(opts.clerkQuery); err != nil {
		return err
	}
	if err := loadOptionalLoginJar(upstream, cfg.SessionFile, opts.webOrigin, opts.clerkBase, opts.apiBase); err != nil {
		return fmt.Errorf("load login cookie jar: %w", err)
	}
	server := deps.NewHTTPServer(cfg.Listen, NewServer(cfg, upstream))
	fmt.Fprintf(output, "touristrap listening on http://%s (loopback, bearer auth required)\n", cfg.Listen)
	return server.ListenAndServe()
}
