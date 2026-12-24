package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Optional exec-based curl transport.
//
// This file is self-contained: nothing here edits VeniceClient. Integration is
// later a one-liner, because *CurlTransport is an http.RoundTripper:
//
//	tp, _ := NewCurlTransport(CurlConfig{Binary: "/opt/curl-impersonate/curl_chrome131", Impersonate: true})
//	client := NewVeniceClient(sessionPath, clerkBase, apiBase, &http.Client{Transport: tp})
//
// Security contract:
//   - HTTPS only, host allow-list (Venice hosts by default), no URL userinfo.
//   - No shell: the binary is exec'd directly with an argv array.
//   - Headers (which carry cookies and bearer tokens) never appear in argv or
//     the environment; they are written to a 0600 file inside a fresh 0700
//     directory and passed as -H @file. The file is removed as soon as curl
//     has read its headers (the response head arrives) and on every exit path.
//   - Request body travels over stdin (--data-binary @-), not argv.
//   - Response head, body and stderr are bounded; stderr is truncated, not
//     allowed to grow without limit.
//   - Context cancellation and Body.Close kill the whole process group.
//   - No redirects are requested or followed (-L is never passed).
//
// Stock mode forces HTTP/1.1 and takes the User-Agent through -A (header order
// matters to Cloudflare). Impersonate mode invokes a curl-impersonate wrapper
// and leaves the wrapper's fingerprint headers (User-Agent, Accept, sec-ch-*,
// ...) untouched; only API headers are added. Live compatibility with Venice or
// Cloudflare is NOT claimed: TLS flags are time/IP dependent measurements.

const (
	// DefaultCurlMaxHeaderBytes bounds the buffered response head (including
	// interim 1xx heads) before it is parsed.
	DefaultCurlMaxHeaderBytes int64 = 1 << 20
	// DefaultCurlMaxStderrBytes bounds retained curl stderr for error messages.
	DefaultCurlMaxStderrBytes int64 = 64 << 10
	// DefaultCurlMaxBodyBytes bounds the streamed response body.
	DefaultCurlMaxBodyBytes int64 = 1 << 30
	// DefaultCurlWaitDelay bounds waiting for a child that will not exit or
	// that leaves pipes open after cancellation.
	DefaultCurlWaitDelay = 5 * time.Second
)

var defaultCurlAllowedHosts = []string{"outerface.venice.ai", "clerk.venice.ai"}

// DefaultCurlAllowedHosts returns the built-in Venice host allow-list.
func DefaultCurlAllowedHosts() []string {
	return append([]string(nil), defaultCurlAllowedHosts...)
}

// OpenSSLTLSArgs returns the ClientHello flags measured against the Venice
// inference route on 2026-12-02 (see venice-code-audit/vednix docs/PROTOCOL.md:
// only --tlsv1.3 --curves X25519 passed; the earlier three-group set stopped
// passing that day). The measurement is time- and IP-dependent, so callers must
// choose deliberately and may override with CurlConfig.TLSArgs (empty means no
// extra flags). Only meaningful for stock OpenSSL curl builds.
func OpenSSLTLSArgs() []string {
	return []string{"--tlsv1.3", "--curves", "X25519"}
}

// CurlConfig configures a CurlTransport.
type CurlConfig struct {
	// Binary is the curl executable or wrapper script to exec. Required.
	// Stock curl and curl-impersonate wrappers (curl_chrome131, ...) are both
	// supported; select wrapper behaviour with Impersonate.
	Binary string
	// Impersonate selects wrapper mode: no --http1.1, no -A and no TLSArgs;
	// fingerprint headers owned by the wrapper are not overridden.
	Impersonate bool
	// AllowedHosts is the HTTPS host allow-list. Empty uses the Venice defaults.
	// Entries are bare host names (no scheme, port, path or userinfo); any port
	// on an allowed host is permitted so local test servers work.
	AllowedHosts []string
	// TLSArgs are extra stock-mode flags, e.g. OpenSSLTLSArgs(). Nil and empty
	// both send no extra flags. Must be empty in Impersonate mode.
	TLSArgs []string
	// MaxHeaderBytes, MaxStderrBytes, MaxBodyBytes bound the response head,
	// retained stderr and streamed body. Values <= 0 select the defaults.
	MaxHeaderBytes int64
	MaxStderrBytes int64
	MaxBodyBytes   int64
	// WaitDelay bounds post-cancellation waits. <= 0 selects the default.
	WaitDelay time.Duration
	// TempDir is the parent for the private header directory. Empty uses the
	// OS temporary directory. Exposed so tests can assert no leftovers.
	TempDir string
}

// CurlTransport is an http.RoundTripper that execs curl.
type CurlTransport struct {
	binary       string
	impersonate  bool
	allowedHosts map[string]struct{}
	tlsArgs      []string
	maxHeader    int64
	maxStderr    int64
	maxBody      int64
	waitDelay    time.Duration
	tempDir      string
	stdinPipe    func() (r, w *os.File, err error)
}

var _ http.RoundTripper = (*CurlTransport)(nil)

// NewCurlTransport validates cfg without executing anything or using the network.
func NewCurlTransport(cfg CurlConfig) (*CurlTransport, error) {
	if cfg.Binary == "" {
		return nil, errors.New("curl transport: CurlConfig.Binary is required")
	}
	if cfg.Impersonate && len(cfg.TLSArgs) > 0 {
		return nil, errors.New("curl transport: TLSArgs must be empty in Impersonate mode; the wrapper owns the ClientHello")
	}
	hosts := cfg.AllowedHosts
	if len(hosts) == 0 {
		hosts = defaultCurlAllowedHosts
	}
	allowed := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return nil, errors.New("curl transport: empty AllowedHosts entry")
		}
		if strings.ContainsAny(h, "/:@") {
			return nil, fmt.Errorf("curl transport: AllowedHosts entry %q must be a bare host name", h)
		}
		allowed[h] = struct{}{}
	}
	t := &CurlTransport{
		binary:       cfg.Binary,
		impersonate:  cfg.Impersonate,
		allowedHosts: allowed,
		tlsArgs:      append([]string(nil), cfg.TLSArgs...),
		maxHeader:    defaultIfNonPositive(cfg.MaxHeaderBytes, DefaultCurlMaxHeaderBytes),
		maxStderr:    defaultIfNonPositive(cfg.MaxStderrBytes, DefaultCurlMaxStderrBytes),
		maxBody:      defaultIfNonPositive(cfg.MaxBodyBytes, DefaultCurlMaxBodyBytes),
		waitDelay:    cfg.WaitDelay,
		tempDir:      cfg.TempDir,
		stdinPipe:    os.Pipe,
	}
	if t.waitDelay <= 0 {
		t.waitDelay = DefaultCurlWaitDelay
	}
	return t, nil
}

func defaultIfNonPositive(v, def int64) int64 {
	if v <= 0 {
		return def
	}
	return v
}

// impersonateWrapperHeaders are fingerprint headers the curl-impersonate
// wrappers set themselves. In Impersonate mode they are dropped from the
// private header file so the wrapper's fingerprint is not overridden; API
// headers (Authorization, Cookie, Content-Type, Origin, Referer, x-venice-*)
// still pass through.
var impersonateWrapperHeaders = map[string]struct{}{
	"user-agent":                {},
	"accept":                    {},
	"accept-language":           {},
	"accept-encoding":           {},
	"upgrade-insecure-requests": {},
	"sec-ch-ua":                 {},
	"sec-ch-ua-mobile":          {},
	"sec-ch-ua-platform":        {},
	"sec-fetch-dest":            {},
	"sec-fetch-mode":            {},
	"sec-fetch-site":            {},
	"sec-fetch-user":            {},
}

var curlHomeOps = struct {
	mkdirTemp func(string, string) (string, error)
	chmod     func(string, os.FileMode) error
	remove    func(string) error
}{os.MkdirTemp, os.Chmod, os.Remove}

var makeCurlHome = func(parent string) (string, error) {
	home, err := curlHomeOps.mkdirTemp(parent, "curl-home-")
	if err != nil {
		return "", err
	}
	if err := curlHomeOps.chmod(home, 0o700); err != nil {
		_ = curlHomeOps.remove(home)
		return "", err
	}
	return home, nil
}

func closeHTTPRequestBody(req *http.Request) error {
	if req.Body == nil {
		return nil
	}
	return req.Body.Close()
}

// curlRequestBodyReader records a Read failure as soon as Read returns it.
// The non-blocking send lets process completion observe the error without
// waiting for a copy goroutine that may be stuck in a later Read.
type curlRequestBodyReader struct {
	reader io.Reader
	errCh  chan<- error
}

func (r curlRequestBodyReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if err != nil && err != io.EOF {
		select {
		case r.errCh <- err:
		default:
		}
	}
	return n, err
}

// curlstdinWriter hides *os.File.ReadFrom so io.Copy cannot bypass the
// request-body reader wrapper and its error recording.
type curlStdinWriter struct {
	io.Writer
}

// RoundTrip implements http.RoundTripper. Non-2xx responses are returned as
// responses (not errors), exactly like net/http; the caller inspects StatusCode.
func (t *CurlTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	method, url, err := t.validateRequest(req)
	if err != nil {
		return nil, err
	}
	headerContent, userAgent, err := t.headerFileContent(req)
	if err != nil {
		return nil, err
	}
	hf, err := writeCurlHeaderFile(t.tempDir, headerContent)
	if err != nil {
		return nil, fmt.Errorf("curl transport: write private header file: %w", err)
	}
	hasBody := req.Body != nil && req.Body != http.NoBody
	args := t.buildArgs(method, url, hf.path, userAgent, hasBody)

	cmd := exec.Command(t.binary, args...)
	// Own process group so cancellation and Close kill wrapper children too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = t.waitDelay
	// No credentials are ever added to the environment. Use a separate fresh,
	// empty 0700 home so neither the parent environment nor a wrapper can select
	// a curlrc. Only process execution and explicitly permitted CA settings pass.
	home, err := makeCurlHome(t.tempDir)
	if err != nil {
		hf.remove()
		_ = closeHTTPRequestBody(req)
		return nil, fmt.Errorf("curl transport: create private home: %w", err)
	}
	cleanupHome := func() { _ = os.RemoveAll(home) }
	cmd.Env = []string{"HOME=" + home, "CURL_HOME=" + home}
	for _, key := range []string{"PATH", "CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	var stdinReader, stdinWriter *os.File
	if hasBody {
		// Give exec an *os.File so Wait never waits on a goroutine reading the
		// caller's request body. The independent copy below can remain blocked
		// in an arbitrary Read without delaying process exit or response Close.
		var pipeErr error
		stdinReader, stdinWriter, pipeErr = t.stdinPipe()
		if pipeErr != nil {
			hf.remove()
			cleanupHome()
			_ = closeHTTPRequestBody(req)
			return nil, fmt.Errorf("curl transport: create stdin pipe: %w", pipeErr)
		}
		cmd.Stdin = stdinReader
	}
	stderr := &limitedBuffer{limit: t.maxStderr}
	cmd.Stderr = stderr
	pr, pw := io.Pipe()
	cmd.Stdout = pw

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		if stdinReader != nil {
			_ = stdinReader.Close()
			_ = stdinWriter.Close()
		}
		hf.remove()
		cleanupHome()
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("curl transport: start %s: %w", t.binary, err)
	}

	var closeBodyOnce sync.Once
	closeRequestBody := func() {
		closeBodyOnce.Do(func() {
			_ = closeHTTPRequestBody(req)
		})
	}
	requestBodyReadErrCh := make(chan error, 1)
	if stdinWriter != nil {
		// Start succeeded: exec has duplicated the read descriptor into the
		// child, so the parent must not keep its copy open.
		_ = stdinReader.Close()
		go func() {
			body := curlRequestBodyReader{reader: req.Body, errCh: requestBodyReadErrCh}
			_, _ = io.Copy(curlStdinWriter{Writer: stdinWriter}, body)
			_ = stdinWriter.Close()
		}()
	}
	var killOnce sync.Once
	kill := func() {
		killOnce.Do(func() {
			// Close the request body to release a cancellable stdin copy. An
			// arbitrarily stuck external Read cannot be forcibly interrupted.
			closeRequestBody()
			if stdinWriter != nil {
				_ = stdinWriter.Close()
			}
			// cmd.Start succeeded, so Process is non-nil here.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		})
	}
	waitCh := make(chan error, 1)
	waitDone := make(chan struct{})
	go func() {
		err := cmd.Wait()
		if stdinWriter != nil {
			_ = stdinWriter.Close()
		}
		var bodyReadErr error
		select {
		case bodyReadErr = <-requestBodyReadErrCh:
		default:
		}
		closeRequestBody()
		if ctxErr := ctx.Err(); ctxErr != nil && err != nil {
			err = ctxErr
		} else if err != nil {
			err = curlWaitError(err, stderr)
		} else if bodyReadErr != nil {
			err = fmt.Errorf("curl transport: read request body: %w", bodyReadErr)
		}
		waitCh <- err
		// Do not propagate a post-head failure into the pipe here: after the
		// response head has been returned, curl's exit status belongs to the
		// body reader, not to the pipe (otherwise a fully-buffered body would
		// turn a delivered response into a spurious mid-stream error).
		_ = pw.Close()
		cleanupHome()
		close(waitDone)
	}()
	go func() {
		select {
		case <-ctx.Done():
			kill()
		case <-waitDone:
		}
	}()
	abort := func() {
		kill()
		_ = pr.Close()
		<-waitDone
		hf.remove()
		cleanupHome()
	}

	var buf []byte
	tmp := make([]byte, 32*1024)
	for {
		head, consumed, err := parseCurlHead(buf)
		if err != nil {
			abort()
			return nil, err
		}
		if head != nil {
			// consumed spans every interim head plus the final head, because buf
			// is kept intact until the final head arrives.
			if int64(consumed) > t.maxHeader {
				abort()
				return nil, fmt.Errorf("curl transport: response headers exceed %d bytes", t.maxHeader)
			}
			// A response head means curl has long since read -H @file.
			hf.remove()
			rest := append([]byte(nil), buf[consumed:]...)
			body := &curlBody{
				reader:   io.MultiReader(bytes.NewReader(rest), pr),
				pr:       pr,
				max:      t.maxBody,
				kill:     kill,
				waitCh:   waitCh,
				waitDone: waitDone,
				cleanup:  func() { hf.remove(); cleanupHome() },
				ctx:      ctx,
			}
			return &http.Response{
				Status:        head.status,
				StatusCode:    head.code,
				Proto:         head.proto,
				ProtoMajor:    head.major,
				ProtoMinor:    head.minor,
				Header:        head.header,
				Body:          body,
				ContentLength: -1,
				Request:       req,
			}, nil
		}
		if int64(len(buf)) > t.maxHeader {
			abort()
			return nil, fmt.Errorf("curl transport: response headers exceed %d bytes", t.maxHeader)
		}
		n, readErr := pr.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if readErr != nil {
			abort()
			waitErr := <-waitCh
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			if waitErr != nil {
				return nil, waitErr
			}
			// The pipe only fails when curl exited (EOF) or was closed locally;
			// with no wait error and no context error this is a clean exit that
			// never produced a response head.
			return nil, fmt.Errorf("curl transport: no response head before curl exited: %w", readErr)
		}
	}
}

func (t *CurlTransport) validateRequest(req *http.Request) (method, url string, err error) {
	if req.URL == nil {
		return "", "", errors.New("curl transport: request has nil URL")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return "", "", fmt.Errorf("curl transport: only https URLs are allowed, got scheme %q", req.URL.Scheme)
	}
	if req.URL.User != nil {
		return "", "", errors.New("curl transport: userinfo in the request URL is not allowed")
	}
	host := strings.ToLower(req.URL.Hostname())
	if _, ok := t.allowedHosts[host]; !ok {
		return "", "", fmt.Errorf("curl transport: host %q is not allowed", host)
	}
	method = req.Method
	if method == "" {
		method = http.MethodGet
	}
	if !validToken(method) {
		return "", "", fmt.Errorf("curl transport: invalid HTTP method %q", req.Method)
	}
	return method, req.URL.String(), nil
}

// headerFileContent renders the -H @file contents and the stock-mode User-Agent.
// Header names and values are validated so nothing can inject extra lines.
func (t *CurlTransport) headerFileContent(req *http.Request) (content []byte, userAgent string, err error) {
	var b strings.Builder
	keys := make([]string, 0, len(req.Header))
	for k := range req.Header {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		lower := strings.ToLower(k)
		values := req.Header[k]
		if lower == "user-agent" {
			if t.impersonate || len(values) == 0 {
				continue
			}
			userAgent = values[0]
			if err := validHeaderValue(userAgent); err != nil {
				return nil, "", fmt.Errorf("curl transport: User-Agent %w", err)
			}
			continue
		}
		if t.impersonate {
			if _, drop := impersonateWrapperHeaders[lower]; drop {
				continue
			}
		}
		if !validToken(k) {
			return nil, "", fmt.Errorf("curl transport: invalid header name %q", k)
		}
		for _, v := range values {
			if err := validHeaderValue(v); err != nil {
				return nil, "", fmt.Errorf("curl transport: header %q %w", k, err)
			}
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	// Suppress Expect: 100-continue for larger bodies.
	b.WriteString("Expect:\n")
	return []byte(b.String()), userAgent, nil
}

func validHeaderValue(v string) error {
	if strings.ContainsAny(v, "\r\n") {
		return errors.New("value contains CR or LF")
	}
	return nil
}

// validToken reports whether s is an RFC 7230 token (method or header name).
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 32 || c >= 127 || strings.ContainsRune("()<>@,;:\\\"/[]?={}", rune(c)) {
			return false
		}
	}
	return true
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func (t *CurlTransport) buildArgs(method, url, headerPath, userAgent string, hasBody bool) []string {
	args := []string{"-q", "--disable", "-sS"}
	if !t.impersonate {
		args = append(args, "--http1.1")
	}
	args = append(args, "--no-buffer", "--proto", "=https")
	if !t.impersonate {
		args = append(args, t.tlsArgs...)
	}
	// -D - writes the response head to stdout; no -L, so no redirects.
	args = append(args, "-D", "-", "-X", method, "-H", "@"+headerPath)
	if userAgent != "" {
		args = append(args, "-A", userAgent)
	}
	if hasBody {
		args = append(args, "--data-binary", "@-")
	}
	// Enforced options come after wrapper-owned and caller-supplied arguments,
	// immediately before the URL, so earlier flags cannot re-enable redirects,
	// insecure TLS or proxies. --disable must also be repeated here because -q
	// is only honored as the first argument by some curl versions.
	args = append(args, "--disable", "--no-location", "--no-insecure",
		"--noproxy", "*", "--suppress-connect-headers")
	return append(args, url)
}

// curlHeaderFile is a private 0600 header file inside a fresh 0700 directory.
type curlHeaderFile struct {
	dir  string
	path string
	ops  curlFileOps
	once sync.Once
}

// curlFileOps is the filesystem boundary for the private header file. It exists
// so failure paths (unwritable parent, chmod/open/write/close errors) are
// deterministically testable without fault-injection harnesses.
type curlFileOps struct {
	mkdirTemp func(dir, pattern string) (string, error)
	chmod     func(name string, mode os.FileMode) error
	openFile  func(name string, flag int, perm os.FileMode) (*os.File, error)
	closeFile func(f *os.File) error
	remove    func(name string) error
}

func defaultCurlFileOps() curlFileOps {
	return curlFileOps{
		mkdirTemp: os.MkdirTemp,
		chmod:     os.Chmod,
		openFile:  os.OpenFile,
		closeFile: (*os.File).Close,
		remove:    os.Remove,
	}
}

func writeCurlHeaderFile(parent string, content []byte) (*curlHeaderFile, error) {
	return writeCurlHeaderFileWith(defaultCurlFileOps(), parent, content)
}

func writeCurlHeaderFileWith(ops curlFileOps, parent string, content []byte) (*curlHeaderFile, error) {
	dir, err := ops.mkdirTemp(parent, "curl-headers-")
	if err != nil {
		return nil, err
	}
	hf := &curlHeaderFile{dir: dir, path: filepath.Join(dir, "headers"), ops: ops}
	fail := func(err error) (*curlHeaderFile, error) {
		hf.remove()
		return nil, err
	}
	// MkdirTemp already uses 0700; make it explicit so the contract does not
	// depend on umask or library defaults.
	if err := ops.chmod(dir, 0o700); err != nil {
		return fail(err)
	}
	f, err := ops.openFile(hf.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(err)
	}
	if _, err := f.Write(content); err != nil {
		_ = ops.closeFile(f)
		return fail(err)
	}
	if err := ops.closeFile(f); err != nil {
		return fail(err)
	}
	return hf, nil
}

// remove deletes the header file and its directory; safe to call repeatedly.
func (hf *curlHeaderFile) remove() {
	hf.once.Do(func() {
		_ = hf.ops.remove(hf.path)
		_ = hf.ops.remove(hf.dir)
	})
}

// curl writes "HTTP/1.1 200 OK" and, for HTTP/2, "HTTP/2 204" (no minor).
var curlStatusLineRe = regexp.MustCompile(`^HTTP/(\d+)(?:\.(\d+))? (\d{3})(?:[ \t](.*))?$`)

var curlHeadSeparator = []byte("\r\n\r\n")

// curlHead is one parsed final (non-1xx) response head.
type curlHead struct {
	proto  string
	major  int
	minor  int
	code   int
	status string
	header http.Header
}

// parseCurlHead parses complete head blocks from buf. Interim 1xx heads are
// skipped. consumed counts bytes that can be dropped from buf; when head is
// non-nil, buf[consumed:] is the first body data. head is nil when more data
// is needed.
func parseCurlHead(buf []byte) (head *curlHead, consumed int, err error) {
	rest := buf
	offset := 0
	for {
		idx := bytes.Index(rest, curlHeadSeparator)
		if idx < 0 {
			return nil, offset, nil
		}
		block := rest[:idx]
		rest = rest[idx+len(curlHeadSeparator):]
		offset += idx + len(curlHeadSeparator)
		lines := strings.Split(string(block), "\r\n")
		m := curlStatusLineRe.FindStringSubmatch(lines[0])
		if m == nil {
			return nil, offset, fmt.Errorf("curl transport: unexpected response head: %q", lines[0])
		}
		code, _ := strconv.Atoi(m[3])
		if code >= 100 && code < 200 {
			continue
		}
		// A proxy's successful CONNECT response precedes the origin response.
		// --suppress-connect-headers normally removes it, but never expose the
		// proxy head as the origin response if a curl build still emits it.
		if code == 200 && strings.EqualFold(strings.TrimSpace(m[4]), "connection established") {
			continue
		}
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		h := make(http.Header)
		for _, line := range lines[1:] {
			// No line can be empty: any "\r\n\r\n" would have ended the block.
			colon := strings.Index(line, ":")
			if colon <= 0 {
				return nil, offset, fmt.Errorf("curl transport: malformed response header line %q", line)
			}
			name := strings.TrimSpace(line[:colon])
			if !validToken(name) {
				return nil, offset, fmt.Errorf("curl transport: malformed response header line %q", line)
			}
			h.Add(name, strings.TrimSpace(line[colon+1:]))
		}
		status := m[3]
		if m[4] != "" {
			status += " " + m[4]
		}
		proto := "HTTP/" + m[1]
		if m[2] != "" {
			proto += "." + m[2]
		}
		return &curlHead{
			proto:  proto,
			major:  major,
			minor:  minor,
			code:   code,
			status: status,
			header: h,
		}, offset, nil
	}
}

// curlWaitError turns a Wait error into a bounded, readable message.
func curlWaitError(err error, stderr *limitedBuffer) error {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return fmt.Errorf("curl transport: curl exited with code %d: %s", exitErr.ExitCode(), msg)
		}
		return fmt.Errorf("curl transport: curl exited with code %d", exitErr.ExitCode())
	}
	return fmt.Errorf("curl transport: wait for curl: %w", err)
}

// limitedBuffer retains at most limit bytes and reports how many were dropped.
type limitedBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	limit   int64
	dropped int64
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	remaining := w.limit - int64(w.buf.Len())
	if remaining <= 0 {
		w.dropped += int64(len(p))
		return len(p), nil
	}
	if int64(len(p)) > remaining {
		w.buf.Write(p[:remaining])
		w.dropped += int64(len(p)) - remaining
	} else {
		w.buf.Write(p)
	}
	return len(p), nil
}

func (w *limitedBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.buf.String()
	if w.dropped > 0 {
		s += fmt.Sprintf("... (%d stderr bytes truncated)", w.dropped)
	}
	return s
}

// curlBody streams the response body from curl's stdout. Close kills the
// process group, reaps the child and removes any remaining private files.
// A curl failure after the response head (non-zero exit, cancellation) is
// reported by Read once the buffered stream is exhausted, so a response whose
// head was already delivered is never silently truncated.
type curlBody struct {
	reader   io.Reader
	pr       *io.PipeReader
	max      int64
	read     int64
	kill     func()
	waitCh   chan error
	waitDone chan struct{}
	cleanup  func()
	ctx      context.Context

	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
	waitErr   error
	waitReady bool
}

// finish records curl's exit status. It is called when the stream ends or the
// body is closed; the status is then reported by Read at EOF.
func (b *curlBody) finish() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.waitReady {
		return
	}
	b.waitReady = true
	select {
	case err := <-b.waitCh:
		b.waitErr = err
	default:
		// Child still running: wait for it now that the pipe hit EOF or was
		// closed, so Close never returns while curl is alive. The wait goroutine
		// sends on waitCh before closing waitDone, so the receive cannot miss.
		<-b.waitDone
		b.waitErr = <-b.waitCh
	}
}

func (b *curlBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, errors.New("curl transport: read on closed response body")
	}
	b.mu.Unlock()
	n, err := b.reader.Read(p)
	if n > 0 {
		b.read += int64(n)
		if b.max > 0 && b.read > b.max {
			b.kill()
			return n, fmt.Errorf("curl transport: response body exceeds %d bytes", b.max)
		}
	}
	if err == nil {
		return n, nil
	}
	if !errors.Is(err, io.EOF) {
		if ctxErr := b.ctx.Err(); ctxErr != nil {
			return n, ctxErr
		}
		return n, err
	}
	// Stream exhausted: surface curl's exit status, if any.
	b.finish()
	b.mu.Lock()
	waitErr := b.waitErr
	b.mu.Unlock()
	if ctxErr := b.ctx.Err(); ctxErr != nil {
		return n, ctxErr
	}
	if waitErr != nil {
		return n, waitErr
	}
	return n, io.EOF
}

func (b *curlBody) Close() error {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		b.kill()
		_ = b.pr.Close()
		<-b.waitDone
		b.finish()
		b.cleanup()
	})
	return nil
}
