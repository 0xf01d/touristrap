# touristrap

Minimal OpenAI-compatible proxy for Venice's web chat endpoint. Go standard library only; no third-party Go modules, package downloads, auto-updater, browser automation or JavaScript runtime. Optional upstream transport can invoke an external curl or curl-impersonate executable.

## Security properties

- Loopback-only listener; non-loopback addresses are refused at startup.
- Bearer token required on every route, compared in constant time.
- Loopback `Host` required; cross-origin browser requests are rejected.
- Request body, upstream response, SSE frame and concurrency limits.
- Request/header/read/write/idle timeouts and redirect refusal.
- Session files must be regular non-symlink files with mode `0600`; writes are atomic. Existing parent directories must already be `0700` and are never chmodded; missing dedicated directories are created as `0700`.
- Upstream response details are not returned to clients.
- Strict JSON: duplicate keys, unknown envelope fields and trailing data are rejected. Truncated tool calls are never repaired into executable calls.
- Tool names, required arguments and primitive argument types are validated against the client's schemas.
- Upstream streams must reach `response.completed`; `[DONE]` alone and truncation are errors.
- No response cache, so tool calls are never replayed.

## Build

Go 1.27 or newer:

```sh
go build -trimpath -o touristrap .
go test -race ./...
go vet ./...
```

`go list -m all` prints only `touristrap`; there are no external module dependencies.

## Session

Create `~/.config/touristrap/session.json` from your own Venice web login. Do not post it or commit it.

Clerk login shape:

```json
{
  "client": "__client cookie value without the __client= prefix",
  "userAgent": "your browser user agent",
  "sessionId": "active Clerk session id (optional; discovered if omitted)",
  "uid": "user id (optional)"
}
```

The file must be mode `0600`, inside a `0700` directory. The proxy refreshes short-lived Clerk JWTs and persists rotated credentials with fail-closed generation checks. Wallet-only `__venice-auth.session-token` identity discovery is not implemented; wallet-only chat bypasses Clerk minting.

## Email/password login

Create the private directory and a password file that is not shared with other users:

```sh
install -d -m 700 "$HOME/.config/touristrap"
umask 077
printf '%s' 'your-password' > "$HOME/.config/touristrap/password"
chmod 600 "$HOME/.config/touristrap/password"
./touristrap -login -email 'you@example.com' \
  -password-file "$HOME/.config/touristrap/password"
rm -f "$HOME/.config/touristrap/password"
```

If a second factor is required, the command prints its strategy and pending-state path without printing the password, code, cookies or JWT. Put the emailed/TOTP code in another `0600` file, then run:

```sh
./touristrap -complete-login -code-file "$HOME/.config/touristrap/code"
rm -f "$HOME/.config/touristrap/code"
```

Login writes `session.json`, `session.json.cookies.json` and, while MFA is pending, `session.json.2fa`. All are credentials and must remain `0600` in the `0700` session directory. The complete cookie jar—not just `__client`—is retained and replayed with exact-host domain/path/Secure/expiry rules. Parent-domain cookies and replay to unconfigured subdomains are rejected. For credential generation safety, Clerk mode accepts exactly one live root-path `__client` on the Clerk origin; duplicate, non-root, API-host and mixed Clerk+wallet credential shapes are rejected before requests. Wallet-only mode remains separate. Ancillary exact-host cookies, including path-scoped cookies, are preserved. Runtime credential or ancillary changes invalidate cached JWT/attestation state; ambiguous or expired generations fail closed instead of emitting a mixed tuple. Login validates the root credential before continue, touch and each persistence commit, rejects rotation or natural expiry during finishing, and preserves the exact prior session/jar/pending bytes and modes on failure; rollback failure is reported explicitly. Pending MFA state pins the original account, endpoints, Clerk query and User-Agent. Passwords and verification codes are read only from regular non-symlink `0600` files, never command-line arguments; password whitespace is preserved except a trailing newline.

`-clerk-query` configures the Clerk API/JS version query for login, discovery and mint. The default is `?__clerk_api_version=2026-05-12&_clerk_js_version=6.39.0`; some reference clients instead use `?__clerk_api_version=2025-11-10&_clerk_js_version=5.125.10`. Current server requirements are unverified.

## Optional curl transport

The default `-transport go` uses Go's HTTP/TLS stack. `-transport curl -curl-binary /path/to/curl` invokes an external executable directly, without a shell, with HTTPS-only configured hosts, no redirects, private temporary header files and cancellation. All remote upstream endpoints must use HTTPS; plain HTTP is accepted only for literal loopback test servers. Passwords, codes, cookies and JWTs are not placed in argv or added to the environment; request headers go through a `0600` file in a fresh `0700` directory and bodies through stdin. Curl receives a fresh empty `0700` home and an allowlisted environment (no inherited proxy variables or API keys), with redirects, insecure TLS and proxies explicitly disabled. Proxy CONNECT heads are suppressed or skipped during response parsing. Request-body copying uses an explicit pipe, so natural process exit, response Close and cancellation do not wait for an arbitrarily blocked body reader; an uninterruptible external reader can still leave its own copy goroutine behind.

Stock mode uses HTTP/1.1. Add measured OpenSSL flags explicitly when needed, for example `-curl-tls-args '--tlsv1.3 --curves X25519'`; these are time/IP-dependent, not a guarantee. Impersonation mode is selected with `-impersonate` and uses a compatible wrapper such as `curl_chrome131`, without adding stock HTTP/TLS flags. Wrapper-owned fingerprint headers are not overridden. The supplied Chrome 131 wrapper is navigation-oriented (HTML Accept, navigation Sec-Fetch headers and HTTP/2), so API compatibility is not implied; a purpose-appropriate wrapper may be needed.

## Run

```sh
./touristrap -print-key
# put the printed value in VENICE_PROXY_API_KEY, then:
VENICE_PROXY_API_KEY='printed-key' ./touristrap \
  -listen 127.0.0.1:3456 \
  -session "$HOME/.config/touristrap/session.json"
```

OpenAI-compatible settings:

```text
base URL: http://127.0.0.1:3456/v1
API key:  the generated client key
model:    deepseek-v4-1-flash-uncensored
```

Routes: `POST /v1/chat/completions`, `GET /v1/models`, `GET /health`.

## Tool calling

The proxy supports OpenAI chat-completion messages, assistant `tool_calls`, `role:"tool"` results, function schemas, enforced `tool_choice` (`none`, `auto`, `required`, named function), reasoning-effort mapping, and buffered streaming/non-streaming responses. Streaming emits the final answer after upstream terminal validation, not incremental token deltas.

Venice's web endpoint does not accept OpenAI tool definitions directly. As in the existing proxies, the Go proxy adds a JSON-envelope instruction and tool schemas to the system prompt. The model returns:

```json
{"content":"","status":"continue","tool_calls":[{"name":"read","arguments":{"path":"a.txt"}}]}
```

The proxy validates that envelope and emits a real OpenAI `tool_calls` response. Tool results are sent back as `{"tool_result":{"tool_call_id":"...","name":"...","content":"..."}}` in a user message; `name` is included when matched to the preceding assistant call. `status:"done"` and `status:"ask"` become ordinary final answers.

Deliberate minimal-scope differences from the large JS proxies: no lenient repair of malformed model JSON, no second-model judge, no automatic format retries, no image/document generation, no native Venice server tools, no automatic updates, and no executable tool-call cache. Invalid model output returns `502` instead of being silently repaired or executed.

## Verification and limitations

The test suite uses fake loopback Clerk/Venice servers and fake curl executables, plus one real stock-curl request to a local TLS test server. It reports exact 100.0% statement coverage. It covers auth, Host/Origin checks, file permissions, pinned account identity, rotated-cookie persistence, token refresh and single-flight, email/password and second-factor login, full cookie-jar handling, curl argv/header-file cleanup/cancellation/parsing, CRLF SSE, truncation, output limits, concurrency limits, tool schemas, `tool_choice` enforcement and end-to-end chat responses. No real Venice account or live inference was used.

**Live compatibility is not yet verified.** Cloudflare may reject non-browser TLS fingerprints on `outerface.venice.ai`; correct headers alone may not be sufficient for Go's `net/http` client. The optional external transport can supply another TLS/HTTP fingerprint, but no live Venice/Clerk request has validated it. Test with a disposable account before relying on either transport. The Chrome 131 wrapper's navigation headers and HTTP/2 settings may be wrong for these API routes.

Venice's web endpoints are undocumented and can change. The implementation targets the protocol recorded on 2026-12-23 (`x-venice-middleface-version: 0.1.1128`).

## Docker / GHCR

The `docker` GitHub Actions workflow tests and builds `linux/amd64` and `linux/arm64` images. Pushes to `main` and version tags publish them to `ghcr.io/0xf01d/touristrap`; pull requests build without publishing. Manual dispatch publishes only when run from `main` or a `v*` tag.

The proxy deliberately refuses non-loopback listeners. On Linux, use host networking and keep the session directory private:

```sh
docker run --rm --network host \
  -e VENICE_PROXY_API_KEY='your-long-random-key' \
  -v "$HOME/.config/touristrap:/home/nonroot/.config/touristrap" \
  ghcr.io/0xf01d/touristrap:main
```

The mounted session file must be `0600` and its directory `0700`. The container needs write access to that directory for Clerk cookie/token rotation, so use a read-write mount owned by UID/GID 65532 when running the distroless nonroot image. Do not publish port 3456 to untrusted networks; the application itself rejects non-loopback bind addresses.
