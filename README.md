# touristrap

Minimal OpenAI-compatible proxy for Venice's web chat endpoint. Go standard library only; no third-party modules, package downloads, auto-updater, browser automation or JavaScript runtime.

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

The file must be mode `0600`, inside a `0700` directory. The proxy refreshes short-lived Clerk JWTs and stores rotated cookies/tokens atomically. Wallet-only `__venice-auth.session-token` login is not implemented in this minimal version.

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

The test suite uses fake loopback Clerk/Venice servers and reports exact 100.0% statement coverage. It covers auth, Host/Origin checks, file permissions, pinned account identity, rotated-cookie preservation, token refresh and single-flight, CRLF SSE, truncation, output limits, cancellation, concurrency limits, tool schemas, `tool_choice` enforcement and end-to-end chat responses. No real Venice account or live inference was used.

**Live compatibility is not yet verified.** Existing JS proxies report that Cloudflare may reject non-browser TLS fingerprints on `outerface.venice.ai`; correct headers alone may not be sufficient for Go's `net/http` client. This stdlib-only version does not impersonate a browser TLS stack or invoke external `curl`. Test with a disposable account/session before relying on it. If Cloudflare rejects Go's ClientHello, a browser-TLS transport would be required, which conflicts with the strict standard-library-only constraint.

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
