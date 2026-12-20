# egress-fetch

**SSRF-guarded, IP-pinning fetch for Node.js**

A fetch-shaped HTTP/HTTPS client for Node.js ≥22.13.0. ESM, TypeScript declarations, MIT, zero runtime dependencies. It uses `node:http` and `node:https` and returns a buffered Web `Response`.

## Non-Claims

- Protection applies only to calls through this client. It leaves global `fetch` untouched. There is no browser, edge runtime, Deno or Bun support.
- Existing `http.Agent`-based libraries can guard requests made through a configured agent. This client owns the whole request, including DNS, a fresh connection, redirects and body limits. It offers no drop-in agent or dispatcher.
- Application checks cannot enforce OS routing, recognize every private service on a public IP, or control a remote server's next request. Restrict destinations and enforce network-level egress controls independently.
- The CLI's default audit is static. A hostname with `dnsPending: true` still needs DNS checks. Even a successful DNS check cannot authorize a later call through another client.

## Try it from a checkout

```sh
npm ci
npm run build
node dist/cli.js demo
```

The demo opens no sockets. It also runs with `node --permission --allow-fs-read=./dist dist/cli.js demo`.

```text
https://example.org/  DNS pending
http://0x7f.1/  EF_BLOCKED_IP loopback
http://169.254.169.254/  EF_BLOCKED_IP link-local-metadata
https://[::ffff:127.0.0.1]/  EF_BLOCKED_IP ipv4-mapped:loopback
```

`node dist/cli.js selftest` requires permission to bind ephemeral ports on 127.0.0.1. It uses injected DNS and local HTTP and HTTPS fixtures. Successful output follows.

```text
PASS 98/98 vectors (offline, loopback HTTP + HTTPS)
```

`node dist/cli.js selftest --json`

```json
{"ok":true,"vectors":98,"passed":98,"failures":[]}
```

## CLI

```text
egress-fetch audit <url> [--resolve] [--allow-port N]... [--https-only] [--json]
egress-fetch classify <ip> [--json]
egress-fetch selftest [--json]
egress-fetch demo [--json]
egress-fetch --help [--json]
egress-fetch --version
```

Only `audit --resolve` looks up names. No audit sends HTTP. Each `--allow-port` adds a decimal port from 1 through 65535 to the defaults. Exit 0 means allowed at the requested stage or command success. Exit 1 means a policy block, failed resolution or failed selftest. Exit 2 means invalid input or usage.

## Library

Build and run `npm pack` in this checkout, then install the resulting tarball in the consuming project with `npm install ./egress-fetch-0.1.1.tgz`.

```js
import { auditUrl, classifyIp, createSafeFetch, EgressError } from 'egress-fetch';

console.log(auditUrl('https://example.org/').dnsPending); // true
console.log(classifyIp('::ffff:127.0.0.1').range); // ipv4-mapped:loopback

const download = createSafeFetch({
  httpsOnly: true,
  allowHosts: ['example.org', '*.example.org'],
  maxResponseBytes: 256 * 1024,
  timeoutMs: 3000,
});

export async function readText(url) {
  try {
    const response = await download(url, { headers: { accept: 'text/plain' } });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    return await response.text();
  } catch (error) {
    if (error instanceof EgressError) console.warn(error.code);
    throw error;
  }
}
```

| Export | Contract |
| --- | --- |
| `safeFetch(url, init?, policy?)` | Promise of a Web Response. HTTP errors such as 404 are responses. Policy and transport failures reject with `EgressError`. |
| `safeFetchDetailed(url, init?, policy?)` | Returns `{ response, finalUrl, redirects, hops, pinnedIps }`. Redirects is a count. Each hop includes URL, method, status and pinned IP. Use this for provenance. A constructed Response has no URL history. |
| `createSafeFetch(policy?)` | Set policy at construction. Since 0.1.1 the returned function rejects any per-call policy key, even one omitted at construction, with `EF_INVALID_OPTION` before URL parsing or DNS. |
| `auditUrl(url, policy?)` | Synchronous URL and literal IP verdict. Returns `{ allowed, dnsPending, ... }`. Denials include a code and sometimes a range. |
| `checkUrl(url, policy?)` | Asynchronous verdict with one DNS snapshot and a selected `pinnedIp` on success. Accepts a signal. Connects to no HTTP endpoint. |
| `classifyIp(ip, policy?)` | Returns `{ allowed, family, normalized, range, embeddedV4? }`. Pass a bare address. Invalid addresses throw. |
| `BLOCKED_RANGES`, `IANA_REGISTRY_AS_OF` | Frozen named CIDRs and the policy fixture date. IPv6 also requires membership in 2000::/3 by default. |

Use an absolute URL string or `URL`. Pass the original string to check raw control characters before URL normalization. Keep policy and request options trusted. Factory calls accept only `FetchInit` fields (`method`, `headers`, `body`, `signal`, `redirect`). Standalone `safeFetch` and `safeFetchDetailed` also accept policy fields in init.

A string, Uint8Array, ArrayBuffer, URLSearchParams, Blob or FormData is buffered once via Web Request for replay. Streams fail with `EF_UNSUPPORTED_BODY`. Keep query strings and detailed hop data out of public logs.

### Policy defaults

| Option | Behavior |
| --- | --- |
| `httpsOnly`, `allowDowngrade` | Both false. Explicit HTTP is allowed. HTTPS → HTTP redirects fail with `EF_DOWNGRADE` unless explicitly permitted. |
| `allowPorts` | [80, 443]. A supplied array replaces the defaults. `"any"` permits any valid nonzero port. |
| `allowHosts`, `denyHosts` | Exact names or `*.suffix` for subdomains only. Case and a final dot are normalized. Exact numeric hosts use URL normalization, so `127.1` matches `127.0.0.1`. Deny wins. Localhost, its subdomains and metadata.google.internal are always blocked. |
| `family` | First address, or first matching 4 or 6. Every answer must pass even when selecting one family. No retries on a second address. |
| `denyCidrs`, `allowCidrs` | Deny wins over explicit allow, then defaults apply. Allow entries match the outer address. IPv4 denies also apply to extracted mapped and NAT64 addresses. Broad exceptions can expose internal services. |
| `allowPrivate`, `allowNat64Public` | Both false. The first allows RFC 1918 and IPv6 ULA, including any metadata within those ranges. The second allows 64:ff9b::/96 only with a public embedded IPv4 address. Mapped IPv6 is blocked by default. |
| `redirect`, `maxRedirects` | Follow up to 5 hops. `"error"` rejects redirects. `"manual"` returns headers with a null body and never connects to the destination. |
| `sensitiveHeaders` | Extra header names stripped on origin change alongside authorization, cookie and proxy-authorization. Stripped values stay absent. Body-preserving redirects can still forward sensitive payloads. |
| `timeoutMs`, `headersTimeoutMs` | 10000 ms total and 5000 ms per connection through headers. A timed-out system lookup may finish in the background. Its result cannot start a connection. |
| `maxRequestBodyBytes`, `maxEncodedBytes`, `maxResponseBytes` | 10 MiB each. Separate request, wire payload and decoded payload limits. Tune concurrency as buffered copies and codec state also consume memory. |

## Per-hop checks

1. Parse and validate scheme, authority, host and port. Reject raw controls, credentials, IPv6 zones and URLs exceeding 8192 UTF-8 bytes. Reject Node environment-proxy mode (`NODE_USE_ENV_PROXY=1` or `true`, or `--use-env-proxy` on the command line or in `NODE_OPTIONS`).
2. Classify literals directly. Otherwise snapshot the system lookup once, accept 1–64 answers, reject any disallowed address and pin one normalized address. See the [policy sources](docs/claims.md).
3. Use a new socket, fixed lookup and URL-derived Host. Verify the peer IP on connect or secureConnect before sending request bytes. TLS validates the original hostname or IP. Response headers are capped at 16384 bytes.
4. Follow 301, 302, 303, 307 and 308 with one Location. Discard redirect bodies. POST on 301/302 and non-HEAD on 303 become GET without body or content headers. Repeat all checks.
5. Decode single gzip, x-gzip, zlib-wrapped deflate or br encodings and remove stale length and encoding fields. Raw deflate has no fallback and can fail with `EF_DECODE`. Unknown or stacked encodings such as `Content-Encoding: gzip, br` retain the encoded bytes and header. Limit any later decoding separately. HEAD, 204, 205 and 304 have null bodies. Protocol upgrades including 101 are rejected because Web Response requires status 200–599.

## Verification

`npm run typecheck` and `npm test` cover policy, loopback HTTP/TLS, CLI and an offline tarball consumer.

**Use `egress-fetch/testing` strictly for automated tests. Never import it in production.** `createTestClient({ resolver, ca }, policy)` can replace DNS and supply a private CA. Its fetch methods accept only `FetchInit`, and its `checkUrl` accepts only a per-call signal. The resolver returns an array of `{ address, family }` records or a promise thereof. TLS identity validation stays enabled. Never trust the public loopback certificate outside tests.

[Public facts](docs/public-facts-sheet.md) · [Agent instructions](SKILL.md) · [Optional metadata](agents.json) · [Changelog](CHANGELOG.md)

---

## Companion Lab, Browser Tool & Podcast

![egress-fetch architecture blueprint](docs/architecture-blueprint.webp)

- **7-Asset Learning Hub (video explainer, 13-slide deck, quiz, flashcards & study guide):** [sinaestavi.com/lab/egress-fetch/](https://sinaestavi.com/lab/egress-fetch/)
- **Zero-Backend Browser Tool (128-bit SSRF IPv4/IPv6 classifier, strict `connect-src 'none'`):** [sinaestavi.com/lab/tools/ssrf-ip-classifier/](https://sinaestavi.com/lab/tools/ssrf-ip-classifier/)
- **Engineering Monograph (Paper #13):** [English](https://sinaestavi.com/lab/research/pinned-ip-ssrf-guarded-fetch-nodejs/) · [Persian (فارسی)](https://sinaestavi.com/lab/fa/research/pinned-ip-ssrf-guarded-fetch-nodejs/)
- **Podcast Deep Dive:** [English Episode #8](https://sinaestavi.com/podcast/pinned-ip-ssrf-guarded-fetch-nodejs/)
- **Standalone Agent Skill:** [sinaestavi.com/lab/skills/egress-fetch.md](https://sinaestavi.com/lab/skills/egress-fetch.md)

*by Sina Estavi · [sinaestavi.com](https://sinaestavi.com/)*
