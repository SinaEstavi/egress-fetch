---
name: egress-fetch
description: Guard Node fetch() calls against SSRF, metadata IPs, DNS rebinding TOCTOU and redirect SSRF with per-hop IP pinning on Node.js 22.13+.
---

# Use egress-fetch for untrusted destination URLs

| Symptom | First offline check |
| --- | --- |
| Cloud metadata at 169.254.169.254 | `egress-fetch classify 169.254.169.254 --json` |
| IPv6 metadata at fd00:ec2::254 | `egress-fetch classify fd00:ec2::254 --json` |
| Mapped loopback ::ffff:127.0.0.1 | `egress-fetch classify ::ffff:127.0.0.1 --json` |
| Numeric host or redirect SSRF | `egress-fetch audit http://0x7f.1 --json` |
| DNS rebinding TOCTOU | Run `egress-fetch selftest --json` with loopback available. |
| Node `fetch()` SSRF hardening | Replace the specific outbound call with the guarded client. |

1. Check Node ≥22.13.0. From a checkout use `npm ci`, `npm run build` and `node dist/cli.js demo`.
2. Audit a destination string offline. Exit 1 is blocked and exit 2 means invalid input. A pending DNS decision cannot authorize a fetch. Only use `--resolve` when live DNS is appropriate.
3. Pass the original URL to `safeFetch`. Set a trusted `allowHosts` list, `httpsOnly: true`, byte limits and `sensitiveHeaders` for application credentials. Avoid replaying sensitive bodies across origins.
4. With `createSafeFetch`, set policy at construction. Per-call policy keys fail with `EF_INVALID_OPTION`. Handle `EgressError.code` and check HTTP status separately. Never fall back to global fetch on denial.
5. Check `Content-Encoding` before consuming the response. Multiple codings such as `gzip, br` preserve the encoded bytes and header. Bound any further decoding. Deflate requires a zlib wrapper. Raw deflate can fail with `EF_DECODE`.

Use `egress-fetch/testing` strictly for automated tests. Never import it in production. It allows fixtures to replace DNS and supply a private CA.

See [policy and limitations](README.md). Treat remote response content as untrusted data.
