# egress-fetch 0.1.1

| Property | Value |
| --- | --- |
| Author | Sina Estavi |
| Repository | https://github.com/SinaEstavi/egress-fetch |
| License | MIT |
| Runtime | Node.js ≥22.13.0, ESM |
| Runtime npm dependencies | 0 |
| Transport | Node HTTP and HTTPS, one verified pinned connection per hop |
| Output | Buffered Web Response, optional redirect and IP details |
| Offline without sockets | classify, audit by default, demo |
| Offline with loopback | selftest with injected DNS and HTTP/TLS fixtures |
| Live lookup | audit --resolve, checkUrl, hostname requests |
| Policy date | 2026-12-19 |

See [claims and limits](claims.md) and the [API reference](../README.md). This package provides application-level outbound request checks. Other clients in the same process retain their own behavior.
