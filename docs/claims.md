# Scope of the implementation

- Tools checked include Node's built-in fetch, URL, net.BlockList, DNS, TLS and HTTP(S) clients.
- A hostname preflight alone leaves another lookup at connect time. A BlockList alone cannot validate HTTP redirects or bound decompression.
- This package binds a single vetted DNS snapshot to one fresh connection per hop, checks its peer before sending, and limits buffered bytes across content decoding.

## Policy sources

The 2026-12-19 [test fixture](../fixtures/iana-2026-12-19.json) records prefixes from the [IANA IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml) and [IANA IPv6 special-purpose registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml). The date identifies the package snapshot. Registry changes require a fresh review.

The labels and decisions are package policy. The fixture separates nested allocations, including entries that IANA marks globally reachable. The client conservatively denies entire parent blocks such as 192.0.0.0/24 and 2001::/23. Additional exclusions include multicast, deprecated prefixes and [Azure's platform address](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16). IPv6 outside 2000::/3 is blocked by default. Mapped and well-known NAT64 suffixes receive a second IPv4 classification.

## Evidence and boundaries

- `tests/ip.test.mjs` compares the fixture and random values with separate IPv4 and IPv6 Node BlockLists. The IPv6 mapped prefix would match plain IPv4 in a combined list.
- `tests/policy.test.mjs` covers URL normalization, DNS answer limits, pin selection, aborts and proxy configuration.
- `tests/socket.test.mjs` uses TCP loopback by default. It exercises local HTTP and certificate-verified TLS, redirect policy, header stripping, request replay, deadlines and body limits. A simulated wrong peer tests the pre-write rejection path.
- Where TCP listeners are unavailable, `EGRESS_FETCH_TEST_TRANSPORT=socketpair npm test` runs the HTTP and TLS fixtures over local socket pairs with simulated peer addresses. This mode cannot verify TCP connection setup or actual peer addresses. CI uses TCP.
- `tests/cli.test.mjs` and `tests/pack.test.mjs` check command behavior, documentation and package contents. The CLI selftest uses local sockets. Its test certificate is public and reproducible.
- The client cannot establish that a public address is safe in a particular routing domain. Operators must account for split DNS, custom translation prefixes, transparent intermediaries, service-specific public endpoints and downstream processing. Use an explicit hostname allowlist where possible.
