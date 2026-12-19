# Changelog

## 0.1.1

- Reject per-call policy keys on factory clients before URL parsing or DNS. Move policy options to factory construction.
- Reject `--use-env-proxy` in `NODE_OPTIONS` and normalize numeric IPv4 spellings in both host lists.
- Report literal family mismatches as `EF_BLOCKED_IP` and join duplicate Cookie fields with `; `.

## 0.1.0

- Added a Node.js HTTP/HTTPS client with per-hop URL policy, DNS snapshot validation, pinned lookup and connected-peer verification.
- Added IPv4 and IPv6 classification, explicit CIDR policies, bounded request replay, manual redirect handling and encoded and decoded body limits.
- Added static and resolving audits, CLI demo, loopback selftest, testing subpath and package discovery documents.
