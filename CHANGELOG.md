# Changelog

## [0.2.0] - 2026-12-11

### Security & Protocol Hardening
- **CRITICAL FIX (`stdio`):** Scrubbed `MCP_GUARD_*` environment variables (including `MCP_GUARD_APPROVAL_SECRET`) before spawning wrapped MCP server subprocesses.
- **CRITICAL FIX (Identity):** Added native TLS 1.3 mTLS SPIFFE URI SAN extraction (`--tls-client-ca`) and gated `X-SPIFFE-ID`/`X-MCP-Principal` headers behind explicit `--trust-proxy-headers` + `--trusted-proxy-cidrs`.
- **Strict JSON-RPC Canonicalization:** Added `ParseStrictRequest` rejecting duplicate JSON keys, wrong-case fields, and trailing data; forwards only canonical JSON bytes and fails closed on malformed `tools/call`.
- **Policy Hardening:** Enforced `DisallowUnknownFields()`, deny-overrides rule precedence, segment-boundary `principalPrefix` matching, authenticated lifecycle RPCs by default, and decoded+raw recursive argument scanning (blocking JSON Unicode escapes like `\u0044ROP TABLE`).
- **v2 Approval Tokens:** Replaced v1 tokens with single-use, argument-bound, length-prefixed HMAC tokens (`v2.<exp>.<jti>.<mac>`) enforcing >=32-byte secrets and <=24h TTL.
- **Streamable HTTP & Upstream Safety:** Locked upstream URL path, disabled 3xx redirects (SSRF defense), added `Origin` validation (DNS rebinding defense), added `GET`/`DELETE` and `text/event-stream` SSE streaming redaction, added per-principal `tools/list` filtering, and returned compliant JSON-RPC error envelopes.
- **Redactor Hardening:** Preserved 64-bit integers (`UseNumber()`), scrubbed map keys + values, added GitHub `github_pat_`/Anthropic/OpenAI/Slack/Stripe/JWT/DB-URL rules, fixed `Bearer` padding regex, and failed closed on marshal errors.
- Added `--validate-policy`, `--approval-token-file`, `--sign-args`, full HTTP server timeouts, `docs/ARCHITECTURE.md` (C4 L1–L3), `docs/THREAT_MODEL.md`, distroless `Dockerfile`, full Apache 2.0 `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, hardened CI, and comprehensive adversarial/concurrency tests.

## [0.1.0] - 2026-12-11
- Initial release with HTTP/stdio proxy, policy engine, PII redactor, OTel audit logger, and demo mode.
