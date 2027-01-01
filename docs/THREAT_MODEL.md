# Threat Model — `mcp-guard`

This document defines the security boundaries, mitigated threats, residual risks, and deployment prerequisites for operating `mcp-guard` in production.

---

## 1. Trust Boundaries

1. **Caller Identity Boundary (HTTP Mode):**
   - **Recommended:** Native TLS 1.3 mTLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`). `mcp-guard` extracts the caller's `spiffe://...` URI SAN directly from verified `r.TLS.PeerCertificates`.
   - **Trusted Ingress Mode:** Only enabled via explicit `--trust-proxy-headers` + `--trusted-proxy-cidrs`. The upstream ingress (Envoy, Istio, Cilium, SPIRE) MUST strip client-supplied `X-SPIFFE-ID` / `X-MCP-Principal` headers and inject attested workload identities. Never enable `--trust-proxy-headers` on a host reachable by untrusted clients.
2. **Upstream Isolation Boundary:**
   - Upstream MCP servers MUST be unreachable directly by AI agents (enforce Kubernetes `NetworkPolicy` or localhost-only binding).
   - `mcp-guard` locks requests to the configured `--upstream` URL path and disables HTTP `3xx` redirects to block SSRF.
3. **Subprocess Secret Boundary (`stdio` Mode):**
   - `mcp-guard` strips all `MCP_GUARD_*` environment variables (including `MCP_GUARD_APPROVAL_SECRET`) from the child process environment so a compromised MCP server cannot mint approval tokens.

---

## 2. Mitigated Threat Classes

| Threat | Mitigation in `mcp-guard` v0.2.0 |
| :--- | :--- |
| **Header Identity Spoofing** | Native mTLS SPIFFE URI SAN extraction; header mode disabled by default and restricted to `--trusted-proxy-cidrs`. |
| **JSON Parser Desync / Key Smuggling** | Strict token-level JSON decoder (`ParseStrictRequest`) rejects duplicate keys, wrong-case keys, and trailing data; only canonical re-serialized bytes are forwarded upstream. |
| **Unicode Escape Guardrail Bypass** | `blockedArgPatterns` scans both raw JSON AND recursively decoded JSON string values & object keys (`\u0044ROP TABLE` is caught). |
| **Rule Shadowing / Prefix Spoofing** | Policy engine enforces **deny-overrides** across all matching rules and segment-boundary principal matching (`.../sa/sre-bot` cannot match `.../sa/sre-bot-rogue`). |
| **Approval Token Replay & Arg Tampering** | v2 tokens (`v2.<exp>.<jti>.<mac>`) use length-prefixed HMAC-SHA256 bound to `(principal, toolName, canonical argsSHA256, exp, jti)` with a single-use replay cache and 24h max TTL. |
| **Tool Enumeration by LLMs** | Unauthenticated `tools/list` denied by default; authorized `tools/list` responses are filtered per caller principal. |
| **Upstream Secret / PII Leakage** | Recursive JSON & SSE redactor scrubs both values and map keys (AWS/GitHub/OpenAI/Anthropic/Slack/Stripe/Bearer/JWT/DB URLs/SSN/Email), preserves 64-bit ints, and fails closed on marshal errors. |
| **DNS Rebinding (Localhost HTTP)** | Cross-origin browser `Origin` headers are rejected unless explicitly listed in `--allowed-origins`. |
| **Server-Initiated Stdio Hijack** | Upstream server->client RPC requests (e.g., `sampling/createMessage`) in `stdio` mode are blocked and logged. |

---

## 3. Out-of-Scope / Residual Risks

- **Multi-Replica Nonce Replay:** The single-use `jti` replay cache is in-memory per `mcp-guard` instance. If running multiple replicas behind a load balancer, keep approval TTLs short (e.g., 2–5 minutes) or bind approvals to exact `args_sha256` + sticky routing until a shared Redis/etcd nonce store is added.
- **Regex Argument Guardrails:** `blockedArgPatterns` is defense-in-depth—not a substitute for parameterized queries, least-privilege upstream RBAC, and isolated execution sandboxes.
- **Semantic / Encoded PII:** Regex redaction catches structured secret/PII formats; arbitrarily encoded or obfuscated secrets (e.g., custom XOR/split payloads) require upstream data-classification controls.
