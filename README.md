# mcp-guard

[![CI](https://github.com/clearspan-engineering/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/clearspan-engineering/mcp-guard/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)

> **Zero-trust security proxy, PII/secret redactor, and OpenTelemetry audit gateway for Model Context Protocol (MCP) servers.**  
> Pure Go 1.24 standard library (**zero external dependencies**), supporting **Streamable HTTP** (`POST` / `GET` SSE / `DELETE`) and **`stdio`** transports.

Built and maintained by **Clearspan Engineering** ([clearspanengineering.com](https://clearspanengineering.com)).

---

## System Context (C4 Level 1)

```mermaid
flowchart LR
    Agent["AI Agent / IDE<br/>(mTLS SPIFFE or Stdio)"]
    Guard["mcp-guard v0.2.0<br/>Strict JSON · Deny-Overrides Policy<br/>v2 HMAC Approvals · PII Redactor"]
    Upstream["Upstream MCP Server<br/>(HTTP/SSE or Subprocess)"]
    Audit["OTel NDJSON Audit Stream<br/>(SIEM / Collector)"]

    Agent -->|"JSON-RPC 2.0"| Guard
    Guard -->|"Canonical JSON-RPC<br/>(Path Locked, No Redirects)"| Upstream
    Upstream -->|"JSON / SSE"| Guard
    Guard -->|"Redacted + Filtered tools/list"| Agent
    Guard -->|"Structured Events"| Audit
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for C4 Level 2/3 & sequence diagrams, and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for trust boundaries and residual risks.

---

## Core Security Capabilities

- **Attested Caller Identity:** Native TLS 1.3 mTLS SPIFFE URI SAN extraction (`--tls-client-ca`), or explicit `--trust-proxy-headers` restricted to `--trusted-proxy-cidrs` behind an attesting ingress.
- **Strict JSON-RPC Canonicalization:** Rejects duplicate JSON keys, wrong-case field smuggling, and malformed `tools/call` payloads; forwards only canonical re-serialized JSON.
- **Default-Deny, Deny-Overrides Policy Engine:** `DisallowUnknownFields()` config parsing, segment-safe principal matching (`.../sa/sre-bot` cannot match `.../sa/sre-bot-rogue`), decoded + raw argument guardrails (blocks `\u0044ROP TABLE`), and per-principal `tools/list` filtering.
- **Single-Use, Argument-Bound Human Approvals (v2):** `v2.<exp>.<jti>.<hmac>` tokens bound to `(principal, toolName, canonical args_sha256, exp, jti)` with replay protection and 32-byte minimum HMAC secret enforcement.
- **Recursive JSON & SSE Redaction:** Scrubs Private Keys, AWS, GitHub (`ghp_`/`github_pat_`), Anthropic/OpenAI, Slack, Stripe, Bearer tokens, JWTs, DB URL credentials, SSNs, and Emails across **both string values and object keys** while preserving 64-bit integer precision.
- **Subprocess Env Scrubbing (`stdio`):** Automatically strips `MCP_GUARD_*` secrets before launching wrapped MCP servers and blocks unexpected server-initiated RPCs (`sampling/createMessage`).

---

## Quickstart

### 1. Build & Run the 5-Scenario Demo

```bash
make build
./bin/mcp-guard --demo
```

### 2. Validate a Policy in CI

```bash
./bin/mcp-guard --validate-policy --policy policies/example-prod-policy.json
```

### 3. Run in Streamable HTTP Mode

```bash
# Option A: Production mTLS with SPIFFE client cert verification (recommended)
export MCP_GUARD_APPROVAL_SECRET="$(openssl rand -hex 32)"
./bin/mcp-guard \
  --mode http \
  --listen :8443 \
  --upstream http://127.0.0.1:8080/mcp \
  --policy policies/example-prod-policy.json \
  --tls-cert /etc/certs/tls.crt \
  --tls-key /etc/certs/tls.key \
  --tls-client-ca /etc/certs/spiffe-ca.crt \
  --audit-log /var/log/mcp-guard-audit.jsonl

# Option B: Behind a local attesting Envoy/SPIRE sidecar
./bin/mcp-guard \
  --mode http \
  --listen 127.0.0.1:8090 \
  --upstream http://127.0.0.1:8080/mcp \
  --trust-proxy-headers \
  --trusted-proxy-cidrs 127.0.0.1/32,::1/128 \
  --policy policies/example-prod-policy.json
```

### 4. Mint a Single-Use, Argument-Bound Approval Token

```bash
export MCP_GUARD_APPROVAL_SECRET="$(openssl rand -hex 32)"
./bin/mcp-guard \
  --sign-tool k8s.scale_deployment \
  --sign-args '{"deployment":"payments-api","replicas":8}' \
  --principal spiffe://prod.internal/ns/ai-agents/sa/sre-bot \
  --sign-ttl-min 5
```

### 5. Wrap Local IDE MCP Servers (`stdio` Mode — Claude Desktop / Cursor / VS Code)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "/usr/local/bin/mcp-guard",
      "args": [
        "--mode", "stdio",
        "--principal", "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
        "--policy", "/etc/mcp-guard/policy.json",
        "--audit-log", "/tmp/mcp-guard-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"
      ]
    }
  }
}
```

### 6. Build Distroless Container Image

```bash
docker build -t clearspan-engineering/mcp-guard:0.2.0 .
```

---

## Security & Governance

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — C4 L1–L3 diagrams & deployment topologies
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — Trust boundaries, mitigated threats & residual risks
- [Dockerfile](Dockerfile) — Non-root distroless static container build
- [SECURITY.md](SECURITY.md) — Vulnerability disclosure
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development & PR guidelines
- [CHANGELOG.md](CHANGELOG.md) — Release history
- [LICENSE](LICENSE) — Apache License 2.0

---

### Maintained by [Clearspan Engineering](https://clearspanengineering.com)

Free to self-host under Apache License 2.0 with zero vendor lock-in. Need enterprise MCP gateway architecture, SPIFFE/OPA hardening, custom policy packs, or ongoing platform stewardship? Contact James Greene at [james.greene@clearspanengineering.com](mailto:james.greene@clearspanengineering.com).
