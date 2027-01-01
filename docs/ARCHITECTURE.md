# Architecture — `mcp-guard`

This document describes the architecture of `mcp-guard` across C4 Context, Container/Deployment Topologies, Component, and Sequence views.

---

## C4 Level 1: System Context

```mermaid
flowchart LR
    subgraph Callers["AI Agents & Developer Clients"]
        AGENT["Enterprise AI Agent<br/>(SPIFFE / mTLS Workload)"]
        IDE["Developer IDE<br/>(Claude Desktop / Cursor / VS Code)"]
    end

    subgraph Approvers["Governance & Observability"]
        HUMAN["Human Approver / KMS<br/>(Mints Single-Use v2 HMAC Tokens)"]
        SIEM["SIEM / OpenTelemetry Collector<br/>(NDJSON Audit Stream)"]
    end

    GUARD["mcp-guard<br/>Zero-Trust MCP Security Proxy<br/>(Zero-Dep Go Binary)"]
    UP["Upstream MCP Server(s)<br/>(HTTP / SSE or Stdio Subprocess)"]

    AGENT -->|"mTLS SPIFFE SAN<br/>or Trusted Ingress CIDR"| GUARD
    IDE -->|"Stdio JSON-RPC"| GUARD
    HUMAN -->|"v2.exp.jti.mac<br/>(args_sha256 bound)"| AGENT
    GUARD -->|"Canonical JSON-RPC<br/>(Path Locked, No Redirects)"| UP
    UP -->|"Responses & SSE Streams"| GUARD
    GUARD -->|"Redacted Output + Filtered tools/list"| AGENT
    GUARD -->|"OTel NDJSON Audit"| SIEM
```

---

## C4 Level 2: Deployment Topologies

### Topology A: Kubernetes Sidecar / Gateway (mTLS SPIFFE or Attesting Ingress)

```mermaid
flowchart LR
    subgraph Mesh["Zero-Trust Network Boundary"]
        CLIENT["Agent Pod<br/>(SPIRE SVID Client Cert)"]
        subgraph GuardPod["MCP Server Pod / Gateway"]
            PROXY["mcp-guard :8443<br/>TLS 1.3 mTLS (--tls-client-ca)<br/>Extracts SPIFFE URI SAN"]
            MCP["Upstream MCP Server<br/>(127.0.0.1:8080, NetworkPolicy isolated)"]
        end
    end

    CLIENT -->|"mTLS + X-MCP-Approval"| PROXY
    PROXY -->|"Canonical POST/GET/DELETE"| MCP
```

### Topology B: Local Developer Workstation (`stdio` Wrapper)

```mermaid
flowchart LR
    IDE["IDE / Agent Host"] -->|"stdin JSON-RPC"| GUARD["mcp-guard --mode stdio<br/>Scrubs MCP_GUARD_* env vars"]
    GUARD -->|"Canonical stdin"| CHILD["Child MCP Server Subprocess"]
    CHILD -->|"stdout (blocked server->client RPCs)"| GUARD
    GUARD -->|"Redacted stdout + filtered tools/list"| IDE
```

---

## C4 Level 3: Internal Component & Request Sequence

```mermaid
sequenceDiagram
    participant C as Caller / Agent
    participant P as internal/proxy
    participant M as internal/mcp
    participant E as internal/policy
    participant R as internal/redact
    participant U as Upstream MCP
    participant A as internal/audit

    C->>P: POST JSON-RPC (mTLS SPIFFE or Trusted CIDR)
    P->>P: Validate Origin header & 4 MiB body cap
    P->>M: ParseStrictRequest (reject dup keys & wrong-case fields)
    M-->>P: RPCRequest + Canonical JSON bytes
    P->>E: Evaluate(principal, method, tool, rawArgs, argsSHA256, v2Token)
    E->>E: Require principal -> Scan raw+decoded args -> Deny-Overrides rules -> Verify v2 HMAC + single-use jti
    alt Denied
        P->>A: Emit(allowed=false, ruleId, argsSHA256)
        P-->>C: HTTP 403 + JSON-RPC -32003
    else Allowed
        P->>U: Forward canonical JSON to locked upstream URL (redirects blocked)
        U-->>P: JSON or text/event-stream SSE
        opt tools/list
            P->>P: Filter unauthorized/blocked tools
        end
        P->>R: Scrub string values + map keys (UseNumber preserves int64)
        P->>A: Emit(allowed=true, redactedCount, latencyMs)
        P-->>C: Redacted JSON or SSE stream
    end
```
