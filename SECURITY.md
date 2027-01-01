# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Threat Model

Please review [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before deploying `mcp-guard` in production. In particular:
- Prefer native TLS 1.3 mTLS (`--tls-client-ca`) over `--trust-proxy-headers`.
- Always isolate upstream MCP servers behind Kubernetes `NetworkPolicy` or loopback bindings.
- Provide `MCP_GUARD_APPROVAL_SECRET` via a secret manager (>= 32 bytes), never hardcoded in policy files.

## Reporting a Vulnerability

Please report security issues privately to **james.greene@clearspanengineering.com** with `[SECURITY] mcp-guard` in the subject line. Do not open public GitHub issues for undisclosed vulnerabilities. We aim to acknowledge reports within 48 hours.
