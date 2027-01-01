# Contributing to `mcp-guard`

Thank you for contributing!

## Security-First Guidelines

1. **Zero external dependencies:** Keep `go.mod` strictly Go standard library to minimize supply-chain surface.
2. **Fail closed:** Every parser, policy, redactor, or identity ambiguity must fail closed (deny).
3. **Adversarial tests required:** Any change to `internal/mcp`, `internal/policy`, `internal/redact`, or `internal/proxy` must include negative/bypass regression tests passing `go test -race ./...`.

## Local Verification

```bash
make vet
make test
make build
./bin/mcp-guard --validate-policy --policy policies/example-prod-policy.json
./bin/mcp-guard --demo
```
