package proxy

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/clearspan-engineering/mcp-guard/internal/audit"
	"github.com/clearspan-engineering/mcp-guard/internal/policy"
)

func TestScrubGuardEnvRemovesSecrets(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"MCP_GUARD_APPROVAL_SECRET=super-secret-key",
		"mcp_guard_token=leaked",
		"HOME=/Users/demo",
	}
	out := scrubGuardEnv(in)
	joined := strings.Join(out, "\n")
	if strings.Contains(joined, "super-secret-key") || strings.Contains(joined, "mcp_guard_token") {
		t.Fatalf("MCP_GUARD_* secrets leaked into scrubbed env: %v", out)
	}
	if !strings.Contains(joined, "PATH=/usr/bin") || !strings.Contains(joined, "HOME=/Users/demo") {
		t.Fatalf("non-guard env vars should be preserved: %v", out)
	}
}

func TestRunStdioProxyEnvScrubAndPolicyAndRedaction(t *testing.T) {
	t.Setenv("MCP_GUARD_APPROVAL_SECRET", "top-secret-must-not-leak-to-child-process-32b!")

	cfg := policy.PolicyConfig{
		Version:         "1.0",
		DefaultAction:   "deny",
		RedactResponses: true,
		Rules: []policy.ToolRule{
			{
				ID:              "read-only",
				PrincipalPrefix: "spiffe://prod.internal/ns/ai/sa/bot",
				Tools:           []string{"k8s.get_*"},
				RiskTier:        policy.RiskReadOnly,
			},
		},
	}
	eng, err := policy.NewEngineWithOptions(cfg, policy.EngineOptions{IgnoreEnvSecret: true})
	if err != nil {
		t.Fatal(err)
	}

	clientInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"k8s.get_pods"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"k8s.delete_pod"}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled"}`,
	}, "\n") + "\n"

	script := `read line; echo "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"env\":\"$MCP_GUARD_APPROVAL_SECRET\",\"key\":\"AKIAIOSFODNN7EXAMPLE\"}}"`

	var clientOut, errOut, auditBuf bytes.Buffer
	err = RunStdioProxy(
		context.Background(),
		"spiffe://prod.internal/ns/ai/sa/bot",
		"",
		eng,
		audit.NewLogger(&auditBuf),
		strings.NewReader(clientInput),
		&clientOut,
		&errOut,
		[]string{"/bin/sh", "-c", script},
	)
	if err != nil {
		t.Fatalf("RunStdioProxy error: %v (stderr=%s)", err, errOut.String())
	}

	outStr := clientOut.String()
	if strings.Contains(outStr, "top-secret-must-not-leak") {
		t.Fatalf("CRITICAL: MCP_GUARD_APPROVAL_SECRET leaked to child stdio process!")
	}
	if strings.Contains(outStr, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected AWS key to be redacted from stdio response: %s", outStr)
	}
	if !strings.Contains(outStr, "-32003") {
		t.Fatalf("expected JSON-RPC -32003 policy denial for blocked tool: %s", outStr)
	}
	lines := strings.Split(strings.TrimSpace(outStr), "\n")
	if len(lines) != 2 {
		t.Errorf("expected exactly 2 JSON-RPC responses (no error reply for notification), got %d: %s", len(lines), outStr)
	}
}
