package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIDemoValidateAndSignTool(t *testing.T) {
	var stdout, stderr bytes.Buffer

	if code := run([]string{"--version"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "mcp-guard") {
		t.Fatalf("unexpected --version: code=%d out=%q", code, stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--demo"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "ALLOWED") {
		t.Fatalf("expected --demo to succeed: code=%d stderr=%q", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--validate-policy", "--policy", "../../policies/example-prod-policy.json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected example policy to validate cleanly: code=%d stderr=%q", code, stderr.String())
	}

	t.Setenv("MCP_GUARD_APPROVAL_SECRET", "cli-test-secret-with-at-least-32-bytes!!")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--sign-tool", "k8s.scale_deployment", "--sign-args", `{"replicas":4}`, "--principal", "spiffe://prod.internal/ns/ai/sa/bot"}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stdout.String(), "v2.") {
		t.Fatalf("expected v2 approval token: code=%d out=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stderr.Reset()
	if code := run([]string{"--mode", "http", "--upstream", "http://127.0.0.1:8080", "--policy", "../../policies/example-prod-policy.json"}, &stdout, &stderr); code != 1 {
		t.Fatalf("expected HTTP mode without mTLS or --trust-proxy-headers to fail closed, got %d", code)
	}
}
