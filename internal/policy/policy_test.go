package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const testSecret32 = "unit-test-hmac-secret-at-least-32-bytes-long!"

func newHardenedTestEngine(t *testing.T) *Engine {
	t.Helper()
	cfg := PolicyConfig{
		Version:            "1.0",
		DefaultAction:      "deny",
		RedactResponses:    true,
		ApprovalHMACSecret: testSecret32,
		BlockedArgPatterns: []string{
			`(?i)\bDROP\s+TABLE\b`,
			`(?i)\brm\s+-rf\b`,
		},
		Rules: []ToolRule{
			{
				ID:              "sre-broad-k8s",
				PrincipalPrefix: "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
				Tools:           []string{"k8s.*"},
				RiskTier:        RiskReadOnly,
			},
			{
				ID:              "sre-scale",
				PrincipalPrefix: "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
				Tools:           []string{"deploy.scale"},
				RiskTier:        RiskMutating,
				RequireApproval: true,
			},
			{
				ID:              "block-delete",
				PrincipalPrefix: "spiffe://prod.internal/",
				Tools:           []string{"k8s.delete_*"},
				RiskTier:        RiskBlocked,
			},
		},
	}
	eng, err := NewEngineWithOptions(cfg, EngineOptions{IgnoreEnvSecret: true})
	if err != nil {
		t.Fatalf("NewEngine error: %v", err)
	}
	return eng
}

func TestPolicyHardeningAndAdversarialBypasses(t *testing.T) {
	eng := newHardenedTestEngine(t)
	now := time.Now().UTC()
	bot := "spiffe://prod.internal/ns/ai-agents/sa/sre-bot"

	if dec := eng.Evaluate(EvalInput{Principal: "", Method: "tools/list", Now: now}); dec.Allowed {
		t.Fatalf("unauthenticated tools/list must be denied by default")
	}

	if dec := eng.Evaluate(EvalInput{
		Principal: bot + "-rogue",
		Method:    "tools/call",
		ToolName:  "k8s.get_pods",
		Now:       now,
	}); dec.Allowed {
		t.Fatalf("prefix spoofing bypass: sre-bot-rogue matched sre-bot")
	}

	if dec := eng.Evaluate(EvalInput{
		Principal: bot,
		Method:    "tools/call",
		ToolName:  "k8s.delete_namespace",
		Now:       now,
	}); dec.Allowed || dec.RuleID != "block-delete" {
		t.Fatalf("deny-overrides failed: got %+v", dec)
	}

	if dec := eng.Evaluate(EvalInput{
		Principal:    bot,
		Method:       "tools/call",
		ToolName:     "k8s.get_pods",
		RawArguments: `{"query":"\u0044ROP TABLE users"}`,
		Now:          now,
	}); dec.Allowed || dec.RuleID != "blocked-arg-pattern" {
		t.Fatalf("Unicode-escaped SQL injection bypassed guardrail: got %+v", dec)
	}

	exp := now.Add(5 * time.Minute).Unix()
	tok := SignApprovalToken(testSecret32, bot, "deploy.scale", "sha256-good-args", exp, "nonce-unique-1234")

	if dec := eng.Evaluate(EvalInput{
		Principal:     bot,
		Method:        "tools/call",
		ToolName:      "deploy.scale",
		ArgsSHA256:    "sha256-tampered-replicas-0",
		ApprovalToken: tok,
		Now:           now,
	}); dec.Allowed {
		t.Fatalf("approval token accepted tampered arguments")
	}

	if dec := eng.Evaluate(EvalInput{
		Principal:     bot,
		Method:        "tools/call",
		ToolName:      "deploy.scale",
		ArgsSHA256:    "sha256-good-args",
		ApprovalToken: tok,
		Now:           now,
	}); !dec.Allowed {
		t.Fatalf("expected valid approval token to allow first invocation: %+v", dec)
	}

	if dec := eng.Evaluate(EvalInput{
		Principal:     bot,
		Method:        "tools/call",
		ToolName:      "deploy.scale",
		ArgsSHA256:    "sha256-good-args",
		ApprovalToken: tok,
		Now:           now,
	}); dec.Allowed {
		t.Fatalf("single-use approval token allowed replay")
	}

	if !eng.CanCallTool(bot, "k8s.get_pods") || eng.CanCallTool(bot, "k8s.delete_namespace") {
		t.Fatalf("CanCallTool filtering mismatch")
	}
}

func TestLoadPolicyFileRejectsUnknownFieldsAndWeakSecret(t *testing.T) {
	dir := t.TempDir()
	typoPath := filepath.Join(dir, "typo.json")
	_ = os.WriteFile(typoPath, []byte(`{"version":"1.0","defaultAction":"deny","blockArgPatterns":["DROP"]}`), 0o600)
	if _, err := LoadPolicyFile(typoPath); err == nil {
		t.Fatalf("expected DisallowUnknownFields to reject misspelled security key")
	}

	if _, err := NewEngineWithOptions(PolicyConfig{
		DefaultAction:      "deny",
		ApprovalHMACSecret: "too-short",
	}, EngineOptions{IgnoreEnvSecret: true}); err == nil {
		t.Fatalf("expected weak HMAC secret to be rejected")
	}
}
