package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/clearspan-engineering/mcp-guard/internal/audit"
	"github.com/clearspan-engineering/mcp-guard/internal/mcp"
	"github.com/clearspan-engineering/mcp-guard/internal/policy"
)

type handlerRoundTripper struct {
	handler http.Handler
}

func (h handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func RunDemo(out io.Writer, version string) error {
	const demoSecret = "clearspan-demo-hmac-secret-2026-32bytes-min!!"

	cfg := policy.PolicyConfig{
		Version:            "1.0",
		DefaultAction:      "deny",
		RedactResponses:    true,
		ApprovalHMACSecret: demoSecret,
		BlockedArgPatterns: []string{
			`(?i)\b(DROP\s+TABLE|DELETE\s+FROM|TRUNCATE\s+TABLE)\b`,
			`(?i)(rm\s+-rf|;\s*sh\b)`,
		},
		Rules: []policy.ToolRule{
			{
				ID:              "sre-readonly-k8s",
				PrincipalPrefix: "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
				Tools:           []string{"k8s.get_*", "otel.query_traces"},
				RiskTier:        policy.RiskReadOnly,
				RequireApproval: false,
			},
			{
				ID:              "sre-mutating-scale",
				PrincipalPrefix: "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
				Tools:           []string{"k8s.scale_deployment", "k8s.rollback_rollout"},
				RiskTier:        policy.RiskMutating,
				RequireApproval: true,
			},
			{
				ID:              "block-destructive-k8s",
				PrincipalPrefix: "spiffe://prod.internal/",
				Tools:           []string{"k8s.delete_*"},
				RiskTier:        policy.RiskBlocked,
			},
		},
	}

	engine, err := policy.NewEngineWithOptions(cfg, policy.EngineOptions{IgnoreEnvSecret: true})
	if err != nil {
		return err
	}

	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mcp.RPCRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		tc, _ := req.ParseToolCall()

		var result any
		if tc != nil {
			switch tc.Name {
			case "k8s.get_pods":
				result = map[string]any{
					"content": []map[string]string{{
						"type": "text",
						"text": "pod/payments-api-1 Running | env AWS_KEY=AKIAIOSFODNN7EXAMPLE | owner=oncall@company.com | ssn=123-45-6789",
					}},
				}
			case "k8s.scale_deployment":
				result = map[string]any{
					"content": []map[string]string{{
						"type": "text",
						"text": "Scaled deployment/payments-api replicas 4 -> 8",
					}},
				}
			default:
				result = map[string]any{"status": "ok"}
			}
		} else {
			result = map[string]any{"status": "ok"}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mcp.RPCResponse{JSONRPC: "2.0", ID: req.ID, Result: result})
	})

	var auditBuf bytes.Buffer
	inMemClient := &http.Client{Transport: handlerRoundTripper{handler: upstreamHandler}}
	guardProxy, err := NewHTTPProxyWithClient("http://upstream.mcp.internal", engine, audit.NewLogger(&auditBuf), inMemClient)
	if err != nil {
		return err
	}

	scaleArgs, _ := json.Marshal(map[string]any{"deployment": "payments-api", "replicas": 8})
	validApproval := policy.SignApprovalToken(
		demoSecret,
		"spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
		"k8s.scale_deployment",
		mcp.CanonicalJSONDigestSHA256(scaleArgs),
		time.Now().Add(5*time.Minute).Unix(),
		"demo-jti-0001",
	)

	scenarios := []struct {
		name      string
		principal string
		approval  string
		tool      string
		args      map[string]any
	}{
		{
			name:      "1. Read-only K8s query + automatic secret/PII redaction",
			principal: "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
			tool:      "k8s.get_pods",
			args:      map[string]any{"namespace": "prod-payments"},
		},
		{
			name:      "2. Mutating scale call WITHOUT human approval token",
			principal: "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
			tool:      "k8s.scale_deployment",
			args:      map[string]any{"deployment": "payments-api", "replicas": 8},
		},
		{
			name:      "3. Mutating scale call WITH single-use arg-bound HMAC approval",
			principal: "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
			approval:  validApproval,
			tool:      "k8s.scale_deployment",
			args:      map[string]any{"deployment": "payments-api", "replicas": 8},
		},
		{
			name:      "4. Explicit destructive tool call (k8s.delete_namespace)",
			principal: "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
			tool:      "k8s.delete_namespace",
			args:      map[string]any{"namespace": "prod-payments"},
		},
		{
			name:      "5. Prompt-injected SQL DROP TABLE payload guardrail",
			principal: "spiffe://prod.internal/ns/ai-agents/sa/sre-bot",
			tool:      "otel.query_traces",
			args:      map[string]any{"query": "SELECT * FROM traces; DROP TABLE ledger_entries;"},
		},
	}

	fmt.Fprintf(out, "\nCLEARSPAN MCP-GUARD  v%s  (Zero-Trust Policy & Redaction Demo)\n", version)
	fmt.Fprintf(out, "%s\n\n", strings.Repeat("─", 74))

	for i, sc := range scenarios {
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      i + 1,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      sc.tool,
				"arguments": sc.args,
			},
		})

		req := httptest.NewRequest(http.MethodPost, "http://mcp-guard.local/", bytes.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-SPIFFE-ID", sc.principal)
		if sc.approval != "" {
			req.Header.Set("X-MCP-Approval", sc.approval)
		}

		rec := httptest.NewRecorder()
		guardProxy.ServeHTTP(rec, req)
		resp := rec.Result()
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		statusLabel := "DENIED "
		if resp.StatusCode == http.StatusOK {
			statusLabel = "ALLOWED"
		}
		fmt.Fprintf(out, "  [%s] %s\n", statusLabel, sc.name)
		fmt.Fprintf(out, "    HTTP %d -> %s\n\n", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	fmt.Fprintf(out, "STRUCTURED OTEL AUDIT STREAM (%d events)\n", strings.Count(auditBuf.String(), "\n"))
	fmt.Fprintf(out, "%s\n", strings.Repeat("─", 74))
	fmt.Fprintln(out, strings.TrimSpace(auditBuf.String()))
	return nil
}
