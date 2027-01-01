package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/clearspan-engineering/mcp-guard/internal/audit"
	"github.com/clearspan-engineering/mcp-guard/internal/mcp"
	"github.com/clearspan-engineering/mcp-guard/internal/policy"
)

func TestHTTPProxySecurityAndStreamableHTTP(t *testing.T) {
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
			{
				ID:              "block-del",
				PrincipalPrefix: "spiffe://prod.internal/",
				Tools:           []string{"k8s.delete_*"},
				RiskTier:        policy.RiskBlocked,
			},
		},
	}
	eng, err := policy.NewEngineWithOptions(cfg, policy.EngineOptions{IgnoreEnvSecret: true})
	if err != nil {
		t.Fatal(err)
	}

	var capturedUpstreamPath string
	var mu sync.Mutex
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		capturedUpstreamPath = r.URL.Path
		mu.Unlock()

		if r.Header.Get("Accept") == "text/event-stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("event: message\ndata: {\"secret\":\"AKIAIOSFODNN7EXAMPLE\"}\n\n"))
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		var req mcp.RPCRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "tools/list" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"k8s.get_pods"},{"name":"k8s.delete_ns"},{"name":"unlisted.tool"}]}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mcp.RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]string{"note": "contact admin@corp.com"},
		})
	})

	var auditBuf bytes.Buffer
	p, err := NewHTTPProxyWithOptions("http://upstream.internal/mcp", eng, audit.NewLogger(&auditBuf), HTTPProxyOptions{
		Client:            &http.Client{Transport: handlerRoundTripper{handler: upstream}},
		TrustProxyHeaders: true,
		TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AllowedOrigins:    []string{"https://app.clearspan.internal"},
	})
	if err != nil {
		t.Fatal(err)
	}

	spoofReq := httptest.NewRequest(http.MethodPost, "http://guard/admin/evil", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"k8s.get_pods"}}`))
	spoofReq.RemoteAddr = "203.0.113.55:9000"
	spoofReq.Header.Set("X-SPIFFE-ID", "spiffe://prod.internal/ns/ai/sa/bot")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, spoofReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted remote IP spoofing X-SPIFFE-ID, got %d", rec.Code)
	}

	originReq := httptest.NewRequest(http.MethodPost, "http://guard/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	originReq.RemoteAddr = "127.0.0.1:1234"
	originReq.Header.Set("Origin", "https://evil.attacker.com")
	originReq.Header.Set("X-SPIFFE-ID", "spiffe://prod.internal/ns/ai/sa/bot")
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, originReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on disallowed Origin, got %d", rec.Code)
	}

	spiffeURI, _ := url.Parse("spiffe://prod.internal/ns/ai/sa/bot")
	mtlsReq := httptest.NewRequest(http.MethodPost, "http://guard/admin/should-not-overwrite", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"k8s.get_pods"}}`))
	mtlsReq.RemoteAddr = "10.99.0.12:44321"
	mtlsReq.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{spiffeURI}}},
	}
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, mtlsReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for mTLS SPIFFE caller, got %d (%s)", rec.Code, rec.Body.String())
	}
	if capturedUpstreamPath != "/mcp" {
		t.Errorf("upstream path was overwritten! got %q, want /mcp", capturedUpstreamPath)
	}
	if strings.Contains(rec.Body.String(), "admin@corp.com") {
		t.Errorf("expected email redaction in response, got %s", rec.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodPost, "http://guard/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	listReq.RemoteAddr = "127.0.0.1:1234"
	listReq.Header.Set("X-SPIFFE-ID", "spiffe://prod.internal/ns/ai/sa/bot")
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, listReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "k8s.get_pods") || strings.Contains(rec.Body.String(), "k8s.delete_ns") || strings.Contains(rec.Body.String(), "unlisted.tool") {
		t.Fatalf("tools/list filtering failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	sseReq := httptest.NewRequest(http.MethodPost, "http://guard/", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"k8s.get_pods"}}`))
	sseReq.RemoteAddr = "127.0.0.1:1234"
	sseReq.Header.Set("Accept", "text/event-stream")
	sseReq.Header.Set("X-SPIFFE-ID", "spiffe://prod.internal/ns/ai/sa/bot")
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, sseReq)
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/event-stream") || strings.Contains(rec.Body.String(), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("SSE streaming/redaction failed: ct=%q body=%q", rec.Header().Get("Content-Type"), rec.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "http://guard/", nil)
	delReq.RemoteAddr = "127.0.0.1:1234"
	delReq.Header.Set("X-SPIFFE-ID", "spiffe://prod.internal/ns/ai/sa/bot")
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, delReq)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for authenticated DELETE session teardown, got %d", rec.Code)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodPost, "http://guard/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"k8s.get_pods"}}`))
			r.RemoteAddr = "127.0.0.1:1234"
			r.Header.Set("X-SPIFFE-ID", "spiffe://prod.internal/ns/ai/sa/bot")
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)
			_, _ = io.ReadAll(w.Result().Body)
		}()
	}
	wg.Wait()
}
