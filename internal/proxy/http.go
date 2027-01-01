package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/clearspan-engineering/mcp-guard/internal/audit"
	"github.com/clearspan-engineering/mcp-guard/internal/mcp"
	"github.com/clearspan-engineering/mcp-guard/internal/policy"
	"github.com/clearspan-engineering/mcp-guard/internal/redact"
)

const maxRPCBodyBytes = 4 << 20

type HTTPProxyOptions struct {
	Client            *http.Client
	TrustProxyHeaders bool
	TrustedProxyCIDRs []netip.Prefix
	AllowedOrigins    []string
}

type HTTPProxy struct {
	upstream          *url.URL
	engine            *policy.Engine
	auditLog          *audit.Logger
	client            *http.Client
	trustProxyHeaders bool
	trustedCIDRs      []netip.Prefix
	allowedOrigins    map[string]bool
}

func NewHTTPProxy(upstreamURL string, engine *policy.Engine, auditLog *audit.Logger) (*HTTPProxy, error) {
	return NewHTTPProxyWithOptions(upstreamURL, engine, auditLog, HTTPProxyOptions{})
}

func NewHTTPProxyWithClient(upstreamURL string, engine *policy.Engine, auditLog *audit.Logger, client *http.Client) (*HTTPProxy, error) {
	return NewHTTPProxyWithOptions(upstreamURL, engine, auditLog, HTTPProxyOptions{
		Client:            client,
		TrustProxyHeaders: true,
	})
}

func NewHTTPProxyWithOptions(upstreamURL string, engine *policy.Engine, auditLog *audit.Logger, opts HTTPProxyOptions) (*HTTPProxy, error) {
	u, err := url.Parse(upstreamURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream MCP URL %q (expected http:// or https://)", upstreamURL)
	}

	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	cidrs := opts.TrustedProxyCIDRs
	if opts.TrustProxyHeaders && len(cidrs) == 0 {
		cidrs = []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
		}
	}

	origins := make(map[string]bool, len(opts.AllowedOrigins))
	for _, o := range opts.AllowedOrigins {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			origins[trimmed] = true
		}
	}

	return &HTTPProxy{
		upstream:          u,
		engine:            engine,
		auditLog:          auditLog,
		client:            &clientCopy,
		trustProxyHeaders: opts.TrustProxyHeaders,
		trustedCIDRs:      cidrs,
		allowedOrigins:    origins,
	}, nil
}

func ParseCIDRs(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", trimmed, err)
		}
		out = append(out, pfx)
	}
	return out, nil
}

func RedactURLCredentials(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	return u.Redacted()
}

func (p *HTTPProxy) extractPrincipal(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		cert := r.TLS.PeerCertificates[0]
		for _, uri := range cert.URIs {
			if uri != nil && uri.Scheme == "spiffe" {
				return uri.String()
			}
		}
		if cert.Subject.CommonName != "" {
			return cert.Subject.CommonName
		}
	}

	if !p.trustProxyHeaders {
		return ""
	}
	if !p.isTrustedProxyAddr(r.RemoteAddr) {
		return ""
	}

	if spiffe := strings.TrimSpace(r.Header.Get("X-SPIFFE-ID")); spiffe != "" {
		return spiffe
	}
	return strings.TrimSpace(r.Header.Get("X-MCP-Principal"))
}

func (p *HTTPProxy) isTrustedProxyAddr(remoteAddr string) bool {
	if len(p.trustedCIDRs) == 0 {
		return false
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range p.trustedCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (p *HTTPProxy) originAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	if len(p.allowedOrigins) == 0 {
		return false
	}
	return p.allowedOrigins[origin]
}

func writeJSONRPCError(w http.ResponseWriter, statusCode int, id json.RawMessage, rpcCode int, msg string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(mcp.NewRPCErrorResponse(id, rpcCode, msg, data))
}

func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"status":"ok","service":"mcp-guard"}`))
		}
		return
	}

	if !p.originAllowed(r) {
		writeJSONRPCError(w, http.StatusForbidden, nil, -32003, "mcp-guard: forbidden Origin header", nil)
		return
	}

	if r.Method == http.MethodGet || r.Method == http.MethodDelete {
		p.handleStreamOrSessionMethod(w, r)
		return
	}

	if r.Method != http.MethodPost {
		writeJSONRPCError(w, http.StatusMethodNotAllowed, nil, -32600, "mcp-guard: method not allowed (supported: POST, GET, DELETE)", nil)
		return
	}

	start := time.Now()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRPCBodyBytes+1))
	if err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, nil, -32700, "mcp-guard: failed reading request body", nil)
		return
	}
	if len(body) > maxRPCBodyBytes {
		writeJSONRPCError(w, http.StatusRequestEntityTooLarge, nil, -32600, "mcp-guard: request body exceeds 4 MiB limit", nil)
		return
	}

	rpcReq, canonicalBody, err := mcp.ParseStrictRequest(body)
	if err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, nil, -32600, fmt.Sprintf("mcp-guard: strict JSON-RPC validation failed: %v", err), nil)
		return
	}

	principal := p.extractPrincipal(r)
	approvalToken := strings.TrimSpace(r.Header.Get("X-MCP-Approval"))

	toolName := ""
	rawArgs := ""
	argsDigest := ""
	if rpcReq.Method == "tools/call" {
		tc, tcErr := rpcReq.ParseToolCall()
		if tcErr != nil {
			writeJSONRPCError(w, http.StatusBadRequest, rpcReq.ID, -32602, fmt.Sprintf("mcp-guard: invalid tools/call params: %v", tcErr), nil)
			return
		}
		toolName = tc.Name
		rawArgs = string(tc.Arguments)
		argsDigest = tc.ArgumentsDigestSHA256()
	}

	decision := p.engine.Evaluate(policy.EvalInput{
		Principal:     principal,
		Method:        rpcReq.Method,
		ToolName:      toolName,
		RawArguments:  rawArgs,
		ArgsSHA256:    argsDigest,
		ApprovalToken: approvalToken,
		Now:           time.Now().UTC(),
	})

	if !decision.Allowed {
		p.auditLog.Emit(audit.Event{
			Transport:  "http",
			Principal:  principal,
			Method:     rpcReq.Method,
			ToolName:   toolName,
			ArgsSHA256: argsDigest,
			Allowed:    false,
			RuleID:     decision.RuleID,
			RiskTier:   string(decision.RiskTier),
			Reason:     decision.Reason,
			LatencyMs:  float64(time.Since(start).Microseconds()) / 1000.0,
		})

		if rpcReq.IsNotification() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(mcp.NewPolicyDeniedResponse(rpcReq.ID, decision.Reason, decision.RuleID))
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, p.upstream.String(), bytes.NewReader(canonicalBody))
	if err != nil {
		writeJSONRPCError(w, http.StatusBadGateway, rpcReq.ID, -32603, "mcp-guard: upstream request error", nil)
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	forwardSafeMCPHeaders(r.Header, upReq.Header)

	upResp, err := p.client.Do(upReq)
	if err != nil {
		writeJSONRPCError(w, http.StatusBadGateway, rpcReq.ID, -32603, "mcp-guard: upstream MCP server unreachable", nil)
		return
	}
	defer upResp.Body.Close()

	if upResp.StatusCode >= 300 && upResp.StatusCode < 400 {
		writeJSONRPCError(w, http.StatusBadGateway, rpcReq.ID, -32603, "mcp-guard: upstream redirect blocked for SSRF protection", nil)
		return
	}

	ct := strings.ToLower(upResp.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "text/event-stream") {
		redactedCount := p.streamRedactedSSE(w, upResp, decision.RuleID)
		p.auditLog.Emit(audit.Event{
			Transport:     "http-sse",
			Principal:     principal,
			Method:        rpcReq.Method,
			ToolName:      toolName,
			ArgsSHA256:    argsDigest,
			Allowed:       true,
			RuleID:        decision.RuleID,
			RiskTier:      string(decision.RiskTier),
			Reason:        decision.Reason,
			RedactedCount: redactedCount,
			LatencyMs:     float64(time.Since(start).Microseconds()) / 1000.0,
		})
		return
	}

	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, maxRPCBodyBytes+1))
	if err != nil {
		writeJSONRPCError(w, http.StatusBadGateway, rpcReq.ID, -32603, "mcp-guard: failed reading upstream response", nil)
		return
	}
	if len(respBytes) > maxRPCBodyBytes {
		writeJSONRPCError(w, http.StatusBadGateway, rpcReq.ID, -32603, "mcp-guard: upstream response exceeded 4 MiB safety limit", nil)
		return
	}

	if rpcReq.Method == "tools/list" && len(respBytes) > 0 {
		respBytes = filterToolsListResponse(respBytes, principal, p.engine)
	}

	redactedCount := 0
	if p.engine.RedactEnabled() && len(respBytes) > 0 {
		respBytes, redactedCount = redact.JSONBytes(respBytes)
	}

	p.auditLog.Emit(audit.Event{
		Transport:     "http",
		Principal:     principal,
		Method:        rpcReq.Method,
		ToolName:      toolName,
		ArgsSHA256:    argsDigest,
		Allowed:       true,
		RuleID:        decision.RuleID,
		RiskTier:      string(decision.RiskTier),
		Reason:        decision.Reason,
		RedactedCount: redactedCount,
		LatencyMs:     float64(time.Since(start).Microseconds()) / 1000.0,
	})

	if upCT := upResp.Header.Get("Content-Type"); upCT != "" {
		w.Header().Set("Content-Type", upCT)
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	copyResponseMCPHeaders(upResp.Header, w.Header(), decision.RuleID)
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(respBytes)
}

func (p *HTTPProxy) handleStreamOrSessionMethod(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	principal := p.extractPrincipal(r)
	if principal == "" {
		writeJSONRPCError(w, http.StatusForbidden, nil, -32003, "mcp-guard: authenticated principal required for Streamable HTTP session/SSE", nil)
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, p.upstream.String(), nil)
	if err != nil {
		writeJSONRPCError(w, http.StatusBadGateway, nil, -32603, "mcp-guard: upstream request error", nil)
		return
	}
	forwardSafeMCPHeaders(r.Header, upReq.Header)

	upResp, err := p.client.Do(upReq)
	if err != nil {
		writeJSONRPCError(w, http.StatusBadGateway, nil, -32603, "mcp-guard: upstream MCP server unreachable", nil)
		return
	}
	defer upResp.Body.Close()

	if upResp.StatusCode >= 300 && upResp.StatusCode < 400 {
		writeJSONRPCError(w, http.StatusBadGateway, nil, -32603, "mcp-guard: upstream redirect blocked", nil)
		return
	}

	redactedCount := 0
	if strings.HasPrefix(strings.ToLower(upResp.Header.Get("Content-Type")), "text/event-stream") {
		redactedCount = p.streamRedactedSSE(w, upResp, "streamable-http")
	} else {
		body, _ := io.ReadAll(io.LimitReader(upResp.Body, maxRPCBodyBytes))
		if p.engine.RedactEnabled() && len(body) > 0 {
			body, redactedCount = redact.JSONBytes(body)
		}
		copyResponseMCPHeaders(upResp.Header, w.Header(), "streamable-http")
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(body)
	}

	p.auditLog.Emit(audit.Event{
		Transport:     "http-" + strings.ToLower(r.Method),
		Principal:     principal,
		Method:        r.Method,
		Allowed:       true,
		RuleID:        "streamable-http",
		RiskTier:      string(policy.RiskReadOnly),
		Reason:        "authorized Streamable HTTP " + r.Method,
		RedactedCount: redactedCount,
		LatencyMs:     float64(time.Since(start).Microseconds()) / 1000.0,
	})
}

func (p *HTTPProxy) streamRedactedSSE(w http.ResponseWriter, upResp *http.Response, ruleID string) int {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	copyResponseMCPHeaders(upResp.Header, w.Header(), ruleID)
	w.WriteHeader(upResp.StatusCode)

	flusher, canFlush := w.(http.Flusher)
	scanner := bufio.NewScanner(upResp.Body)
	scanner.Buffer(make([]byte, 64*1024), maxRPCBodyBytes)
	totalRedacted := 0
	for scanner.Scan() {
		line := scanner.Bytes()
		outLine := line
		if p.engine.RedactEnabled() && len(line) > 0 {
			var hits int
			outLine, hits = redact.SSELine(line)
			totalRedacted += hits
		}
		_, _ = w.Write(append(outLine, '\n'))
		if canFlush {
			flusher.Flush()
		}
	}
	return totalRedacted
}

func forwardSafeMCPHeaders(src, dst http.Header) {
	for _, h := range []string{"Accept", "Mcp-Session-Id", "MCP-Protocol-Version", "Last-Event-ID"} {
		if v := src.Get(h); v != "" {
			dst.Set(h, v)
		}
	}
}

func copyResponseMCPHeaders(src, dst http.Header, ruleID string) {
	for _, h := range []string{"Mcp-Session-Id", "MCP-Protocol-Version"} {
		if v := src.Get(h); v != "" {
			dst.Set(h, v)
		}
	}
	dst.Set("X-MCP-Guard-Rule", ruleID)
}

func filterToolsListResponse(raw []byte, principal string, engine *policy.Engine) []byte {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var envelope map[string]any
	if err := dec.Decode(&envelope); err != nil {
		return raw
	}
	result, ok := envelope["result"].(map[string]any)
	if !ok {
		return raw
	}
	tools, ok := result["tools"].([]any)
	if !ok {
		return raw
	}

	filtered := make([]any, 0, len(tools))
	for _, item := range tools {
		toolObj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := toolObj["name"].(string)
		if engine.CanCallTool(principal, name) {
			filtered = append(filtered, item)
		}
	}
	result["tools"] = filtered
	out, err := json.Marshal(envelope)
	if err != nil {
		return raw
	}
	return out
}
