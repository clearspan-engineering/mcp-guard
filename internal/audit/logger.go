package audit

import (
	"encoding/json"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const maxAuditFieldLen = 512

type Event struct {
	Timestamp     string  `json:"timestamp"`
	Service       string  `json:"service.name"`
	Transport     string  `json:"mcp.transport"`
	Principal     string  `json:"mcp.principal"`
	Method        string  `json:"mcp.rpc.method"`
	ToolName      string  `json:"mcp.tool.name,omitempty"`
	ArgsSHA256    string  `json:"mcp.tool.args_sha256,omitempty"`
	Allowed       bool    `json:"mcp.policy.allowed"`
	RuleID        string  `json:"mcp.policy.rule_id"`
	RiskTier      string  `json:"mcp.policy.risk_tier"`
	Reason        string  `json:"mcp.policy.reason"`
	RedactedCount int     `json:"mcp.response.redacted_count"`
	LatencyMs     float64 `json:"mcp.latency_ms"`
}

type Logger struct {
	mu      sync.Mutex
	out     io.Writer
	dropped atomic.Int64
}

func NewLogger(w io.Writer) *Logger {
	return &Logger{out: w}
}

func truncateField(s string) string {
	if len(s) <= maxAuditFieldLen {
		return s
	}
	return s[:maxAuditFieldLen] + "...[truncated]"
}

func (l *Logger) Emit(ev Event) {
	if l == nil || l.out == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if ev.Service == "" {
		ev.Service = "mcp-guard"
	}
	ev.Principal = truncateField(ev.Principal)
	ev.Method = truncateField(ev.Method)
	ev.ToolName = truncateField(ev.ToolName)
	ev.Reason = truncateField(ev.Reason)

	data, err := json.Marshal(ev)
	if err != nil {
		l.dropped.Add(1)
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.out.Write(append(data, '\n')); err != nil {
		l.dropped.Add(1)
	}
}

func (l *Logger) DroppedCount() int64 {
	if l == nil {
		return 0
	}
	return l.dropped.Load()
}
