package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/clearspan-engineering/mcp-guard/internal/audit"
	"github.com/clearspan-engineering/mcp-guard/internal/mcp"
	"github.com/clearspan-engineering/mcp-guard/internal/policy"
	"github.com/clearspan-engineering/mcp-guard/internal/redact"
)

func scrubGuardEnv(environ []string) []string {
	cleaned := make([]string, 0, len(environ))
	for _, kv := range environ {
		upper := strings.ToUpper(kv)
		if strings.HasPrefix(upper, "MCP_GUARD_") {
			continue
		}
		cleaned = append(cleaned, kv)
	}
	return cleaned
}

func RunStdioProxy(
	ctx context.Context,
	principal string,
	approvalToken string,
	engine *policy.Engine,
	auditLog *audit.Logger,
	clientIn io.Reader,
	clientOut io.Writer,
	errOut io.Writer,
	cmdArgs []string,
) error {
	if len(cmdArgs) == 0 {
		return fmt.Errorf("stdio mode requires an upstream MCP server command after `--`")
	}

	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = scrubGuardEnv(os.Environ())
	cmd.Stderr = errOut

	upIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("open upstream stdin: %w", err)
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("open upstream stdout: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start upstream MCP server %q: %w", cmdArgs[0], err)
	}

	var outMu sync.Mutex
	writeClient := func(line []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = clientOut.Write(append(line, '\n'))
	}

	var inflightMu sync.Mutex
	toolsListIDs := map[string]bool{}

	var (
		wg          sync.WaitGroup
		upScanErr   error
		upScanErrMu sync.Mutex
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		scanner := bufio.NewScanner(upOut)
		scanner.Buffer(make([]byte, 64*1024), maxRPCBodyBytes)
		for scanner.Scan() {
			raw := append([]byte(nil), scanner.Bytes()...)
			if len(raw) == 0 {
				continue
			}

			var probe struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if json.Unmarshal(raw, &probe) == nil && probe.Method != "" {
				auditLog.Emit(audit.Event{
					Transport: "stdio-server",
					Principal: principal,
					Method:    probe.Method,
					Allowed:   false,
					RuleID:    "block-server-initiated-rpc",
					RiskTier:  string(policy.RiskBlocked),
					Reason:    fmt.Sprintf("blocked server-initiated MCP method %q", probe.Method),
				})
				if len(probe.ID) > 0 {
					denied, _ := json.Marshal(mcp.NewPolicyDeniedResponse(probe.ID, "server-initiated RPC blocked by mcp-guard", "block-server-initiated-rpc"))
					_, _ = upIn.Write(append(denied, '\n'))
				}
				continue
			}

			processed := raw
			if len(probe.ID) > 0 {
				idKey := string(probe.ID)
				inflightMu.Lock()
				isToolsList := toolsListIDs[idKey]
				if isToolsList {
					delete(toolsListIDs, idKey)
				}
				inflightMu.Unlock()
				if isToolsList {
					processed = filterToolsListResponse(processed, principal, engine)
				}
			}

			redactedCount := 0
			if engine.RedactEnabled() {
				processed, redactedCount = redact.JSONBytes(processed)
			}
			if redactedCount > 0 {
				auditLog.Emit(audit.Event{
					Transport:     "stdio-response",
					Principal:     principal,
					Method:        "response",
					Allowed:       true,
					RuleID:        "response-redaction",
					RiskTier:      string(policy.RiskReadOnly),
					Reason:        "redacted secrets/PII from upstream stdio response",
					RedactedCount: redactedCount,
				})
			}
			writeClient(processed)
		}
		if sErr := scanner.Err(); sErr != nil {
			upScanErrMu.Lock()
			upScanErr = fmt.Errorf("upstream stdio scanner error (line exceeded %d MiB limit?): %w", maxRPCBodyBytes/(1<<20), sErr)
			upScanErrMu.Unlock()
		}
	}()

	scanner := bufio.NewScanner(clientIn)
	scanner.Buffer(make([]byte, 64*1024), maxRPCBodyBytes)
	for scanner.Scan() {
		start := time.Now()
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		rpcReq, canonicalLine, parseErr := mcp.ParseStrictRequest(line)
		if parseErr != nil {
			errBytes, _ := json.Marshal(mcp.NewRPCErrorResponse(nil, -32600, fmt.Sprintf("mcp-guard: strict JSON-RPC validation failed: %v", parseErr), nil))
			writeClient(errBytes)
			continue
		}

		toolName := ""
		rawArgs := ""
		argsDigest := ""
		if rpcReq.Method == "tools/call" {
			tc, tcErr := rpcReq.ParseToolCall()
			if tcErr != nil {
				if !rpcReq.IsNotification() {
					errBytes, _ := json.Marshal(mcp.NewRPCErrorResponse(rpcReq.ID, -32602, fmt.Sprintf("mcp-guard: invalid tools/call params: %v", tcErr), nil))
					writeClient(errBytes)
				}
				continue
			}
			toolName = tc.Name
			rawArgs = string(tc.Arguments)
			argsDigest = tc.ArgumentsDigestSHA256()
		}

		decision := engine.Evaluate(policy.EvalInput{
			Principal:     principal,
			Method:        rpcReq.Method,
			ToolName:      toolName,
			RawArguments:  rawArgs,
			ArgsSHA256:    argsDigest,
			ApprovalToken: approvalToken,
			Now:           time.Now().UTC(),
		})

		auditLog.Emit(audit.Event{
			Transport:  "stdio",
			Principal:  principal,
			Method:     rpcReq.Method,
			ToolName:   toolName,
			ArgsSHA256: argsDigest,
			Allowed:    decision.Allowed,
			RuleID:     decision.RuleID,
			RiskTier:   string(decision.RiskTier),
			Reason:     decision.Reason,
			LatencyMs:  float64(time.Since(start).Microseconds()) / 1000.0,
		})

		if !decision.Allowed {
			if !rpcReq.IsNotification() {
				deniedBytes, _ := json.Marshal(mcp.NewPolicyDeniedResponse(rpcReq.ID, decision.Reason, decision.RuleID))
				writeClient(deniedBytes)
			}
			continue
		}

		if rpcReq.Method == "tools/list" && !rpcReq.IsNotification() {
			inflightMu.Lock()
			toolsListIDs[string(rpcReq.ID)] = true
			inflightMu.Unlock()
		}

		_, _ = upIn.Write(append(canonicalLine, '\n'))
	}

	clientScanErr := scanner.Err()
	_ = upIn.Close()
	wg.Wait()
	waitErr := cmd.Wait()

	if clientScanErr != nil {
		return fmt.Errorf("client stdio scanner error: %w", clientScanErr)
	}
	upScanErrMu.Lock()
	defer upScanErrMu.Unlock()
	if upScanErr != nil {
		return upScanErr
	}
	return waitErr
}
