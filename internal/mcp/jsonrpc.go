package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

func ParseStrictRequest(raw []byte) (*RPCRequest, []byte, error) {
	val, err := decodeStrictJSON(raw)
	if err != nil {
		return nil, nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, nil, errors.New("JSON-RPC payload must be a JSON object")
	}

	for k := range obj {
		switch k {
		case "jsonrpc", "id", "method", "params":
		default:
			return nil, nil, fmt.Errorf("unexpected or wrongly cased JSON-RPC field %q", k)
		}
	}

	ver, _ := obj["jsonrpc"].(string)
	if ver != "" && ver != "2.0" {
		return nil, nil, fmt.Errorf("unsupported jsonrpc version %q", ver)
	}
	method, ok := obj["method"].(string)
	if !ok || method == "" {
		return nil, nil, errors.New("missing or non-string JSON-RPC method")
	}

	req := &RPCRequest{
		JSONRPC: "2.0",
		Method:  method,
	}
	if idVal, hasID := obj["id"]; hasID {
		idBytes, err := json.Marshal(idVal)
		if err != nil {
			return nil, nil, err
		}
		req.ID = idBytes
	}
	if paramsVal, hasParams := obj["params"]; hasParams {
		pBytes, err := json.Marshal(paramsVal)
		if err != nil {
			return nil, nil, err
		}
		req.Params = pBytes
	}

	canonical, err := json.Marshal(obj)
	if err != nil {
		return nil, nil, err
	}
	return req, canonical, nil
}

func (r *RPCRequest) IsNotification() bool {
	trimmed := bytes.TrimSpace(r.ID)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func (r *RPCRequest) ParseToolCall() (*ToolCallParams, error) {
	if r.Method != "tools/call" {
		return nil, nil
	}
	if len(r.Params) == 0 {
		return nil, errors.New("tools/call requires a params object")
	}
	val, err := decodeStrictJSON(r.Params)
	if err != nil {
		return nil, fmt.Errorf("invalid tools/call params: %w", err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("tools/call params must be an object")
	}
	for k := range obj {
		switch k {
		case "name", "arguments", "_meta":
		default:
			return nil, fmt.Errorf("unexpected tools/call param field %q", k)
		}
	}
	name, ok := obj["name"].(string)
	if !ok || name == "" {
		return nil, errors.New("tools/call requires non-empty string params.name")
	}

	var argBytes []byte
	if argsVal, hasArgs := obj["arguments"]; hasArgs && argsVal != nil {
		argBytes, err = json.Marshal(argsVal)
		if err != nil {
			return nil, err
		}
	} else {
		argBytes = []byte("{}")
	}

	return &ToolCallParams{
		Name:      name,
		Arguments: argBytes,
	}, nil
}

func CanonicalJSONDigestSHA256(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if val, err := decodeStrictJSON(trimmed); err == nil {
		if canon, err := json.Marshal(val); err == nil {
			sum := sha256.Sum256(canon)
			return hex.EncodeToString(sum[:])
		}
	}
	sum := sha256.Sum256(trimmed)
	return hex.EncodeToString(sum[:])
}

func (p *ToolCallParams) ArgumentsDigestSHA256() string {
	return CanonicalJSONDigestSHA256(p.Arguments)
}

func NewRPCErrorResponse(id json.RawMessage, code int, message string, data any) RPCResponse {
	if len(bytes.TrimSpace(id)) == 0 {
		id = json.RawMessage("null")
	}
	return RPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	}
}

func NewPolicyDeniedResponse(id json.RawMessage, reason string, ruleID string) RPCResponse {
	return NewRPCErrorResponse(id, -32003, "mcp-guard: policy denied tool invocation", map[string]any{
		"reason": reason,
		"ruleId": ruleID,
	})
}

func decodeStrictJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := parseStrictValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON data")
	}
	return val, nil
}

const maxJSONNestingDepth = 64

func parseStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONNestingDepth {
		return nil, errors.New("JSON nesting exceeds maximum depth")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("expected string key in JSON object")
			}
			if _, exists := obj[key]; exists {
				return nil, fmt.Errorf("duplicate JSON key %q rejected", key)
			}
			val, err := parseStrictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, errors.New("unterminated JSON object")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			val, err := parseStrictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, errors.New("unterminated JSON array")
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %v", delim)
	}
}
