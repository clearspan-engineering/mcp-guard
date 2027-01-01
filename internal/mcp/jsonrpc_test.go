package mcp

import (
	"testing"
)

func TestParseStrictRequestRejectsSmugglingAndCaseDesync(t *testing.T) {
	raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"k8s.get_pods","arguments":{"b":2,"a":1}}}`)
	req, canon, err := ParseStrictRequest(raw)
	if err != nil {
		t.Fatalf("unexpected error on valid request: %v", err)
	}
	if req.Method != "tools/call" || len(canon) == 0 {
		t.Fatalf("unexpected parsed req: %+v", req)
	}
	tc, err := req.ParseToolCall()
	if err != nil || tc.Name != "k8s.get_pods" {
		t.Fatalf("unexpected tool call: %+v err=%v", tc, err)
	}

	d1 := CanonicalJSONDigestSHA256([]byte(`{"a":1,"b":2}`))
	d2 := CanonicalJSONDigestSHA256([]byte(`{ "b": 2, "a": 1 }`))
	if d1 != d2 {
		t.Fatalf("expected canonical digests to match: %s vs %s", d1, d2)
	}

	adversarial := []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"Method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","name":"evil"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}{"extra":true}`,
	}
	for _, payload := range adversarial {
		if _, _, err := ParseStrictRequest([]byte(payload)); err == nil {
			t.Errorf("expected ParseStrictRequest to reject adversarial payload: %s", payload)
		}
	}

	badTCReq, _, err := ParseStrictRequest([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"arguments":{}}}`))
	if err != nil {
		t.Fatalf("expected outer parse ok, got %v", err)
	}
	if _, err := badTCReq.ParseToolCall(); err == nil {
		t.Errorf("expected ParseToolCall to fail closed when params.name is missing")
	}
}
