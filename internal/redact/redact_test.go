package redact

import (
	"strings"
	"testing"
)

func TestRedactJSONBytesHardening(t *testing.T) {
	raw := []byte(`{
		"traceId": 9007199254740993,
		"alice@secret-corp.io": "AKIAIOSFODNN7EXAMPLE",
		"gh": "github_pat_11ABCDEF1234567890_xyz1234567890",
		"anthropic": "sk-ant-api03-abcdefghijklmnopqrstuvwx",
		"auth": "bearer dG9rZW4tcGFkZGluZw==",
		"db": "postgres://admin:supersecret@db.internal:5432/prod",
		"ssn": "123-45-6789"
	}`)

	out, count := JSONBytes(raw)
	s := string(out)
	if count < 6 {
		t.Fatalf("expected >=6 redactions, got %d (out=%s)", count, s)
	}
	if !strings.Contains(s, "9007199254740993") {
		t.Errorf("64-bit integer was corrupted during JSON redaction: %s", s)
	}
	if strings.Contains(s, "alice@secret-corp.io") {
		t.Errorf("sensitive map key leaked unredacted: %s", s)
	}
	for _, secret := range []string{"AKIAIOSFODNN7EXAMPLE", "github_pat_", "sk-ant-", "dG9rZW4tcGFkZGluZw==", "supersecret", "123-45-6789"} {
		if strings.Contains(s, secret) {
			t.Errorf("secret %q leaked in redacted output: %s", secret, s)
		}
	}

	sseOut, sseHits := SSELine([]byte(`data: {"msg":"owner=dev@corp.com key=AKIAIOSFODNN7EXAMPLE"}`))
	if sseHits != 2 || strings.Contains(string(sseOut), "dev@corp.com") || !strings.HasPrefix(string(sseOut), "data: ") {
		t.Errorf("SSELine redaction failed: hits=%d out=%q", sseHits, string(sseOut))
	}
}
