package redact

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

type patternRule struct {
	name        string
	re          *regexp.Regexp
	replacement string
}

var defaultRules = []patternRule{
	{
		name:        "private_key",
		re:          regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
		replacement: "[REDACTED:PRIVATE_KEY]",
	},
	{
		name:        "aws_access_key",
		re:          regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		replacement: "[REDACTED:AWS_ACCESS_KEY]",
	},
	{
		name:        "github_token",
		re:          regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		replacement: "[REDACTED:GITHUB_TOKEN]",
	},
	{
		name:        "anthropic_openai_key",
		re:          regexp.MustCompile(`\b(?:sk-ant-[A-Za-z0-9\-_]{20,}|sk-(?:proj-)?[A-Za-z0-9\-_]{24,})\b`),
		replacement: "[REDACTED:API_KEY]",
	},
	{
		name:        "slack_token",
		re:          regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		replacement: "[REDACTED:SLACK_TOKEN]",
	},
	{
		name:        "stripe_key",
		re:          regexp.MustCompile(`\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b`),
		replacement: "[REDACTED:STRIPE_KEY]",
	},
	{
		name:        "bearer_token",
		re:          regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*`),
		replacement: "Bearer [REDACTED:TOKEN]",
	},
	{
		name:        "jwt",
		re:          regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		replacement: "[REDACTED:JWT]",
	},
	{
		name:        "db_url_credentials",
		re:          regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@`),
		replacement: "[REDACTED:DB_CREDENTIALS]@",
	},
	{
		name:        "us_ssn",
		re:          regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
		replacement: "[REDACTED:SSN]",
	},
	{
		name:        "email",
		re:          regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
		replacement: "[REDACTED:EMAIL]",
	},
}

func String(s string) (string, int) {
	out := s
	hits := 0
	for _, rule := range defaultRules {
		out = rule.re.ReplaceAllStringFunc(out, func(_ string) string {
			hits++
			return rule.replacement
		})
	}
	return out, hits
}

func JSONBytes(raw []byte) ([]byte, int) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		redacted, hits := String(string(raw))
		return []byte(redacted), hits
	}

	totalHits := 0
	cleaned := walkValue(parsed, &totalHits)
	if totalHits == 0 {
		return raw, 0
	}

	out, err := json.Marshal(cleaned)
	if err != nil {
		return []byte(`{"error":"mcp-guard: response redaction failed closed"}`), totalHits
	}
	return out, totalHits
}

func SSELine(line []byte) ([]byte, int) {
	if bytes.HasPrefix(line, []byte("data:")) {
		payload := bytes.TrimSpace(line[len("data:"):])
		if len(payload) == 0 {
			return line, 0
		}
		redacted, hits := JSONBytes(payload)
		if hits == 0 {
			return line, 0
		}
		return append([]byte("data: "), redacted...), hits
	}
	s, hits := String(string(line))
	if hits == 0 {
		return line, 0
	}
	return []byte(s), hits
}

func walkValue(v any, hits *int) any {
	switch val := v.(type) {
	case string:
		redacted, n := String(val)
		*hits += n
		return redacted
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = walkValue(elem, hits)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			cleanKey, kn := String(k)
			*hits += kn
			if _, exists := out[cleanKey]; exists && kn > 0 {
				cleanKey = cleanKey + "_" + strings.Repeat("x", 1)
			}
			out[cleanKey] = walkValue(elem, hits)
		}
		return out
	default:
		return v
	}
}
