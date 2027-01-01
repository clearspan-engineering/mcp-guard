package policy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type RiskTier string

const (
	RiskReadOnly RiskTier = "read_only"
	RiskMutating RiskTier = "mutating"
	RiskBlocked  RiskTier = "blocked"
)

const (
	MinApprovalSecretBytes = 32
	MaxApprovalTTL         = 24 * time.Hour
	MaxPolicyFileBytes     = 2 << 20
)

type PolicyConfig struct {
	Version                       string     `json:"version"`
	DefaultAction                 string     `json:"defaultAction"`
	RedactResponses               bool       `json:"redactResponses"`
	AllowUnauthenticatedLifecycle bool       `json:"allowUnauthenticatedLifecycle,omitempty"`
	ApprovalHMACSecret            string     `json:"approvalHmacSecret,omitempty"`
	AllowedNonToolRPCs            []string   `json:"allowedNonToolRpcs"`
	BlockedArgPatterns            []string   `json:"blockedArgPatterns"`
	Rules                         []ToolRule `json:"rules"`
}

type ToolRule struct {
	ID              string   `json:"id"`
	PrincipalPrefix string   `json:"principalPrefix"`
	Tools           []string `json:"tools"`
	RiskTier        RiskTier `json:"riskTier"`
	RequireApproval bool     `json:"requireApproval"`
	Description     string   `json:"description,omitempty"`
}

type EngineOptions struct {
	IgnoreEnvSecret bool
	AllowWeakSecret bool
}

type EvalInput struct {
	Principal     string
	Method        string
	ToolName      string
	RawArguments  string
	ArgsSHA256    string
	ApprovalToken string
	Now           time.Time
}

type Decision struct {
	Allowed  bool     `json:"allowed"`
	RuleID   string   `json:"ruleId"`
	RiskTier RiskTier `json:"riskTier"`
	Reason   string   `json:"reason"`
}

type Engine struct {
	cfg            PolicyConfig
	blockedRegexes []*regexp.Regexp
	nonToolAllow   map[string]bool
	hmacSecret     []byte

	replayMu   sync.Mutex
	usedNonces map[string]int64
}

func LoadPolicyFile(path string) (*Engine, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat policy %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("policy %q is not a regular file", path)
	}
	if info.Size() > MaxPolicyFileBytes {
		return nil, fmt.Errorf("policy %q exceeds maximum size (%d MiB)", path, MaxPolicyFileBytes/(1<<20))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open policy %q: %w", path, err)
	}
	defer f.Close()

	dec := json.NewDecoder(io.LimitReader(f, MaxPolicyFileBytes))
	dec.DisallowUnknownFields()
	var cfg PolicyConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse policy JSON %q: %w", path, err)
	}
	return NewEngine(cfg)
}

func NewEngine(cfg PolicyConfig) (*Engine, error) {
	return NewEngineWithOptions(cfg, EngineOptions{})
}

func NewEngineWithOptions(cfg PolicyConfig, opts EngineOptions) (*Engine, error) {
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = "deny"
	}
	if cfg.DefaultAction != "deny" {
		return nil, fmt.Errorf("unsupported defaultAction %q: mcp-guard enforces fail-closed defaultAction=\"deny\"", cfg.DefaultAction)
	}

	nonTool := map[string]bool{}
	if cfg.AllowedNonToolRPCs == nil {
		nonTool["initialize"] = true
		nonTool["notifications/initialized"] = true
		nonTool["ping"] = true
		nonTool["tools/list"] = true
	} else {
		for _, m := range cfg.AllowedNonToolRPCs {
			nonTool[m] = true
		}
	}

	compiled := make([]*regexp.Regexp, 0, len(cfg.BlockedArgPatterns))
	for _, pat := range cfg.BlockedArgPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid blockedArgPatterns regex %q: %w", pat, err)
		}
		compiled = append(compiled, re)
	}

	for i, rule := range cfg.Rules {
		if strings.TrimSpace(rule.ID) == "" {
			return nil, fmt.Errorf("rule[%d] missing required id", i)
		}
		if strings.TrimSpace(rule.PrincipalPrefix) == "" {
			return nil, fmt.Errorf("rule %q missing required principalPrefix (empty prefix is forbidden)", rule.ID)
		}
		if len(rule.Tools) == 0 {
			return nil, fmt.Errorf("rule %q must specify at least one tool pattern", rule.ID)
		}
		switch rule.RiskTier {
		case RiskReadOnly, RiskMutating, RiskBlocked:
		default:
			return nil, fmt.Errorf("rule %q has invalid riskTier %q", rule.ID, rule.RiskTier)
		}
	}

	secret := cfg.ApprovalHMACSecret
	if !opts.IgnoreEnvSecret {
		if envSecret := os.Getenv("MCP_GUARD_APPROVAL_SECRET"); envSecret != "" {
			secret = envSecret
		}
	}
	if secret != "" && !opts.AllowWeakSecret && len(secret) < MinApprovalSecretBytes {
		return nil, fmt.Errorf("approval HMAC secret too short (%d bytes; minimum %d bytes required)", len(secret), MinApprovalSecretBytes)
	}

	return &Engine{
		cfg:            cfg,
		blockedRegexes: compiled,
		nonToolAllow:   nonTool,
		hmacSecret:     []byte(secret),
		usedNonces:     make(map[string]int64),
	}, nil
}

func (e *Engine) RedactEnabled() bool {
	return e.cfg.RedactResponses
}

func RandomNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func computeApprovalMAC(secret []byte, principal, toolName, argsSHA256 string, expiresUnix int64, jti string) []byte {
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "v2:%d:%s:%d:%s:%d:%s:%d:%d:%s",
		len(principal), principal,
		len(toolName), toolName,
		len(argsSHA256), argsSHA256,
		expiresUnix,
		len(jti), jti,
	)
	return mac.Sum(nil)
}

func SignApprovalToken(secret, principal, toolName, argsSHA256 string, expiresUnix int64, jti string) string {
	if jti == "" {
		jti = RandomNonce()
	}
	if argsSHA256 == "" {
		argsSHA256 = "*"
	}
	sig := computeApprovalMAC([]byte(secret), principal, toolName, argsSHA256, expiresUnix, jti)
	return fmt.Sprintf("v2.%d.%s.%s", expiresUnix, jti, hex.EncodeToString(sig))
}

func (e *Engine) verifyApprovalToken(token, principal, toolName, argsSHA256 string, now time.Time) (bool, string) {
	if len(e.hmacSecret) == 0 {
		return false, "no approval HMAC secret configured"
	}
	trimmed := strings.TrimSpace(token)
	parts := strings.Split(trimmed, ".")
	if len(parts) != 4 || parts[0] != "v2" {
		return false, "missing or malformed v2 human approval token"
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return false, "invalid approval token expiry"
	}
	jti := parts[2]
	if len(jti) < 8 || len(jti) > 128 {
		return false, "invalid approval token nonce (jti)"
	}
	if now.Unix() > exp {
		return false, "human approval token expired"
	}
	if time.Unix(exp, 0).Sub(now) > MaxApprovalTTL {
		return false, "human approval token TTL exceeds 24h maximum"
	}

	gotSig, err := hex.DecodeString(parts[3])
	if err != nil || len(gotSig) != sha256.Size {
		return false, "malformed approval signature encoding"
	}

	matched := false
	if argsSHA256 != "" {
		expExact := computeApprovalMAC(e.hmacSecret, principal, toolName, argsSHA256, exp, jti)
		if hmac.Equal(expExact, gotSig) {
			matched = true
		}
	}
	if !matched {
		expWild := computeApprovalMAC(e.hmacSecret, principal, toolName, "*", exp, jti)
		if hmac.Equal(expWild, gotSig) {
			matched = true
		}
	}
	if !matched {
		return false, "invalid human approval signature or mismatched tool/arguments"
	}

	e.replayMu.Lock()
	defer e.replayMu.Unlock()
	nowUnix := now.Unix()
	for k, eExp := range e.usedNonces {
		if nowUnix > eExp {
			delete(e.usedNonces, k)
		}
	}
	if _, replayed := e.usedNonces[jti]; replayed {
		return false, "human approval token replay detected (single-use jti already consumed)"
	}
	e.usedNonces[jti] = exp
	return true, ""
}

func (e *Engine) CanCallTool(principal, toolName string) bool {
	if strings.TrimSpace(principal) == "" || strings.TrimSpace(toolName) == "" {
		return false
	}
	allowed := false
	for _, rule := range e.cfg.Rules {
		if !principalMatches(principal, rule.PrincipalPrefix) || !toolMatches(toolName, rule.Tools) {
			continue
		}
		if rule.RiskTier == RiskBlocked {
			return false
		}
		allowed = true
	}
	return allowed
}

func (e *Engine) Evaluate(in EvalInput) Decision {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if strings.TrimSpace(in.Principal) == "" {
		if in.Method != "tools/call" && e.cfg.AllowUnauthenticatedLifecycle && e.nonToolAllow[in.Method] {
			return Decision{
				Allowed:  true,
				RuleID:   "builtin-lifecycle",
				RiskTier: RiskReadOnly,
				Reason:   fmt.Sprintf("allowed unauthenticated lifecycle method %q", in.Method),
			}
		}
		return Decision{
			Allowed:  false,
			RuleID:   "require-principal",
			RiskTier: RiskBlocked,
			Reason:   "missing authenticated caller workload identity (mTLS SPIFFE SAN or trusted proxy header)",
		}
	}

	if in.Method != "tools/call" {
		if e.nonToolAllow[in.Method] {
			return Decision{
				Allowed:  true,
				RuleID:   "builtin-lifecycle",
				RiskTier: RiskReadOnly,
				Reason:   fmt.Sprintf("allowed MCP protocol method %q", in.Method),
			}
		}
		return Decision{
			Allowed:  false,
			RuleID:   "default-deny-method",
			RiskTier: RiskBlocked,
			Reason:   fmt.Sprintf("MCP method %q is not allowlisted", in.Method),
		}
	}

	if strings.TrimSpace(in.ToolName) == "" {
		return Decision{
			Allowed:  false,
			RuleID:   "invalid-tool-call",
			RiskTier: RiskBlocked,
			Reason:   "tools/call missing required tool name",
		}
	}

	if pat, blocked := e.matchesBlockedArg(in.RawArguments); blocked {
		return Decision{
			Allowed:  false,
			RuleID:   "blocked-arg-pattern",
			RiskTier: RiskBlocked,
			Reason:   fmt.Sprintf("tool arguments matched forbidden pattern %q", pat),
		}
	}

	var allowRule *ToolRule
	for i := range e.cfg.Rules {
		rule := &e.cfg.Rules[i]
		if !principalMatches(in.Principal, rule.PrincipalPrefix) {
			continue
		}
		if !toolMatches(in.ToolName, rule.Tools) {
			continue
		}
		if rule.RiskTier == RiskBlocked {
			return Decision{
				Allowed:  false,
				RuleID:   rule.ID,
				RiskTier: RiskBlocked,
				Reason:   fmt.Sprintf("tool %q is explicitly blocked by rule %s", in.ToolName, rule.ID),
			}
		}
		if allowRule == nil {
			allowRule = rule
		}
	}

	if allowRule != nil {
		if allowRule.RequireApproval || allowRule.RiskTier == RiskMutating {
			ok, errMsg := e.verifyApprovalToken(in.ApprovalToken, in.Principal, in.ToolName, in.ArgsSHA256, now)
			if !ok {
				return Decision{
					Allowed:  false,
					RuleID:   allowRule.ID,
					RiskTier: allowRule.RiskTier,
					Reason:   fmt.Sprintf("mutating tool %q requires signed human approval: %s", in.ToolName, errMsg),
				}
			}
		}
		return Decision{
			Allowed:  true,
			RuleID:   allowRule.ID,
			RiskTier: allowRule.RiskTier,
			Reason:   fmt.Sprintf("authorized by rule %s", allowRule.ID),
		}
	}

	return Decision{
		Allowed:  false,
		RuleID:   "default-deny",
		RiskTier: RiskBlocked,
		Reason:   fmt.Sprintf("principal %q is not authorized to invoke tool %q", in.Principal, in.ToolName),
	}
}

func (e *Engine) matchesBlockedArg(rawArgs string) (string, bool) {
	if len(e.blockedRegexes) == 0 || rawArgs == "" {
		return "", false
	}
	for _, re := range e.blockedRegexes {
		if re.MatchString(rawArgs) {
			return re.String(), true
		}
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(rawArgs)))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return "", false
	}
	return e.walkBlocked(parsed)
}

func (e *Engine) walkBlocked(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		for _, re := range e.blockedRegexes {
			if re.MatchString(val) {
				return re.String(), true
			}
		}
	case []any:
		for _, item := range val {
			if pat, hit := e.walkBlocked(item); hit {
				return pat, true
			}
		}
	case map[string]any:
		for k, item := range val {
			for _, re := range e.blockedRegexes {
				if re.MatchString(k) {
					return re.String(), true
				}
			}
			if pat, hit := e.walkBlocked(item); hit {
				return pat, true
			}
		}
	}
	return "", false
}

func principalMatches(principal, prefix string) bool {
	if prefix == "" {
		return false
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(principal, prefix)
	}
	return principal == prefix || strings.HasPrefix(principal, prefix+"/")
}

func toolMatches(tool string, patterns []string) bool {
	for _, p := range patterns {
		if p == "*" || p == tool {
			return true
		}
		if strings.HasSuffix(p, "*") && strings.HasPrefix(tool, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}
