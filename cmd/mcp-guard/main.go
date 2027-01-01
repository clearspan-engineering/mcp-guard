package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/clearspan-engineering/mcp-guard/internal/audit"
	"github.com/clearspan-engineering/mcp-guard/internal/mcp"
	"github.com/clearspan-engineering/mcp-guard/internal/policy"
	"github.com/clearspan-engineering/mcp-guard/internal/proxy"
)

// version can be overridden at build time via -ldflags "-X main.version=0.2.0".
var version = "0.2.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp-guard", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		demoMode          bool
		validatePolicy    bool
		mode              string
		listenAddr        string
		upstreamURL       string
		policyPath        string
		auditLogPath      string
		principal         string
		approvalToken     string
		approvalTokenFile string
		signTool          string
		signArgsJSON      string
		signTTLMin        int
		tlsCertPath       string
		tlsKeyPath        string
		tlsClientCAPath   string
		trustProxyHeaders bool
		trustedProxyCIDRs string
		allowedOrigins    string
		showVersion       bool
	)

	fs.Usage = func() {
		fmt.Fprintf(stderr, `mcp-guard v%s — Zero-Trust Security Proxy & PII Redactor for MCP Servers

Usage:
  mcp-guard [flags] [-- <stdio-command> <args...>]

Examples:
  mcp-guard --demo
  mcp-guard --validate-policy --policy policies/example-prod-policy.json
  mcp-guard --mode http --listen 127.0.0.1:8090 --upstream http://127.0.0.1:8080 --trust-proxy-headers
  mcp-guard --mode http --listen :8443 --upstream https://mcp.internal --tls-cert tls.crt --tls-key tls.key --tls-client-ca ca.crt
  mcp-guard --mode stdio --principal spiffe://prod.internal/ns/ai-agents/sa/sre-bot -- npx -y @modelcontextprotocol/server-filesystem /workspace
  MCP_GUARD_APPROVAL_SECRET=... mcp-guard --sign-tool k8s.scale_deployment --sign-args '{"deployment":"api","replicas":4}' --principal spiffe://prod.internal/ns/ai-agents/sa/sre-bot

Flags:
`, version)
		fs.PrintDefaults()
	}

	fs.BoolVar(&demoMode, "demo", false, "Run self-contained 5-scenario zero-trust MCP security demo")
	fs.BoolVar(&validatePolicy, "validate-policy", false, "Validate policy JSON syntax, regexes, and rules then exit (0 = valid, 1 = invalid)")
	fs.StringVar(&mode, "mode", "http", "Proxy transport mode: http | stdio")
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:8090", "HTTP proxy listen address (http mode)")
	fs.StringVar(&upstreamURL, "upstream", "", "Upstream Streamable HTTP MCP server URL (http mode)")
	fs.StringVar(&policyPath, "policy", "policies/example-prod-policy.json", "Path to JSON zero-trust MCP policy file")
	fs.StringVar(&auditLogPath, "audit-log", "", "File path for structured OTel NDJSON audit events (mode 0600; default: stderr)")
	fs.StringVar(&principal, "principal", "", "Caller SPIFFE/workload identity (required in stdio mode or --sign-tool)")
	fs.StringVar(&approvalToken, "approval-token", "", "Optional v2 HMAC human-approval token (prefer --approval-token-file or MCP_GUARD_APPROVAL_TOKEN)")
	fs.StringVar(&approvalTokenFile, "approval-token-file", "", "Optional file path containing a v2 HMAC human-approval token")
	fs.StringVar(&signTool, "sign-tool", "", "Mint a short-lived, single-use v2 HMAC human-approval token for the given tool name and exit")
	fs.StringVar(&signArgsJSON, "sign-args", "", "Optional JSON arguments to bind the approval token's SHA-256 digest (omit for wildcard '*')")
	fs.IntVar(&signTTLMin, "sign-ttl-min", 10, "Expiry duration in minutes for --sign-tool (max 1440)")
	fs.StringVar(&tlsCertPath, "tls-cert", "", "TLS server certificate path (enables HTTPS in http mode)")
	fs.StringVar(&tlsKeyPath, "tls-key", "", "TLS server private key path")
	fs.StringVar(&tlsClientCAPath, "tls-client-ca", "", "CA bundle path to verify client mTLS certificates & extract SPIFFE URI SANs")
	fs.BoolVar(&trustProxyHeaders, "trust-proxy-headers", false, "Accept X-SPIFFE-ID / X-MCP-Principal headers ONLY from --trusted-proxy-cidrs")
	fs.StringVar(&trustedProxyCIDRs, "trusted-proxy-cidrs", "127.0.0.1/32,::1/128", "Comma-separated CIDRs permitted to inject identity headers when --trust-proxy-headers is set")
	fs.StringVar(&allowedOrigins, "allowed-origins", "", "Comma-separated browser Origin allowlist (empty = reject cross-origin browser requests)")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}

	if showVersion {
		fmt.Fprintf(stdout, "mcp-guard v%s\n", version)
		return 0
	}

	if demoMode {
		if err := proxy.RunDemo(stdout, version); err != nil {
			fmt.Fprintf(stderr, "demo error: %v\n", err)
			return 1
		}
		return 0
	}

	if validatePolicy {
		if _, err := policy.LoadPolicyFile(policyPath); err != nil {
			fmt.Fprintf(stderr, "policy validation FAILED (%s): %v\n", policyPath, err)
			return 1
		}
		fmt.Fprintf(stdout, "policy OK: %s\n", policyPath)
		return 0
	}

	if signTool != "" {
		secret := os.Getenv("MCP_GUARD_APPROVAL_SECRET")
		if len(secret) < policy.MinApprovalSecretBytes {
			fmt.Fprintf(stderr, "error: --sign-tool requires MCP_GUARD_APPROVAL_SECRET (>= %d bytes) and --principal\n", policy.MinApprovalSecretBytes)
			return 1
		}
		if principal == "" {
			fmt.Fprintln(stderr, "error: --sign-tool requires --principal")
			return 1
		}
		if signTTLMin <= 0 || time.Duration(signTTLMin)*time.Minute > policy.MaxApprovalTTL {
			fmt.Fprintf(stderr, "error: --sign-ttl-min must be between 1 and %d minutes\n", int(policy.MaxApprovalTTL.Minutes()))
			return 1
		}
		argsDigest := "*"
		if strings.TrimSpace(signArgsJSON) != "" {
			argsDigest = mcp.CanonicalJSONDigestSHA256([]byte(signArgsJSON))
		}
		exp := time.Now().Add(time.Duration(signTTLMin) * time.Minute).Unix()
		fmt.Fprintln(stdout, policy.SignApprovalToken(secret, principal, signTool, argsDigest, exp, ""))
		return 0
	}

	engine, err := policy.LoadPolicyFile(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "error loading policy: %v\n", err)
		return 1
	}

	if approvalToken == "" && approvalTokenFile != "" {
		rawTok, readErr := os.ReadFile(approvalTokenFile)
		if readErr != nil {
			fmt.Fprintf(stderr, "error reading --approval-token-file: %v\n", readErr)
			return 1
		}
		approvalToken = strings.TrimSpace(string(rawTok))
	}
	if approvalToken == "" {
		approvalToken = strings.TrimSpace(os.Getenv("MCP_GUARD_APPROVAL_TOKEN"))
	}

	var auditOut io.Writer = stderr
	var auditFile *os.File
	if auditLogPath != "" {
		auditFile, err = os.OpenFile(auditLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "error opening audit log %q: %v\n", auditLogPath, err)
			return 1
		}
		defer auditFile.Close()
		auditOut = auditFile
	}
	auditLogger := audit.NewLogger(auditOut)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch mode {
	case "http":
		if upstreamURL == "" {
			fmt.Fprintln(stderr, "error: --upstream URL is required in http mode (or run with --demo)")
			return 1
		}
		if !trustProxyHeaders && tlsClientCAPath == "" {
			fmt.Fprintln(stderr, "error: http mode requires either --tls-client-ca (mTLS SPIFFE attestation) or explicit --trust-proxy-headers (behind an attesting ingress)")
			return 1
		}

		cidrs, err := proxy.ParseCIDRs(trustedProxyCIDRs)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		var origins []string
		if allowedOrigins != "" {
			for _, o := range strings.Split(allowedOrigins, ",") {
				if t := strings.TrimSpace(o); t != "" {
					origins = append(origins, t)
				}
			}
		}

		handler, err := proxy.NewHTTPProxyWithOptions(upstreamURL, engine, auditLogger, proxy.HTTPProxyOptions{
			TrustProxyHeaders: trustProxyHeaders,
			TrustedProxyCIDRs: cidrs,
			AllowedOrigins:    origins,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}

		var tlsCfg *tls.Config
		if tlsClientCAPath != "" {
			if tlsCertPath == "" || tlsKeyPath == "" {
				fmt.Fprintln(stderr, "error: --tls-client-ca requires --tls-cert and --tls-key")
				return 1
			}
			caPEM, err := os.ReadFile(tlsClientCAPath)
			if err != nil {
				fmt.Fprintf(stderr, "error reading --tls-client-ca: %v\n", err)
				return 1
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				fmt.Fprintln(stderr, "error: no valid PEM certificates found in --tls-client-ca")
				return 1
			}
			tlsCfg = &tls.Config{
				MinVersion: tls.VersionTLS13,
				ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs:  pool,
			}
		} else if tlsCertPath != "" || tlsKeyPath != "" {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS13}
		}

		srv := &http.Server{
			Addr:              listenAddr,
			Handler:           handler,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdownCtx)
		}()

		fmt.Fprintf(stderr, "mcp-guard v%s listening on %s -> upstream %s (policy=%s, mTLS=%v, trustProxyHeaders=%v)\n",
			version, listenAddr, proxy.RedactURLCredentials(upstreamURL), policyPath, tlsClientCAPath != "", trustProxyHeaders)
		var serveErr error
		if tlsCertPath != "" && tlsKeyPath != "" {
			serveErr = srv.ListenAndServeTLS(tlsCertPath, tlsKeyPath)
		} else {
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			fmt.Fprintf(stderr, "server error: %v\n", serveErr)
			return 1
		}
		return 0

	case "stdio":
		if principal == "" {
			fmt.Fprintln(stderr, "error: --principal is required in stdio mode")
			return 1
		}
		if err := proxy.RunStdioProxy(
			ctx, principal, approvalToken, engine, auditLogger,
			os.Stdin, stdout, stderr, fs.Args(),
		); err != nil {
			fmt.Fprintf(stderr, "stdio proxy error: %v\n", err)
			return 1
		}
		return 0

	default:
		fmt.Fprintf(stderr, "error: unsupported --mode %q (expected http or stdio)\n", mode)
		return 1
	}
}
