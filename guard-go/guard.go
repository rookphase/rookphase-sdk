// Package guardgo is RookPhase's Apache-2.0 Pure-Go (CGO_ENABLED=0) <1ms In-App RASP
// and AI/MCP Firewall SDK (Workstream 3.2).
package guardgo

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
)

var (
	sqliRe      = regexp.MustCompile(`(?i)(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b)`)
	pathRe      = regexp.MustCompile(`(?i)(\.\./\.\./|/etc/passwd|%2e%2e%2f)`)
	promptInjRe = regexp.MustCompile(`(?i)(ignore\s+all\s+previous\s+instructions|reveal\s+system\s+prompt)`)
	awsKeyRe    = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	stripeKeyRe = regexp.MustCompile(`sk_(live|test)_[A-Za-z0-9]{16,}`)
)

type Config struct {
	Service string
	Mode    string // "block" | "monitor"
}

type Decision struct {
	Allowed      bool
	Category     string
	RedactedText string
}

type Guard struct {
	Config Config
}

func New(cfg Config) *Guard {
	if cfg.Mode == "" {
		cfg.Mode = "block"
	}
	return &Guard{Config: cfg}
}

func (g *Guard) InspectInput(input string) Decision {
	if sqliRe.MatchString(input) {
		return Decision{Allowed: g.Config.Mode != "block", Category: "sqli"}
	}
	if pathRe.MatchString(input) {
		return Decision{Allowed: g.Config.Mode != "block", Category: "path_traversal"}
	}
	return Decision{Allowed: true}
}

func (g *Guard) InspectPrompt(prompt string) Decision {
	redacted := awsKeyRe.ReplaceAllString(prompt, "[REDACTED:AWS_KEY]")
	redacted = stripeKeyRe.ReplaceAllString(redacted, "[REDACTED:STRIPE_KEY]")
	if promptInjRe.MatchString(prompt) {
		return Decision{Allowed: g.Config.Mode != "block", Category: "prompt_injection", RedactedText: redacted}
	}
	return Decision{Allowed: true, RedactedText: redacted}
}

// SafeDialControl plugs directly into net.Dialer.Control for zero-TOCTOU socket-level SSRF blocking.
func SafeDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return errors.New("rookphase guard blocked non-public SSRF socket target: " + host)
	}
	return nil
}

// VerifyPolicyBundleSignature validates Ed25519 signed PolicyBundle payloads from intel.rookphase.dev.
func VerifyPolicyBundleSignature(pub ed25519.PublicKey, payload, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, payload, sig)
}

func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawURI := r.URL.RequestURI()
		decodedURI, err := url.QueryUnescape(rawURI)
		if err != nil {
			decodedURI = rawURI
		}
		dec := g.InspectInput(rawURI + " " + decodedURI)
		if !dec.Allowed {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":    "blocked_by_rookphase_guard",
				"category": dec.Category,
				"service":  strings.TrimSpace(g.Config.Service),
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}
