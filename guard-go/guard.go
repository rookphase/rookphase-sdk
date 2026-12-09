// Package guardgo is RookPhase's Apache-2.0 Pure-Go (CGO_ENABLED=0) <1ms In-App RASP
// and AI/MCP Firewall SDK (Workstream 3.2).
package guardgo

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const DefaultEndpoint = "https://app.rookphase.com/api/v1/guard/ingest"

var (
	sqliRe      = regexp.MustCompile(`(?i)(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b)`)
	pathRe      = regexp.MustCompile(`(?i)(\.\./\.\./|/etc/passwd|%2e%2e%2f)`)
	promptInjRe = regexp.MustCompile(`(?i)(ignore\s+all\s+previous\s+instructions|reveal\s+system\s+prompt)`)
	awsKeyRe    = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	stripeKeyRe = regexp.MustCompile(`sk_(live|test)_[A-Za-z0-9]{16,}`)
)

type Config struct {
	Service           string
	Key               string        // Write-only rk_guard_* key (defaults to ROOKPHASE_GUARD_KEY env var)
	Endpoint          string        // Defaults to https://app.rookphase.com/api/v1/guard/ingest
	Mode              string        // "block" | "monitor"
	FlushInterval     time.Duration // Defaults to 15s
	HeartbeatInterval time.Duration // Defaults to 60s
	HTTPClient        *http.Client  // Optional custom HTTP client (tests)
}

type Decision struct {
	Allowed       bool
	Category      string
	RedactedText  string
	EvalLatencyUS int64
}

type telemetryEvent struct {
	Service          string `json:"service"`
	SDKRuntime       string `json:"sdk_runtime"`
	Mode             string `json:"mode"`
	Category         string `json:"category"`
	SymbolOrRoute    string `json:"symbol_or_route"`
	SinkTaintHits    uint64 `json:"sink_taint_hits"`
	SymbolExecutions uint64 `json:"symbol_executions"`
	TotalRequests    uint64 `json:"total_requests,omitempty"`
	Blocked          *bool  `json:"blocked,omitempty"`
	EvalLatencyUS    int    `json:"eval_latency_us"`
	RedactedSnippet  string `json:"redacted_snippet,omitempty"`
}

type Guard struct {
	Config Config

	mu         sync.Mutex
	queue      []telemetryEvent
	stopCh     chan struct{}
	doneCh     chan struct{}
	closeOnce  sync.Once
	httpClient *http.Client
}

func New(cfg Config) *Guard {
	if strings.TrimSpace(cfg.Service) == "" {
		cfg.Service = "go-service"
	}
	if strings.TrimSpace(cfg.Mode) == "" {
		cfg.Mode = "block"
	}
	if strings.TrimSpace(cfg.Key) == "" {
		cfg.Key = strings.TrimSpace(os.Getenv("ROOKPHASE_GUARD_KEY"))
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		cfg.Endpoint = DefaultEndpoint
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 15 * time.Second
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 60 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	g := &Guard{
		Config:     cfg,
		httpClient: client,
	}
	if cfg.Key != "" {
		g.stopCh = make(chan struct{})
		g.doneCh = make(chan struct{})
		go g.runReporter()
	}
	return g
}

// Close stops the background reporter goroutine and flushes pending RASP telemetry.
func (g *Guard) Close() {
	g.closeOnce.Do(func() {
		if g.stopCh != nil {
			close(g.stopCh)
			<-g.doneCh
		}
	})
}

func (g *Guard) runReporter() {
	defer close(g.doneCh)
	// Immediate startup liveness ping so Connected services updates immediately.
	g.sendBatch([]telemetryEvent{g.heartbeatEvent("startup")})

	flushTicker := time.NewTicker(g.Config.FlushInterval)
	hbTicker := time.NewTicker(g.Config.HeartbeatInterval)
	defer flushTicker.Stop()
	defer hbTicker.Stop()

	for {
		select {
		case <-flushTicker.C:
			g.Flush()
		case <-hbTicker.C:
			g.sendBatch([]telemetryEvent{g.heartbeatEvent("heartbeat")})
		case <-g.stopCh:
			g.Flush()
			return
		}
	}
}

func (g *Guard) heartbeatEvent(route string) telemetryEvent {
	return telemetryEvent{
		Service:          strings.TrimSpace(g.Config.Service),
		SDKRuntime:       "guard-go",
		Mode:             "rasp",
		Category:         "heartbeat",
		SymbolOrRoute:    route,
		SymbolExecutions: 0,
		TotalRequests:    0,
		EvalLatencyUS:    0,
	}
}

// Flush synchronously sends up to 100 queued RASP telemetry events (fail-open).
func (g *Guard) Flush() {
	if g.Config.Key == "" {
		return
	}
	g.mu.Lock()
	if len(g.queue) == 0 {
		g.mu.Unlock()
		return
	}
	n := len(g.queue)
	if n > 100 {
		n = 100
	}
	batch := make([]telemetryEvent, n)
	copy(batch, g.queue[:n])
	g.queue = g.queue[n:]
	g.mu.Unlock()

	g.sendBatch(batch)
}

func (g *Guard) sendBatch(events []telemetryEvent) {
	if g.Config.Key == "" || len(events) == 0 {
		return
	}
	raw, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, g.Config.Endpoint, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RookPhase-Guard-Key", g.Config.Key)
	resp, err := g.httpClient.Do(req)
	if err != nil {
		return // Strictly fail-open
	}
	_ = resp.Body.Close()
}

func (g *Guard) enqueueEvent(category, route string, blocked bool, latencyUs int64, snippet string) {
	if g.Config.Key == "" {
		return
	}
	if latencyUs < 1 {
		latencyUs = 1
	}
	b := blocked
	ev := telemetryEvent{
		Service:          strings.TrimSpace(g.Config.Service),
		SDKRuntime:       "guard-go",
		Mode:             "rasp",
		Category:         category,
		SymbolOrRoute:    route,
		SinkTaintHits:    1,
		SymbolExecutions: 1,
		Blocked:          &b,
		EvalLatencyUS:    int(latencyUs),
		RedactedSnippet:  snippet,
	}
	g.mu.Lock()
	if len(g.queue) < 500 {
		g.queue = append(g.queue, ev)
	}
	g.mu.Unlock()
}

func (g *Guard) InspectInput(input string) Decision {
	return g.inspectInputWithRoute(input, "http.input")
}

func (g *Guard) inspectInputWithRoute(input, route string) Decision {
	start := time.Now()
	blocking := strings.EqualFold(g.Config.Mode, "block")
	if sqliRe.MatchString(input) {
		lat := max(int64(1), time.Since(start).Microseconds())
		g.enqueueEvent("sqli", route, blocking, lat, "SQL injection pattern matched")
		return Decision{Allowed: !blocking, Category: "sqli", EvalLatencyUS: lat}
	}
	if pathRe.MatchString(input) {
		lat := max(int64(1), time.Since(start).Microseconds())
		g.enqueueEvent("path_traversal", route, blocking, lat, "Path traversal pattern matched")
		return Decision{Allowed: !blocking, Category: "path_traversal", EvalLatencyUS: lat}
	}
	return Decision{Allowed: true, EvalLatencyUS: time.Since(start).Microseconds()}
}

func (g *Guard) InspectPrompt(prompt string) Decision {
	start := time.Now()
	blocking := strings.EqualFold(g.Config.Mode, "block")
	redacted := awsKeyRe.ReplaceAllString(prompt, "[REDACTED:AWS_KEY]")
	redacted = stripeKeyRe.ReplaceAllString(redacted, "[REDACTED:STRIPE_KEY]")
	if promptInjRe.MatchString(prompt) {
		lat := max(int64(1), time.Since(start).Microseconds())
		g.enqueueEvent("ai_injection", "ai/prompt", blocking, lat, "Prompt injection pattern matched")
		return Decision{Allowed: !blocking, Category: "prompt_injection", RedactedText: redacted, EvalLatencyUS: lat}
	}
	return Decision{Allowed: true, RedactedText: redacted, EvalLatencyUS: time.Since(start).Microseconds()}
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

func fromHexByte(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// lenientPercentDecode decodes `+` and valid `%XX` sequences without failing on stray `%`
// characters (up to 2 passes for double-encoded payloads) so malformed `%` cannot bypass inspection.
func lenientPercentDecode(raw string) string {
	cur := raw
	for pass := 0; pass < 2; pass++ {
		var b strings.Builder
		b.Grow(len(cur))
		changed := false
		for i := 0; i < len(cur); i++ {
			switch cur[i] {
			case '+':
				b.WriteByte(' ')
				changed = true
			case '%':
				if i+2 < len(cur) {
					hi, ok1 := fromHexByte(cur[i+1])
					lo, ok2 := fromHexByte(cur[i+2])
					if ok1 && ok2 {
						b.WriteByte((hi << 4) | lo)
						i += 2
						changed = true
						continue
					}
				}
				b.WriteByte('%')
			default:
				b.WriteByte(cur[i])
			}
		}
		next := b.String()
		if !changed || next == cur {
			return next
		}
		cur = next
	}
	return cur
}

func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawURI := r.URL.RequestURI()
		decodedURI := lenientPercentDecode(rawURI)
		route := r.Method + " " + r.URL.Path
		dec := g.inspectInputWithRoute(rawURI+" "+decodedURI, route)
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
