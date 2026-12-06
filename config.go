package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultGitHubBase = "https://api.github.com"
	defaultGiteeBase  = "https://gitee.com/api/v5"
	// git's smart-HTTP protocol lives on the web hosts, not the API hosts.
	defaultGitHubGitBase = "https://github.com"
	defaultGiteeGitBase  = "https://gitee.com"
	defaultListen        = ":8080"
	defaultAudit         = "./audit.log"
	defaultMaxMB         = 10
	defaultTimeoutSec    = 30
)

type tokenScope string

type config struct {
	GitHubToken  string
	GiteeToken   string
	GitHubBase   string
	GiteeBase    string
	ListenAddr   string
	AuditLog     string
	MaxBody      int64
	Timeout      time.Duration
	TokenFile    string
	TokenHashes  string
	AuditMu      sync.Mutex
	AuditFile    *os.File
	TokenCache   map[string]tokenScope
	TokenCacheMu sync.RWMutex
	HTTPClient   *http.Client

	// Git smart-HTTP relay: this server acts as the agent's git remote.
	GitHubGitBase string
	GiteeGitBase  string
	GiteeUsername string // optional override of the account lookup

	giteeUserMu sync.Mutex
	giteeUser   string // resolved lazily, cached only on success

	// Same pooled transport as HTTPClient but without the overall deadline:
	// packfiles stream for as long as they take.
	GitClient *http.Client

	// Webhook receiver state (issue #11)
	GitHubWebhookSecret string
	GiteeWebhookSecret  string
	EventsLog           string
	EventsMu            sync.Mutex
	EventsFile          *os.File
	Events              []map[string]interface{} // ring buffer, newest last
	EventsNextID        int64

	// Write-path sha cache (issue #15) + local rate limiting (issue #16)
	SHA       *shaCache
	Limiters  map[string]*tokenBucket
	BatchTime time.Duration
	BatchCnc  int

	// Runtime metrics (issue #18)
	Metrics *metricsReg

	// Optional proxy for GitHub upstream calls only (Gitee stays direct).
	githubProxyURL *url.URL

	// Capability-URL grants for /pub (unguessable keys, no client token).
	PubKeys *pubKeyStore
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func loadConfig() (*config, error) {
	maxMB := defaultMaxMB
	if v := os.Getenv("MAX_BODY_MB"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &maxMB); err != nil || n != 1 || maxMB <= 0 {
			return nil, fmt.Errorf("invalid MAX_BODY_MB: %q", v)
		}
	}
	timeoutSec := defaultTimeoutSec
	if v := os.Getenv("UPSTREAM_TIMEOUT_SEC"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &timeoutSec); err != nil || n != 1 || timeoutSec <= 0 {
			return nil, fmt.Errorf("invalid UPSTREAM_TIMEOUT_SEC: %q", v)
		}
	}
	// Issue #24: the international link to GitHub jitters; a hard 5s TLS
	// handshake cap caused intermittent 502s. Default 12s, env-overridable.
	tlsHandshakeSec := 12
	if v := os.Getenv("TLS_HANDSHAKE_TIMEOUT_SEC"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid TLS_HANDSHAKE_TIMEOUT_SEC: %q", v)
		}
		tlsHandshakeSec = n
	}

	af, err := os.OpenFile(envOr("AUDIT_LOG", defaultAudit), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}

	// Optional upstream proxy for GitHub only (2026-12-05 round 3: the
	// server's direct international link to GitHub measured 27KB/s while the
	// local sing-box proxy delivered 929KB/s — 35x). Gitee stays direct: it
	// is domestic and the proxy adds nothing. Parsed BEFORE the config
	// literal so the transport closure can capture it.
	var githubProxy *url.URL
	if ghProxy := strings.TrimSpace(os.Getenv("UPSTREAM_GITHUB_PROXY")); ghProxy != "" {
		if u, err := url.Parse(ghProxy); err == nil {
			githubProxy = u
		}
	}
	// Keep the field in sync for /about's runtime status (the transport
	// closure captures the local variable; this is display-only).

	c := &config{
		GitHubToken: strings.TrimSpace(os.Getenv("GITHUB_TOKEN")),
		GiteeToken:  strings.TrimSpace(os.Getenv("GITEE_TOKEN")),
		GitHubBase:  strings.TrimRight(envOr("GITHUB_API_BASE", defaultGitHubBase), "/"),
		GiteeBase:   strings.TrimRight(envOr("GITEE_API_BASE", defaultGiteeBase), "/"),
		ListenAddr:  envOr("LISTEN_ADDR", defaultListen),
		AuditLog:    envOr("AUDIT_LOG", defaultAudit),
		MaxBody:     int64(maxMB) * 1024 * 1024,
		Timeout:     time.Duration(timeoutSec) * time.Second,
		TokenFile:   strings.TrimSpace(os.Getenv("TOKEN_HASH_FILE")),
		TokenHashes: strings.TrimSpace(os.Getenv("PROXY_TOKEN_HASHES")),
		AuditFile:   af,
		TokenCache:  make(map[string]tokenScope),
		HTTPClient: &http.Client{
			Timeout: time.Duration(timeoutSec) * time.Second,
			// timingRT adds upstream-time accounting (#18) and local rate
			// limiting (#16) on top of the pooled transport (#12).
			// Layer order (outermost first): timingRT -> retryRT -> h1 transport.
			// retryRT gives idempotent GETs one backoff retry on network errors
			// (issue #24); timingRT keeps rate limiting + upstream accounting
			// outside so a retry is seen as part of the same logical call.
			Transport: timingRT{base: defaultRetryRT(&http.Transport{
				Proxy: func(r *http.Request) (*url.URL, error) {
					// Per-request proxy override via context (API param ?proxy=).
					// Default "auto": GitHub through sing-box (measured 35x
					// faster than the direct international link), Gitee direct.
					switch proxyModeFrom(r.Context()) {
					case "direct":
						return nil, nil
					case "on":
						if githubProxy != nil {
							return githubProxy, nil
						}
						return nil, nil
					default: // auto
						if githubProxy != nil && strings.Contains(r.URL.Host, "github") {
							return githubProxy, nil
						}
						return nil, nil
					}
				},
				MaxIdleConns:          200,
				MaxIdleConnsPerHost:   32,
				MaxConnsPerHost:       64,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   time.Duration(tlsHandshakeSec) * time.Second,
				ResponseHeaderTimeout: 20 * time.Second,
				// HTTP/2 explicitly disabled: a nil TLSNextProto makes net/http
				// auto-enable h2, contradicting the old comment. Setting an
				// empty map really turns it off (issue #24). Live test 2026-12-05:
				// h2 multiplexes concurrent 1MB transfers onto one connection
				// and GitHub flow control stalls them ("timeout awaiting
				// response headers"). HTTP/1.1 pool is correct for fan-out.
				TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
			})},
		},
	}
	c.githubProxyURL = githubProxy
	c.GitHubGitBase = strings.TrimRight(envOr("GITHUB_GIT_BASE", defaultGitHubGitBase), "/")
	c.GiteeGitBase = strings.TrimRight(envOr("GITEE_GIT_BASE", defaultGiteeGitBase), "/")
	c.GiteeUsername = strings.TrimSpace(os.Getenv("GITEE_USERNAME"))
	c.GitClient = &http.Client{Transport: c.HTTPClient.Transport}
	c.PubKeys = newPubKeyStore(envOr("PUB_KEYS_FILE", "/opt/agent-proxy/pub_keys.txt"))
	if err := c.reloadTokens(); err != nil {
		return nil, err
	}

	// Webhook secrets: only from env, never logged or returned.
	c.GitHubWebhookSecret = strings.TrimSpace(os.Getenv("GITHUB_WEBHOOK_SECRET"))
	c.GiteeWebhookSecret = strings.TrimSpace(os.Getenv("GITEE_WEBHOOK_SECRET"))
	eventsPath := envOr("EVENTS_LOG", "./events.log")
	ef, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open events log: %w", err)
	}
	c.EventsLog = eventsPath
	c.EventsFile = ef
	c.loadEventsFile()

	c.SHA = newSHACache(2000, 5*time.Minute)
	c.Limiters = buildLimiters()
	loadConfigLimiters = c.Limiters
	c.BatchTime = 15 * time.Second
	c.BatchCnc = 8
	if v := os.Getenv("BATCH_CONCURRENCY"); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 && n <= 32 {
			c.BatchCnc = n
		}
	}
	c.Metrics = newMetricsReg()

	return c, nil
}

// loadEventsFile replays the append-only events log so the in-memory cursor
// survives restarts. Personal scale: keep the newest 2000.
func (c *config) loadEventsFile() {
	data, err := os.ReadFile(c.EventsLog)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev map[string]interface{}
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		c.Events = append(c.Events, ev)
		if n, ok := ev["id"].(float64); ok && int64(n) >= c.EventsNextID {
			c.EventsNextID = int64(n) + 1
		}
	}
	if len(c.Events) > 2000 {
		c.Events = c.Events[len(c.Events)-2000:]
	}
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

func (c *config) reloadTokens() error {
	// Token file line format: "<sha256-hex>" or "<sha256-hex>:ro" or "<sha256-hex>:rw".
	// Bare hash (legacy) defaults to rw.
	parse := func(line string) (string, tokenScope, bool) {
		h := strings.ToLower(strings.TrimSpace(line))
		if h == "" || strings.HasPrefix(h, "#") {
			return "", "", false
		}
		scope := scopeRW
		if i := strings.LastIndex(h, ":"); i == 64 {
			suffix := strings.ToLower(strings.TrimSpace(h[i+1:]))
			if suffix != "ro" && suffix != "rw" {
				return "", "", false
			}
			scope = tokenScope(suffix)
			h = h[:i]
		}
		if len(h) != 64 {
			return "", "", false
		}
		return h, scope, true
	}
	set := make(map[string]tokenScope)
	if c.TokenFile != "" {
		data, err := os.ReadFile(c.TokenFile)
		if err != nil {
			return fmt.Errorf("read TOKEN_HASH_FILE: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			h, scope, ok := parse(line)
			if ok {
				set[h] = scope
			} else if strings.TrimSpace(line) != "" {
				return fmt.Errorf("invalid token hash line: %q", line)
			}
		}
	} else if c.TokenHashes != "" {
		for _, line := range strings.Split(c.TokenHashes, ",") {
			h, scope, ok := parse(line)
			if !ok {
				return fmt.Errorf("invalid token hash: %q", line)
			}
			set[h] = scope
		}
	}
	if len(set) == 0 {
		return errors.New("no token hashes configured")
	}
	c.TokenCacheMu.Lock()
	c.TokenCache = set
	c.TokenCacheMu.Unlock()
	return nil
}

func (c *config) tokenScopeOf(token string) (tokenScope, bool) {
	h := hashToken(token)
	c.TokenCacheMu.RLock()
	scope, ok := c.TokenCache[h]
	c.TokenCacheMu.RUnlock()
	if !ok {
		return "", false
	}
	return scope, true
}

func (c *config) audit(rid, fp, platform, method, reqPath string, status int, note string) {
	rec := map[string]interface{}{
		"ts":       time.Now().UTC().Format(time.RFC3339),
		"rid":      rid,
		"token_fp": fp,
		"platform": platform,
		"method":   method,
		"path":     reqPath,
		"status":   status,
	}
	if note != "" {
		rec["note"] = note
	}
	b, _ := json.Marshal(rec)
	if c.AuditFile == nil {
		return
	}
	c.AuditMu.Lock()
	_, _ = c.AuditFile.Write(append(b, '\n'))
	c.AuditMu.Unlock()
}
