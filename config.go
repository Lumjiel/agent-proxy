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
	defaultListen        = "127.0.0.1:8080"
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
	// ops-scoped tokens may be bound to a single host alias. Keyed by the
	// same sha256 as TokenCache; only populated for ":ops:<host>" entries.
	OpsTokenHost map[string]string
	HTTPClient   *http.Client

	// Collaboration protocol (issue #30): which app is behind each token.
	SourceFile string
	sources    *sourcesLookup

	// Sessions (issue #53): the HMAC key that signs a session id, and how long
	// one stays valid. No secret means no sessions — see loadConfig.
	SessionSecret string
	SessionTTL    time.Duration

	// Per-app state (issue #53, P2): where the values live on disk, and the
	// lazily built store. Built on first /state call so a config assembled by
	// hand in a test needs no extra wiring.
	StateDir string
	state    *stateStore
	stateMu  sync.Mutex

	// Server ops (issue #31): ops-scoped tokens may be bound to one host.
	OpsHostsFile string
	opsHosts     map[string]opsHost // alias -> target
	opsHostsMu   sync.RWMutex
	// OpsTokensFile maps alias -> ops token plaintext so /about can hand a
	// holder of one ops token the credentials for the other hosts
	// (zero-config onboarding). Deliberate exception to "no plaintext on
	// disk": 0600 next to ops_key, served only to ops-scope callers.
	OpsTokensFile string
	opsTokens     map[string]string
	opsTokensMu   sync.RWMutex
	OpsKeyPath    string // SSH private key, used by /ops
	OpsSSHPath    string // ssh binary; empty = "ssh" on PATH (tests inject a fake)

	// Branches agents may not push to through the relay, whatever the
	// platform would say. Default ["main"]; "off" disables.
	ProtectedBranches []string

	// Git smart-HTTP relay: this server acts as the agent's git remote.
	GitHubGitBase string
	GiteeGitBase  string
	GiteeUsername string // optional override of the account lookup

	giteeUserMu     sync.Mutex
	giteeUser       string // resolved lazily, kept until the platform refuses it
	giteeUserErr    error  // the last failed lookup, held for GiteeUserRetry
	giteeUserFailed time.Time
	GiteeUserRetry  time.Duration // how long a failed lookup is not retried

	// Same pooled transport as HTTPClient but without the overall deadline:
	// packfiles stream for as long as they take.
	GitClient *http.Client

	// Alerts (optional): pushes, rejected-token bursts and a refused upstream
	// credential are posted to AlertURL. Off while AlertURL is empty.
	AlertURL          string
	AlertFormat       string // json (default) | feishu | wecom | dingtalk
	AlertCooldown     time.Duration
	AlertAuthFailures int
	AlertAuthWindow   time.Duration

	alertClient  *http.Client
	alertMu      sync.Mutex
	lastAlert    map[string]time.Time
	authFailMu   sync.Mutex
	authFailures []time.Time
	authAlerted  time.Time // one auth_failures alert per window

	// Git relays in flight, counted per token fingerprint. A relay holds a
	// platform connection for as long as the client keeps going; without a
	// bound one token could park on the whole pool and starve the others.
	relayMu     sync.Mutex
	relayActive map[string]int

	// Write-path sha cache (issue #15) and the /batch-read window.
	SHA       *shaCache
	BatchTime time.Duration
	BatchCnc  int

	// Optional proxy for GitHub upstream calls only (Gitee stays direct).
	githubProxyURL *url.URL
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

	// Sessions (issue #53) are signed, so they need a key. Refusing to start
	// without one is deliberate: a server that silently ran without sessions
	// would look healthy while every call lost its session attribution.
	sessionSecret := strings.TrimSpace(os.Getenv("SESSION_SECRET"))
	if sessionSecret == "" {
		return nil, errors.New("SESSION_SECRET is not set: sessions (POST /session) need a signing key; set it to a long random string")
	}
	sessionTTL := 24 * time.Hour
	if v := strings.TrimSpace(os.Getenv("SESSION_TTL_HOURS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 24*90 {
			return nil, fmt.Errorf("invalid SESSION_TTL_HOURS: %q", v)
		}
		sessionTTL = time.Duration(n) * time.Hour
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

	pooled := &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
			// Per-request proxy override via context (API param ?proxy=).
			// Default "auto": GitHub through sing-box (measured 35x faster
			// than the direct international link), Gitee direct.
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
		// auto-enable h2, contradicting the old comment. Setting an empty
		// map really turns it off (issue #24). Live test 2026-12-05: h2
		// multiplexes concurrent 1MB transfers onto one connection and
		// GitHub flow control stalls them ("timeout awaiting response
		// headers"). HTTP/1.1 pool is correct for fan-out.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	// Layer order (outermost first): retryRT -> pooled h1 transport. retryRT
	// gives idempotent GETs one backoff retry on network errors (issue #24).
	restTransport := defaultRetryRT(pooled)
	gitTransport := pooled.Clone()
	// A large clone can spend a long time computing the pack before the
	// first byte; the REST header timeout must not cut it off.
	gitTransport.ResponseHeaderTimeout = 120 * time.Second

	c := &config{
		GitHubToken:   strings.TrimSpace(os.Getenv("GITHUB_TOKEN")),
		GiteeToken:    strings.TrimSpace(os.Getenv("GITEE_TOKEN")),
		GitHubBase:    strings.TrimRight(envOr("GITHUB_API_BASE", defaultGitHubBase), "/"),
		GiteeBase:     strings.TrimRight(envOr("GITEE_API_BASE", defaultGiteeBase), "/"),
		ListenAddr:    envOr("LISTEN_ADDR", defaultListen),
		AuditLog:      envOr("AUDIT_LOG", defaultAudit),
		MaxBody:       int64(maxMB) * 1024 * 1024,
		Timeout:       time.Duration(timeoutSec) * time.Second,
		TokenFile:     strings.TrimSpace(os.Getenv("TOKEN_HASH_FILE")),
		TokenHashes:   strings.TrimSpace(os.Getenv("PROXY_TOKEN_HASHES")),
		SourceFile:    envOr("TOKEN_SOURCES_FILE", "./token_sources.txt"),
		SessionSecret: sessionSecret,
		SessionTTL:    sessionTTL,
		StateDir:      envOr("STATE_DIR", "./state"),
		OpsHostsFile:  envOr("OPS_HOSTS_FILE", "./ops_hosts.txt"),
		OpsTokensFile: envOr("OPS_TOKENS_FILE", "./ops_tokens.txt"),
		OpsKeyPath:    envOr("OPS_KEY_FILE", "./ops_key"),
		AuditFile:     af,
		TokenCache:    make(map[string]tokenScope),
		OpsTokenHost:  make(map[string]string),
		HTTPClient:    &http.Client{Timeout: time.Duration(timeoutSec) * time.Second, Transport: restTransport},
	}
	c.sources = newSourcesLookup()
	c.opsHosts = map[string]opsHost{}
	c.opsTokens = map[string]string{}
	c.ProtectedBranches = protectBranches()
	c.githubProxyURL = githubProxy
	c.GitHubGitBase = strings.TrimRight(envOr("GITHUB_GIT_BASE", defaultGitHubGitBase), "/")
	c.GiteeGitBase = strings.TrimRight(envOr("GITEE_GIT_BASE", defaultGiteeGitBase), "/")
	c.GiteeUsername = strings.TrimSpace(os.Getenv("GITEE_USERNAME"))
	c.GiteeUserRetry = 30 * time.Second
	// Redirects are handed to the client, never followed here: the client has
	// no credential for another host, and a 301 on a POST would drop its body.
	c.GitClient = &http.Client{
		Transport:     defaultRetryRT(gitTransport),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if err := c.reloadTokens(); err != nil {
		return nil, err
	}

	c.SHA = newSHACache(2000, 5*time.Minute)
	c.BatchTime = 15 * time.Second
	c.BatchCnc = 8
	if v := os.Getenv("BATCH_CONCURRENCY"); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 && n <= 32 {
			c.BatchCnc = n
		}
	}

	c.AlertURL = strings.TrimSpace(os.Getenv("ALERT_WEBHOOK_URL"))
	c.AlertFormat = strings.ToLower(envOr("ALERT_WEBHOOK_FORMAT", "json"))
	c.AlertCooldown = time.Duration(envNonNegInt("ALERT_COOLDOWN_SEC", 60)) * time.Second
	c.relayActive = map[string]int{}
	c.AlertAuthFailures = envInt("ALERT_AUTH_FAILURES", 20)
	c.AlertAuthWindow = time.Duration(envInt("ALERT_AUTH_WINDOW_SEC", 600)) * time.Second
	c.alertClient = &http.Client{Timeout: 10 * time.Second}
	c.lastAlert = map[string]time.Time{}
	return c, nil
}

// gitRelayPerToken is how many git exchanges one token may have in flight.
// A git client runs one or two at a time; sixteen leaves room for several
// agents sharing a token and still stops one of them from filling the pool.
const gitRelayPerToken = 16

func (c *config) gitRelayEnter(fp string) bool {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	if c.relayActive == nil {
		c.relayActive = map[string]int{}
	}
	if c.relayActive[fp] >= gitRelayPerToken {
		return false
	}
	c.relayActive[fp]++
	return true
}

func (c *config) gitRelayLeave(fp string) {
	c.relayMu.Lock()
	c.relayActive[fp]--
	if c.relayActive[fp] <= 0 {
		delete(c.relayActive, fp)
	}
	c.relayMu.Unlock()
}

// envInt reads a positive integer setting and falls back to def.
func envInt(key string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key))); err == nil && n > 0 {
		return n
	}
	return def
}

// envNonNegInt is envInt for settings where zero is a deliberate choice
// ("no cooldown"), not a missing value.
func envNonNegInt(key string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key))); err == nil && n >= 0 {
		return n
	}
	return def
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

func (c *config) reloadTokens() error {
	// Token file line format:
	//   "<sha256-hex>"                  (rw, legacy)
	//   "<sha256-hex>:ro" | ":rw"
	//   "<sha256-hex>:ops"              (server ops, any configured host)
	//   "<sha256-hex>:ops:<host-alias>" (server ops, bound to one host)
	// A rejected line is never echoed: an operator who pasted a real
	// token instead of its hash must not have it copied into the log.
	parse := func(line string) (hash string, scope tokenScope, host string, ok bool) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return "", "", "", false
		}
		// Aliases are lowercase by contract; reject uppercase before folding
		// the line, otherwise "Bad_Host" would silently become "bad_host".
		if trimmed != strings.ToLower(trimmed) {
			return "", "", "", false
		}
		h := strings.ToLower(trimmed)
		scope = scopeRW
		// Split at the FIRST colon: a bound ops token has two
		// ("<hash>:ops:<host>"), so LastIndex would land at position 68.
		if i := strings.IndexByte(h, ':'); i == 64 {
			suffix := strings.TrimSpace(h[i+1:])
			h = h[:64]
			switch {
			case suffix == "ro" || suffix == "rw":
				scope = tokenScope(suffix)
			case suffix == "ops":
				scope = scopeOPS
			case strings.HasPrefix(suffix, "ops:"):
				scope = scopeOPS
				host = strings.TrimSpace(strings.TrimPrefix(suffix, "ops:"))
				if !opsAliasRe.MatchString(host) {
					return "", "", "", false
				}
			default:
				return "", "", "", false
			}
		}
		if len(h) != 64 || !isHashHex(h) {
			return "", "", "", false
		}
		return h, scope, host, true
	}
	set := make(map[string]tokenScope)
	opsHosts := map[string]string{}
	if c.TokenFile != "" {
		data, err := os.ReadFile(c.TokenFile)
		if err != nil {
			return fmt.Errorf("read TOKEN_HASH_FILE: %w", err)
		}
		// A rejected line is never echoed: an operator who pasted a real
		// token instead of its hash must not have it copied into the log.
		for i, line := range strings.Split(string(data), "\n") {
			h, scope, host, ok := parse(line)
			if ok {
				set[h] = scope
				if host != "" {
					opsHosts[h] = host
				}
			} else if strings.TrimSpace(line) != "" {
				return fmt.Errorf("TOKEN_HASH_FILE line %d is not a token hash (64 hex characters, optionally followed by :ro, :rw, :ops or :ops:<host>)", i+1)
			}
		}
	} else if c.TokenHashes != "" {
		for i, line := range strings.Split(c.TokenHashes, ",") {
			h, scope, host, ok := parse(line)
			if !ok {
				return fmt.Errorf("PROXY_TOKEN_HASHES entry %d is not a token hash (64 hex characters, optionally followed by :ro, :rw, :ops or :ops:<host>)", i+1)
			}
			set[h] = scope
			if host != "" {
				opsHosts[h] = host
			}
		}
	}
	if len(set) == 0 {
		return errors.New("no token hashes configured")
	}
	c.TokenCacheMu.Lock()
	c.TokenCache = set
	c.OpsTokenHost = opsHosts
	c.TokenCacheMu.Unlock()
	// One SIGHUP refreshes tokens, their source registry and the ops host table.
	if err := c.reloadSources(); err != nil {
		return err
	}
	if err := c.reloadOpsHosts(); err != nil {
		return err
	}
	if err := c.reloadOpsTokens(); err != nil {
		return err
	}
	return nil
}

// reloadOpsTokens reads OPS_TOKENS_FILE: "alias token" per line.
func (c *config) reloadOpsTokens() error {
	if c.OpsTokensFile == "" {
		return nil
	}
	data, err := os.ReadFile(c.OpsTokensFile)
	if os.IsNotExist(err) {
		c.opsTokensMu.Lock()
		c.opsTokens = map[string]string{}
		c.opsTokensMu.Unlock()
		return nil
	}
	if err != nil {
		return fmt.Errorf("read OPS_TOKENS_FILE: %w", err)
	}
	set := map[string]string{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || !opsAliasRe.MatchString(f[0]) || len(f[1]) < 24 {
			return fmt.Errorf("OPS_TOKENS_FILE line %d: want 'alias token'", i+1)
		}
		set[f[0]] = f[1]
	}
	c.opsTokensMu.Lock()
	c.opsTokens = set
	c.opsTokensMu.Unlock()
	return nil
}

// opsTokensFor returns the alias->token map for /about. Callers must have
// verified ops scope themselves.
func (c *config) opsTokensFor() map[string]string {
	c.opsTokensMu.RLock()
	defer c.opsTokensMu.RUnlock()
	out := make(map[string]string, len(c.opsTokens))
	for k, v := range c.opsTokens {
		out[k] = v
	}
	return out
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
	if c.AuditFile == nil {
		return
	}
	rec := map[string]interface{}{
		"ts":       time.Now().UTC().Format(time.RFC3339),
		"rid":      rid,
		"token_fp": fp,
		"source":   c.sourceField(fp),
		"platform": platform,
		"method":   method,
		"path":     reqPath,
		"status":   status,
	}
	if note != "" {
		rec["note"] = note
	}
	b, _ := json.Marshal(rec)
	c.AuditMu.Lock()
	_, _ = c.AuditFile.Write(append(b, '\n'))
	c.AuditMu.Unlock()
}
