// config.go — environment and the admin token bootstrap (issue #59).
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultListen    = "127.0.0.1:8080"
	defaultOpsListen = "127.0.0.1:8081"
	defaultData      = "./data"
	defaultMaxMB     = 10
)

type config struct {
	ListenAddr     string
	OpsListenAddr  string // dangerous endpoints (/ops, /admin, /ui); loopback only
	DataDir        string
	RegistryFile   string
	AdminTokenFile string
	AuditFile      string
	StateDir       string
	MachinesFile   string
	MachineRoles   string
	SSHKeyPath     string
	SSHPath        string // ssh binary; empty = "ssh" on PATH (tests inject a fake)
	MaxBody        int64
	TrustXFF       bool // believe X-Forwarded-For (only when nginx sets it)
	UIAllowHTTP    bool // serve the operator console over clear text (see handlers_console.go)

	// ---- Layer 1 (ported from the previous binary) ----
	GitHubToken string
	GiteeToken  string
	GitHubBase  string
	GiteeBase   string

	GitHubGitBase string
	GiteeGitBase  string
	GiteeUsername string

	giteeUserMu     sync.Mutex
	giteeUser       string
	giteeUserErr    error
	giteeUserFailed time.Time
	GiteeUserRetry  time.Duration

	ProtectedBranches []string

	HTTPClient *http.Client
	GitClient  *http.Client

	Timeout time.Duration

	SHA       *shaCache
	BatchTime time.Duration
	BatchCnc  int

	githubProxyURL *url.URL

	AlertFormat       string
	AlertAuthFailures int
	AlertAuthWindow   time.Duration

	alertClient  *http.Client
	alertMu      sync.Mutex
	lastAlert    map[string]time.Time
	authFailMu   sync.Mutex
	authFailures []time.Time
	authAlerted  time.Time

	relayMu     sync.Mutex
	relayActive map[string]int

	// Rejected-credential throttle and alerting (issue #60 §6).
	AuthFailMax    int
	AuthFailWindow time.Duration
	AlertURL       string
	AlertCooldown  time.Duration

	// AUTH_ROOT_MINT_ONLY: when set, a root ticket may only mint sessions,
	// rotate its own root, and call /admin/*. Empty = off (current behavior).
	// "1"/"true"/"yes" applies globally; otherwise a comma list of APP names
	// is a per-APP canary. Default off; production leaves it unset.
	RootMintOnlyGlobal bool
	RootMintOnlyApps   map[string]bool
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s: %q", key, v)
	}
	return n, nil
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	}
	return fallback
}

func loadConfig() (*config, error) {
	dataDir := envOr("DATA_DIR", defaultData)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create DATA_DIR: %w", err)
	}
	maxMB := defaultMaxMB
	if v := os.Getenv("MAX_BODY_MB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid MAX_BODY_MB: %q", v)
		}
		maxMB = n
	}
	authMax, err := envInt("AUTH_FAIL_MAX", 10)
	if err != nil {
		return nil, err
	}
	authWindow, err := envInt("AUTH_FAIL_WINDOW_SEC", 60)
	if err != nil {
		return nil, err
	}
	alertCooldown, err := envInt("ALERT_COOLDOWN_SEC", 300)
	if err != nil {
		return nil, err
	}

	c := &config{
		ListenAddr:     envOr("LISTEN_ADDR", defaultListen),
		OpsListenAddr:  envOr("OPS_LISTEN_ADDR", defaultOpsListen),
		TrustXFF:       envBool("TRUST_XFF", false),
		UIAllowHTTP:    envBool("UI_ALLOW_HTTP", false),
		DataDir:        dataDir,
		RegistryFile:   envOr("REGISTRY_FILE", filepath.Join(dataDir, "apps.registry")),
		AdminTokenFile: envOr("ADMIN_TOKEN_FILE", filepath.Join(dataDir, "admin.token")),
		AuditFile:      envOr("AUDIT_LOG", filepath.Join(dataDir, "audit.log")),
		StateDir:       envOr("STATE_DIR", filepath.Join(dataDir, "state")),
		MachinesFile:   envOr("MACHINES_FILE", filepath.Join(dataDir, "machines")),
		MachineRoles:   envOr("MACHINE_ROLES_FILE", filepath.Join(dataDir, "machine-roles")),
		SSHKeyPath:     envOr("OPS_KEY_FILE", "./ops_key"),
		SSHPath:        os.Getenv("OPS_SSH_PATH"),
		MaxBody:        int64(maxMB) * 1024 * 1024,

		AuthFailMax:      authMax,
		AuthFailWindow:   time.Duration(authWindow) * time.Second,
		AlertURL:         strings.TrimSpace(os.Getenv("ALERT_WEBHOOK_URL")),
		AlertCooldown:    time.Duration(alertCooldown) * time.Second,
		RootMintOnlyApps: map[string]bool{},
	}
	c.parseRootMintOnly()
	if err := c.layer1Init(); err != nil {
		return nil, err
	}
	return c, nil
}

// parseRootMintOnly reads AUTH_ROOT_MINT_ONLY: "" off; "1"/"true"/"yes" global;
// otherwise a comma-separated list of APP names treated as a canary list.
func (c *config) parseRootMintOnly() {
	v := strings.TrimSpace(os.Getenv("AUTH_ROOT_MINT_ONLY"))
	if v == "" {
		return
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes":
		c.RootMintOnlyGlobal = true
		return
	}
	for _, app := range strings.Split(v, ",") {
		if app = strings.TrimSpace(app); app != "" {
			c.RootMintOnlyApps[app] = true
		}
	}
}

// bootstrapAdmin returns the admin token's hash, and — only when it had to
// mint one — the plaintext, which is shown exactly once. Losing it is
// recoverable: delete the file and restart, and a new one is generated.
func bootstrapAdmin(path string) (hash, plaintext string, err error) {
	data, err := os.ReadFile(path)
	if err == nil {
		h := strings.ToLower(strings.TrimSpace(string(data)))
		if len(h) != 64 || !isHex(h) {
			return "", "", fmt.Errorf("%s does not hold a 64-hex token hash; delete it to mint a new admin token", path)
		}
		return h, "", nil
	}
	if !os.IsNotExist(err) {
		return "", "", fmt.Errorf("read admin token file: %w", err)
	}
	tok, err := newToken()
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(path, []byte(hashToken(tok)+"\n"), 0o600); err != nil {
		return "", "", fmt.Errorf("write admin token file: %w", err)
	}
	return hashToken(tok), tok, nil
}

// layer1Init builds everything the ported layer-1 handlers need: upstream
// transports (pooled h1 with per-request proxy modes), git client, protected
// branches, the write-path sha cache and the alert plumbing. Logic is
// ported verbatim from the previous binary's loadConfig.
func (c *config) layer1Init() error {
	c.GitHubToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	c.GiteeToken = strings.TrimSpace(os.Getenv("GITEE_TOKEN"))
	c.GitHubBase = strings.TrimRight(envOr("GITHUB_API_BASE", "https://api.github.com"), "/")
	c.GiteeBase = strings.TrimRight(envOr("GITEE_API_BASE", "https://gitee.com/api/v5"), "/")
	c.GitHubGitBase = strings.TrimRight(envOr("GITHUB_GIT_BASE", "https://github.com"), "/")
	c.GiteeGitBase = strings.TrimRight(envOr("GITEE_GIT_BASE", "https://gitee.com"), "/")
	c.GiteeUsername = strings.TrimSpace(os.Getenv("GITEE_USERNAME"))
	c.GiteeUserRetry = 30 * time.Second
	c.ProtectedBranches = protectBranches()

	timeoutSec := 30
	if v := os.Getenv("UPSTREAM_TIMEOUT_SEC"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid UPSTREAM_TIMEOUT_SEC: %q", v)
		}
		timeoutSec = n
	}
	tlsHandshakeSec := 12
	if v := os.Getenv("TLS_HANDSHAKE_TIMEOUT_SEC"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid TLS_HANDSHAKE_TIMEOUT_SEC: %q", v)
		}
		tlsHandshakeSec = n
	}
	var githubProxy *url.URL
	if ghProxy := strings.TrimSpace(os.Getenv("UPSTREAM_GITHUB_PROXY")); ghProxy != "" {
		if u, err := url.Parse(ghProxy); err == nil {
			githubProxy = u
		}
	}
	c.githubProxyURL = githubProxy

	pooled := &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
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
		// HTTP/2 explicitly off (issue #24): h2 multiplexing stalls 1MB
		// transfers behind GitHub flow control.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	restTransport := defaultRetryRT(pooled)
	// A large clone can spend a long time computing the pack before the
	// first byte; the header timeout must not cut it off. Wrap AFTER the tweak.
	gitRaw := pooled.Clone()
	gitRaw.ResponseHeaderTimeout = 120 * time.Second
	gitTransport := defaultRetryRT(gitRaw)

	c.Timeout = time.Duration(timeoutSec) * time.Second
	c.HTTPClient = &http.Client{Timeout: c.Timeout, Transport: restTransport}
	// Redirects are handed to the client, never followed: the client has no
	// credential for another host, and a 301 on a POST would drop its body.
	c.GitClient = &http.Client{
		Transport:     gitTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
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

	c.AlertFormat = strings.ToLower(envOr("ALERT_WEBHOOK_FORMAT", "json"))
	if c.AlertCooldown == 0 {
		c.AlertCooldown = 60 * time.Second
	}
	c.AlertAuthFailures = 20
	c.AlertAuthWindow = 600 * time.Second
	if c.AlertURL != "" {
		c.alertClient = &http.Client{Timeout: 10 * time.Second}
	}
	c.lastAlert = map[string]time.Time{}
	c.relayActive = map[string]int{}
	return nil
}
