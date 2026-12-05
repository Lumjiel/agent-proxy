// agent-proxy: credential broker for AI agents.
// The agent never sees the real GitHub/Gitee token. It sends a short server
// token; this service validates it, injects the real token, and forwards.
//
// Build:  go build -o agent-proxy main.go
// Run:    ./agent-proxy
//
// Environment variables:
//   TOKEN_HASH_FILE  path to a file with one SHA-256 hash per line (recommended;
//                    edit the file to revoke a token instantly, no restart)
//   PROXY_TOKEN_HASHES  comma-separated SHA-256 hashes (fallback if no file)
//   GITHUB_TOKEN     real GitHub PAT (never sent to the agent)
//   GITEE_TOKEN      real Gitee access token (never sent to the agent)
//   GITHUB_API_BASE  default https://api.github.com
//   GITEE_API_BASE   default https://gitee.com/api/v5
//   LISTEN_ADDR      default :8080
//   AUDIT_LOG        default ./audit.log
//   MAX_BODY_MB      default 10
//   UPSTREAM_TIMEOUT_SEC  default 30
//
// Generate a token hash:  echo -n "your-token" | sha256sum
// (Windows PowerShell:    [System.BitConverter]::ToString(
//     [System.Security.Cryptography.SHA256]::HashData(
//       [Text.Encoding]::UTF8.GetBytes("your-token"))).Replace("-","").ToLower())

package main

import (
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultGitHubBase = "https://api.github.com"
	defaultGiteeBase  = "https://gitee.com/api/v5"
	defaultListen     = ":8080"
	defaultAudit      = "./audit.log"
	defaultMaxMB      = 10
	defaultTimeoutSec = 30
)

type tokenScope string

const (
	scopeRO tokenScope = "ro" // read-only: /read /manifest /changes /search, GET /proxy
	scopeRW tokenScope = "rw" // read-write: everything
)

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

	af, err := os.OpenFile(envOr("AUDIT_LOG", defaultAudit), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}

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
			Transport: timingRT{base: &http.Transport{
				MaxIdleConns:          200,
				MaxIdleConnsPerHost:   32,
				MaxConnsPerHost:       64,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   5 * time.Second,
				ResponseHeaderTimeout: 20 * time.Second,
			}},
		},
	}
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
	c.AuditMu.Lock()
	_, _ = c.AuditFile.Write(append(b, '\n'))
	c.AuditMu.Unlock()
}

func newRequestID() string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
	return hex.EncodeToString(sum[:])[:12]
}

// apiVersionHeader stamps every response with the API version (issue #19).
// Compatibility policy: additive only — never rename/remove fields, new
// endpoints get new paths, new params must be optional.
func apiVersionHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Agent-Proxy-Api", "1")
		next.ServeHTTP(w, r)
	})
}

func fingerprint(token string) string {
	h := hashToken(token)
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

type server struct {
	cfg *config
}

func (s *server) authenticate(r *http.Request) (string, tokenScope, bool) {
	token := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
		token = strings.TrimSpace(h[7:])
	}
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if token == "" {
		return "", "", false
	}
	scope, ok := s.cfg.tokenScopeOf(token)
	if !ok {
		return fingerprint(token), "", false
	}
	return fingerprint(token), scope, true
}

// handleRead fetches a single file from GitHub/Gitee and returns its content
// as plain text. LLMs are unreliable at decoding base64, so the proxy decodes
// the Contents API payload server-side. All parameters are query-string based
// so that clients limited to simple GET requests can use it.
//
//	GET /read?token=..&platform=gitee&owner=o&repo=r&path=p&branch=main
func (s *server) handleRead(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	q := r.URL.Query()
	platform := q.Get("platform")
	if platform == "" {
		platform = "gitee"
	}
	markPlatform(r.Context(), platform)
	owner := q.Get("owner")
	repo := q.Get("repo")
	filePath := q.Get("path")
	branch := q.Get("branch")
	if branch == "" {
		branch = "main"
	}
	if owner == "" || repo == "" || filePath == "" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and path are required")
		return
	}
	base, token, err := s.endpoint(platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}

	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(filePath))
	parsed, err := url.Parse(u)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "bad path")
		return
	}
	pq := parsed.Query()
	if platform == "gitee" {
		pq.Set("access_token", token)
	}
	pq.Set("ref", branch)
	parsed.RawQuery = pq.Encode()

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, parsed.String(), nil)
	if err != nil {
		writeErrID(w, rid, http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		s.cfg.audit(rid, fp, platform, "GET", filePath, 502, safe)
		writeErrID(w, rid, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(rid, fp, platform, "GET", filePath, resp.StatusCode, "read")

	if resp.StatusCode == http.StatusNotFound {
		w.Header().Set("X-Request-Id", rid)
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": "file not found", "path": filePath, "request_id": rid,
		})
		return
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		writeErrID(w, rid, resp.StatusCode, fmt.Sprintf("read failed (%d): %s", resp.StatusCode, string(b)))
		return
	}

	// Gitee may answer a missing path with a directory-listing array (HTTP 200)
	// instead of a 404 object. Treat any array response as "file not found".
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "read upstream body failed: "+err.Error())
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		s.cfg.audit(rid, fp, platform, "GET", filePath, http.StatusNotFound, "gitee-array-missing-path")
		w.Header().Set("X-Request-Id", rid)
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": "file not found", "path": filePath, "request_id": rid,
		})
		return
	}

	var info struct {
		SHA      string `json:"sha"`
		Size     int    `json:"size"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if err := json.Unmarshal(trimmed, &info); err != nil {
		writeErrID(w, rid, http.StatusBadGateway, "bad upstream response: "+err.Error())
		return
	}

	plain := ""
	if info.Content != "" && info.Encoding == "base64" {
		clean := strings.NewReplacer("\n", "", "\r", "").Replace(info.Content)
		decoded, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			writeErrID(w, rid, http.StatusBadGateway, "content decode failed: "+err.Error())
			return
		}
		plain = string(decoded)
	} else {
		plain = info.Content
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"path":    filePath,
		"sha":     info.SHA,
		"size":    info.Size,
		"branch":  branch,
		"content": plain,
	})
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeErrID returns a structured error: message + request id, and the id is
// mirrored into the X-Request-Id response header so callers can correlate
// with audit logs without the operator grepping them (issue #6).
func writeErrID(w http.ResponseWriter, rid string, status int, msg string) {
	w.Header().Set("X-Request-Id", rid)
	writeJSON(w, status, map[string]string{"error": msg, "request_id": rid})
}

// writeScopeErr is a 403 that names the token scope so a read-only token can
// self-diagnose instead of guessing between auth vs permission failures.
func writeScopeErr(w http.ResponseWriter, rid string, scope tokenScope, msg string) {
	w.Header().Set("X-Request-Id", rid)
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": msg, "scope": string(scope), "request_id": rid,
	})
}

// wrapUpstreamError keeps the upstream status code but guarantees the body
// carries request_id + a sanitized reason (issue #6). Upstream JSON bodies
// pass through with our fields injected; non-JSON bodies are wrapped.
func wrapUpstreamError(w http.ResponseWriter, rid string, upstreamStatus int, raw []byte) {
	w.Header().Set("X-Request-Id", rid)
	w.Header().Set("Content-Type", "application/json")
	var obj map[string]interface{}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &obj); err == nil && obj != nil {
		obj["upstream_status"] = upstreamStatus
		obj["request_id"] = rid
		w.WriteHeader(upstreamStatus)
		_ = json.NewEncoder(w).Encode(obj)
		return
	}
	w.WriteHeader(upstreamStatus)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error":           "upstream returned an error",
		"upstream_status": upstreamStatus,
		"reason":          string(raw),
		"request_id":      rid,
	})
}

// ParamMap accepts numbers/booleans as well as strings in query params;
// everything is coerced to string. Plain map[string]string would 400 on
// {"page": 1} which trips up agents constantly.
type ParamMap map[string]string

func (p *ParamMap) UnmarshalJSON(b []byte) error {
	raw := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	m := map[string]string{}
	for k, v := range raw {
		s := strings.TrimSpace(string(v))
		if strings.HasPrefix(s, "\"") {
			var str string
			if err := json.Unmarshal(v, &str); err != nil {
				return fmt.Errorf("param %q: %w", k, err)
			}
			m[k] = str
		} else {
			m[k] = s // numbers, booleans: keep literal text
		}
	}
	*p = m
	return nil
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	scopes := map[string]int{"ro": 0, "rw": 0}
	s.cfg.TokenCacheMu.RLock()
	for _, sc := range s.cfg.TokenCache {
		scopes[string(sc)]++
	}
	s.cfg.TokenCacheMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":            "ok",
		"github_configured": s.cfg.GitHubToken != "",
		"gitee_configured":  s.cfg.GiteeToken != "",
		"token_count":       len(s.cfg.TokenCache),
		"token_scopes":      scopes,
		"hooks_ready":       s.cfg.GitHubWebhookSecret != "" || s.cfg.GiteeWebhookSecret != "",
		"time":              time.Now().UTC().Format(time.RFC3339),
	})
}

type proxyRequest struct {
	Platform string      `json:"platform"`
	Method   string      `json:"method"`
	Path     string      `json:"path"`
	Params   ParamMap    `json:"params"`
	Body     interface{} `json:"body"`
}

func (s *server) endpoint(platform string) (string, string, error) {
	switch platform {
	case "github":
		if s.cfg.GitHubToken == "" {
			return "", "", errors.New("github token not configured")
		}
		return s.cfg.GitHubBase, s.cfg.GitHubToken, nil
	case "gitee":
		if s.cfg.GiteeToken == "" {
			return "", "", errors.New("gitee token not configured")
		}
		return s.cfg.GiteeBase, s.cfg.GiteeToken, nil
	default:
		return "", "", errors.New("platform must be 'github' or 'gitee'")
	}
}

// validProxyPath rejects only real path traversal: a segment that EQUALS ".."
// after percent-decoding (issue #7). Git refs like "main...main",
// "release/1.0..1.2" are legitimate and must pass.
func validProxyPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "://") {
		return false
	}
	// Decode percent-escapes so "%2e%2e" cannot smuggle ".." past us.
	if decoded, err := url.PathUnescape(p); err == nil {
		p = decoded
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func escapeAPIPath(p string) string {
	segments := strings.Split(strings.Trim(p, "/"), "/")
	for i, seg := range segments {
		segments[i] = url.PathEscape(seg)
	}
	return strings.Join(segments, "/")
}

// sanitizeUpstreamErr strips URL details from transport errors. For Gitee the
// access_token lives in the query string, so leaking err.Error() verbatim
// could hand the real credential to the agent.
func sanitizeUpstreamErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Sprintf("upstream %s failed: %v", strings.ToLower(ue.Op), ue.Err)
	}
	return "upstream request failed"
}

// giteeIssueRe matches repo-level single-issue paths. Gitee's single-issue
// GET/PATCH/comments AND issue creation live at the OWNER level with repo as
// a query param; GitHub-style paths 404 with "project or enterprise"
// (issue #8). NOTE: Gitee issue numbers are alphanumeric (e.g. IL0PC0),
// not numeric like GitHub's.
var giteeIssueRe = regexp.MustCompile(`^/repos/([^/]+)/([^/]+)/issues(/([^/]+))?(/comments)?$`)

// rewriteGiteeIssuePath maps /repos/{o}/{r}/issues[/{n}][/comments] to the
// owner-level path Gitee actually implements, injecting params.repo={r}.
func rewriteGiteeIssuePath(p string, params ParamMap) (string, ParamMap) {
	m := giteeIssueRe.FindStringSubmatch(p)
	if m == nil {
		return p, params
	}
	np := fmt.Sprintf("/repos/%s/issues", m[1])
	if m[4] != "" {
		np += "/" + m[4]
	}
	if m[5] != "" {
		np += m[5]
	}
	if params == nil {
		params = ParamMap{}
	}
	if _, exists := params["repo"]; !exists {
		params["repo"] = m[2]
	}
	return np, params
}

func (s *server) handleProxy(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, scope, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req proxyRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody))
	if err := dec.Decode(&req); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}

	base, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	markPlatform(r.Context(), req.Platform)
	if req.Platform == "gitee" {
		req.Path, req.Params = rewriteGiteeIssuePath(req.Path, req.Params)
	}
	if !validProxyPath(req.Path) {
		writeErrID(w, rid, http.StatusBadRequest, "path must start with '/' and no segment may equal '..' (git refs like main...main are fine)")
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if scope == scopeRO && method != http.MethodGet {
		s.cfg.audit(rid, fp, req.Platform, method, req.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: GET only on /proxy (use an rw token for writes)")
		return
	}

	u, err := url.Parse(base + req.Path)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "bad path: "+err.Error())
		return
	}
	q := u.Query()
	for k, v := range req.Params {
		q.Set(k, v)
	}
	if req.Platform == "gitee" {
		q.Set("access_token", token)
	}
	u.RawQuery = q.Encode()

	var bodyReader io.Reader
	if req.Body != nil {
		b, err := json.Marshal(req.Body)
		if err != nil {
			writeErrID(w, rid, http.StatusBadRequest, "bad body: "+err.Error())
			return
		}
		bodyReader = bytes.NewReader(b)
	}

	out, err := http.NewRequestWithContext(r.Context(), method, u.String(), bodyReader)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	out.Header.Set("User-Agent", "agent-proxy/1.0")
	if req.Platform == "github" {
		out.Header.Set("Authorization", "Bearer "+token)
		out.Header.Set("Accept", "application/vnd.github+json")
		out.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	if req.Body != nil {
		out.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.cfg.HTTPClient.Do(out)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		s.cfg.audit(rid, fp, req.Platform, method, req.Path, 502, safe)
		writeErrID(w, rid, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(rid, fp, req.Platform, method, req.Path, resp.StatusCode, "")

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	for _, h := range []string{"Link", "X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	if resp.StatusCode >= 400 {
		// Issue #6: upstream errors keep their status code but always carry
		// request_id + sanitized reason, instead of a bare passthrough.
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		wrapUpstreamError(w, rid, resp.StatusCode, raw)
		return
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

type commitRequest struct {
	Platform    string `json:"platform"`
	Owner       string `json:"owner"`
	Repo        string `json:"repo"`
	Path        string `json:"path"`
	Content     string `json:"content"`
	Message     string `json:"message"`
	Branch      string `json:"branch"`
	ExpectedSha string `json:"expected_sha"` // optional optimistic lock
}

func mustJSON(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

func (s *server) getFileSHA(ctx context.Context, platform, owner, repo, filePath, branch, token string) (string, int, error) {
	base, _, _ := s.endpoint(platform)
	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(filePath))
	parsed, err := url.Parse(u)
	if err != nil {
		return "", 0, err
	}
	q := parsed.Query()
	if platform == "gitee" {
		q.Set("access_token", token)
	}
	if branch != "" {
		q.Set("ref", branch)
	}
	parsed.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", 404, nil
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", resp.StatusCode, fmt.Errorf("get sha failed (%d): %s", resp.StatusCode, string(b))
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", resp.StatusCode, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		// Gitee quirk: missing path can come back as a directory array with
		// HTTP 200. Treat it the same as a 404 so /commit creates the file.
		return "", 404, nil
	}
	var info struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(trimmed, &info); err != nil {
		return "", resp.StatusCode, err
	}
	return info.SHA, resp.StatusCode, nil
}

func (s *server) handleCommit(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, scope, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req commitRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody))
	if err := dec.Decode(&req); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "gitee"
	}
	if req.Branch == "" {
		req.Branch = "main"
	}
	if req.Owner == "" || req.Repo == "" || req.Path == "" || req.Content == "" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo, path and content are required")
		return
	}
	if req.Message == "" {
		req.Message = "commit via agent-proxy"
	}
	if scope != scopeRW {
		s.cfg.audit(rid, fp, req.Platform, "POST", req.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: /commit needs an rw token")
		return
	}

	markPlatform(r.Context(), req.Platform)
	status, body := s.doCommit(r.Context(), rid, fp, req)
	s.cfg.audit(rid, fp, req.Platform, "COMMIT", req.Path, status, "")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// lookupSHA resolves a file's sha for write operations using the cache
// (issue #15). A cached "" means file-not-exists (create path). Use
// expectedSHA to bypass the cache entirely and let upstream arbitrate.
func (s *server) lookupSHA(ctx context.Context, platform, owner, repo, filePath, branch, token, expectedSHA string) (string, error) {
	if expectedSHA != "" {
		return expectedSHA, nil
	}
	key := shaKey(platform, owner, repo, branch, filePath)
	if sha, ok := s.cfg.SHA.get(key); ok {
		return sha, nil
	}
	sha, _, err := s.getFileSHA(ctx, platform, owner, repo, filePath, branch, token)
	if err != nil {
		return "", err
	}
	s.cfg.SHA.put(key, sha)
	return sha, nil
}

// cacheNewSHA stores the post-commit blob sha from a Contents API response so
// the next write to this file skips the GET. Best-effort: unparsable bodies
// just leave the cache empty (next write does one GET).
func (s *server) cacheNewSHA(platform, owner, repo, branch, path string, upstreamBody []byte) {
	var info struct {
		Content struct {
			SHA string `json:"sha"`
		} `json:"content"`
	}
	if json.Unmarshal(upstreamBody, &info) == nil && info.Content.SHA != "" {
		s.cfg.SHA.put(shaKey(platform, owner, repo, branch, path), info.Content.SHA)
	}
}

// doCommit runs the create/update flow and returns (httpStatus, responseBody).
// With req.ExpectedSha set it becomes an optimistic lock: if the file's
// current sha differs, it returns 409 with the current sha so the caller can
// re-read and merge instead of blindly overwriting.
func (s *server) doCommit(ctx context.Context, rid, fp string, req commitRequest) (int, []byte) {
	base, token, err := s.endpoint(req.Platform)
	if err != nil {
		return http.StatusBadRequest, mustJSON(map[string]string{"error": err.Error(), "request_id": rid})
	}

	sha, err := s.lookupSHA(ctx, req.Platform, req.Owner, req.Repo, req.Path, req.Branch, token, req.ExpectedSha)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		return http.StatusBadGateway, mustJSON(map[string]string{
			"error": safe, "request_id": rid,
			"hint": "upstream unreachable while reading current sha; retry later",
		})
	}
	cacheKey := shaKey(req.Platform, req.Owner, req.Repo, req.Branch, req.Path)

	encoded := base64.StdEncoding.EncodeToString([]byte(req.Content))
	var method, target string
	payload := map[string]interface{}{}

	switch req.Platform {
	case "github":
		method = http.MethodPut
		target = fmt.Sprintf("%s/repos/%s/%s/contents/%s",
			base, url.PathEscape(req.Owner), url.PathEscape(req.Repo), escapeAPIPath(req.Path))
		payload["message"] = req.Message
		payload["content"] = encoded
		payload["branch"] = req.Branch
		if sha != "" {
			payload["sha"] = sha
		}
	case "gitee":
		payload["access_token"] = token
		payload["message"] = req.Message
		payload["content"] = encoded
		payload["branch"] = req.Branch
		if sha == "" {
			// Gitee creates files via POST .../contents/{path} (path in URL),
			// unlike GitHub's POST .../contents with path in the body.
			method = http.MethodPost
			target = fmt.Sprintf("%s/repos/%s/%s/contents/%s",
				base, url.PathEscape(req.Owner), url.PathEscape(req.Repo), escapeAPIPath(req.Path))
		} else {
			method = http.MethodPut
			target = fmt.Sprintf("%s/repos/%s/%s/contents/%s",
				base, url.PathEscape(req.Owner), url.PathEscape(req.Repo), escapeAPIPath(req.Path))
			payload["sha"] = sha
		}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return http.StatusInternalServerError, mustJSON(map[string]string{"error": err.Error(), "request_id": rid})
	}
	out, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(bodyBytes))
	if err != nil {
		return http.StatusInternalServerError, mustJSON(map[string]string{"error": err.Error(), "request_id": rid})
	}
	out.Header.Set("Content-Type", "application/json")
	out.Header.Set("User-Agent", "agent-proxy/1.0")
	if req.Platform == "github" {
		out.Header.Set("Authorization", "Bearer "+token)
		out.Header.Set("Accept", "application/vnd.github+json")
	}

	resp, err := s.cfg.HTTPClient.Do(out)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		return http.StatusBadGateway, mustJSON(map[string]string{
			"error": safe, "request_id": rid, "hint": "upstream unreachable; retry later",
		})
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody))
	if resp.StatusCode/100 == 2 {
		// Success: refresh the cache with the post-commit blob sha so the
		// next write to this file skips the GET (issue #15).
		s.cacheNewSHA(req.Platform, req.Owner, req.Repo, req.Branch, req.Path, data)
	} else if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusUnprocessableEntity {
		// Stale sha (or a rejected update): drop the cached entry either way.
		s.cfg.SHA.invalidate(cacheKey)
		if resp.StatusCode == http.StatusUnprocessableEntity &&
			strings.Contains(string(data), "sha") {
			return http.StatusConflict, mustJSON(map[string]interface{}{
				"error":           "sha conflict: file changed since you read it",
				"upstream_status": resp.StatusCode,
				"reason":          json.RawMessage(mustJSON(string(data))),
				"request_id":      rid,
				"hint":            "re-read the file, merge your change, retry; do NOT blind-retry with the old sha",
			})
		}
	}
	return resp.StatusCode, data
}

// pathLocks serializes /append calls on the same file path within this
// instance, so read-append-write races cannot drop lines.
var pathLocks sync.Map

func lockPath(p string) func() {
	v, _ := pathLocks.LoadOrStore(p, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (s *server) handleAppend(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, scope, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if scope != scopeRW {
		s.cfg.audit(rid, fp, "-", "POST", r.URL.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: /append needs an rw token")
		return
	}

	var req struct {
		commitRequest
		Text string `json:"text"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody)).Decode(&req); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "github"
	}
	markPlatform(r.Context(), req.Platform)
	if req.Branch == "" {
		req.Branch = "main"
	}
	if req.Owner == "" || req.Repo == "" || req.Path == "" || req.Text == "" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo, path and text are required")
		return
	}
	if req.Message == "" {
		req.Message = "append via agent-proxy"
	}

	_, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}

	unlock := lockPath(fmt.Sprintf("%s|%s|%s|%s|%s", req.Platform, req.Owner, req.Repo, req.Branch, req.Path))
	defer unlock()

	// Read current content in ONE upstream call (fetchFile returns sha +
	// decoded content; the old flow paid two GETs). Missing file = empty
	// string, then the commit inside doCommit creates it.
	content := ""
	sha := ""
	if fsha, _, plain, status, ferr := s.fetchFile(r.Context(), req.Platform, req.Owner, req.Repo, req.Path, req.Branch, token); ferr != nil {
		if status != http.StatusNotFound {
			writeErrID(w, rid, http.StatusBadGateway, ferr.Error())
			return
		}
	} else {
		content, sha = plain, fsha
		s.cfg.SHA.put(shaKey(req.Platform, req.Owner, req.Repo, req.Branch, req.Path), sha)
	}

	newContent := content
	if content != "" && !strings.HasSuffix(content, "\n") {
		// Ensure the previous last line is terminated so two appends can
		// never glue into one line (issue #10).
		newContent += "\n"
	}
	newContent += req.Text

	req2 := commitRequest{
		Platform: req.Platform, Owner: req.Owner, Repo: req.Repo,
		Path: req.Path, Content: newContent, Message: req.Message, Branch: req.Branch,
		ExpectedSha: sha,
	}
	code, body := s.doCommit(r.Context(), rid, fp, req2)
	s.cfg.audit(rid, fp, req.Platform, "APPEND", req.Path, code, "")
	if code/100 == 2 {
		// Structured response (issue #10): the caller gets the write position
		// so it can do safe read-then-append reasoning without refetching.
		var upstream interface{}
		_ = json.Unmarshal(body, &upstream)
		lineStart := 1
		if t := strings.TrimRight(content, "\n"); t != "" {
			lineStart = strings.Count(t, "\n") + 2
		}
		totalLines := strings.Count(strings.TrimRight(newContent, "\n"), "\n") + 1
		appendedLines := strings.Count(strings.TrimRight(req.Text, "\n"), "\n") + 1
		writeJSON(w, code, map[string]interface{}{
			"path":           req.Path,
			"appended_lines": appendedLines,
			"line_start":     lineStart,
			"total_lines":    totalLines,
			"commit":         upstream,
			"request_id":     rid,
		})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

// fetchFile retrieves one file's plain content + metadata from the Contents
// API of either platform. Shared by /read-style flows and /batch-read.
// status is the per-item status to report (200/404/502/...); err is nil on
// success. Gitee quirk handled: missing path may come back as a 200 array.
func (s *server) fetchFile(ctx context.Context, platform, owner, repo, filePath, branch, token string) (sha string, size int, plain string, status int, err error) {
	base, _, _ := s.endpoint(platform)
	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(filePath))
	parsed, perr := url.Parse(u)
	if perr != nil {
		return "", 0, "", http.StatusBadRequest, perr
	}
	q := parsed.Query()
	if platform == "gitee" {
		q.Set("access_token", token)
	}
	if branch != "" {
		q.Set("ref", branch)
	}
	parsed.RawQuery = q.Encode()
	req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if rerr != nil {
		return "", 0, "", http.StatusBadRequest, rerr
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, derr := s.cfg.HTTPClient.Do(req)
	if derr != nil {
		return "", 0, "", http.StatusBadGateway, errors.New(sanitizeUpstreamErr(derr))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody))
	trimmed := bytes.TrimSpace(raw)
	if resp.StatusCode == http.StatusNotFound || (len(trimmed) > 0 && trimmed[0] == '[') {
		return "", 0, "", http.StatusNotFound, errors.New("file not found")
	}
	if resp.StatusCode/100 != 2 {
		return "", 0, "", resp.StatusCode, fmt.Errorf("read failed (%d): %.200s", resp.StatusCode, string(trimmed))
	}
	var info struct {
		SHA      string `json:"sha"`
		Size     int    `json:"size"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if json.Unmarshal(trimmed, &info) != nil {
		return "", 0, "", http.StatusBadGateway, errors.New("bad upstream response")
	}
	plain = info.Content
	if info.Content != "" && info.Encoding == "base64" {
		decoded, derr := base64.StdEncoding.DecodeString(
			strings.NewReplacer("\n", "", "\r", "").Replace(info.Content))
		if derr != nil {
			return info.SHA, info.Size, "", http.StatusBadGateway, derr
		}
		plain = string(decoded)
	}
	return info.SHA, info.Size, plain, http.StatusOK, nil
}

// handleBatchRead fetches many files in one round trip (issue #13): the
// client pays one proxy hop, the proxy fans out to the Contents API with
// bounded concurrency. Read-only endpoint — ro tokens may call it.
func (s *server) handleBatchRead(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		Platform       string   `json:"platform"`
		Owner          string   `json:"owner"`
		Repo           string   `json:"repo"`
		Ref            string   `json:"ref"`
		Paths          []string `json:"paths"`
		IncludeContent bool     `json:"include_content"`
		Strict         bool     `json:"strict"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody)).Decode(&req); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "github"
	}
	markPlatform(r.Context(), req.Platform)
	if req.Ref == "" {
		req.Ref = "main"
	}
	if req.Owner == "" || req.Repo == "" || len(req.Paths) == 0 {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and paths[] are required")
		return
	}
	if len(req.Paths) > 50 {
		writeErrID(w, rid, http.StatusBadRequest, "paths[] capped at 50 per batch")
		return
	}
	_, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}

	start := time.Now()
	sem := make(chan struct{}, s.cfg.BatchCnc)
	batchCtx, cancelBatch := context.WithTimeout(r.Context(), s.cfg.BatchTime)
	defer cancelBatch()
	type itemResult struct {
		Path    string `json:"path"`
		Status  int    `json:"status"`
		SHA     string `json:"sha,omitempty"`
		Size    int    `json:"size,omitempty"`
		Content string `json:"content,omitempty"`
		Error   string `json:"error,omitempty"`
	}
	results := make([]itemResult, len(req.Paths))
	var wg sync.WaitGroup
	for i, p := range req.Paths {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, p string) {
			defer wg.Done()
			defer func() { <-sem }()
			sha, size, plain, status, err := s.fetchFile(batchCtx, req.Platform, req.Owner, req.Repo, p, req.Ref, token)
			res := itemResult{Path: p, Status: status}
			if err != nil {
				res.Error = err.Error()
			} else {
				res.SHA, res.Size = sha, size
				if req.IncludeContent {
					res.Content = plain
				}
			}
			results[i] = res
		}(i, p)
	}
	wg.Wait()

	failed := 0
	for _, res := range results {
		if res.Error != "" {
			failed++
		}
	}
	elapsed := time.Since(start).Milliseconds()
	out := map[string]interface{}{
		"ref":        req.Ref,
		"count":      len(results),
		"failed":     failed,
		"partial":    failed > 0 && failed < len(results),
		"total_ms":   elapsed,
		"results":    results,
		"request_id": rid,
	}
	if batchCtx.Err() == context.DeadlineExceeded {
		out["timeout"] = true
		out["hint"] = "batch window elapsed: completed items above are real, failed items may be retried"
	}
	status := http.StatusOK
	if req.Strict && failed > 0 {
		status = http.StatusFailedDependency // 424: all-or-nothing contract violated
	}
	s.cfg.audit(rid, fp, req.Platform, "POST", "/batch-read", status, fmt.Sprintf("paths=%d failed=%d %dms", len(results), failed, elapsed))
	writeJSON(w, status, out)
}

// apiJSON is the shared upstream JSON call for composite endpoints
// (/batch-commit's multi-step flows): auth header/query handled per platform.
func (s *server) apiJSON(ctx context.Context, platform, method, apiPath string, q url.Values, payload interface{}, token string) (int, []byte, error) {
	base, _, _ := s.endpoint(platform)
	parsed, err := url.Parse(base + apiPath)
	if err != nil {
		return 0, nil, err
	}
	if q == nil {
		q = url.Values{}
	}
	if platform == "gitee" {
		q.Set("access_token", token)
	}
	parsed.RawQuery = q.Encode()
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, parsed.String(), bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if platform == "github" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, errors.New(sanitizeUpstreamErr(err))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody))
	return resp.StatusCode, data, nil
}

// handleBatchCommit writes many files in one logical operation (issue #14).
// GitHub uses the Git Data API: one atomic commit — N concurrent blob
// creations, one tree, one commit, one ref update (force:false, so a racing
// writer makes the WHOLE batch conflict with 409, never overwrite).
// Gitee has no equivalent API; it degrades to concurrent per-file writes with
// atomic:false and committed/failed lists.
func (s *server) handleBatchCommit(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, scope, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if scope != scopeRW {
		s.cfg.audit(rid, fp, "-", "POST", r.URL.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: /batch-commit needs an rw token")
		return
	}
	var req batchCommitRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody)).Decode(&req); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "github"
	}
	if req.Branch == "" {
		req.Branch = "main"
	}
	if req.Message == "" {
		req.Message = "batch commit via agent-proxy"
	}
	if req.Owner == "" || req.Repo == "" || len(req.Files) == 0 {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and files[] are required")
		return
	}
	if len(req.Files) > 20 {
		writeErrID(w, rid, http.StatusBadRequest, "files[] capped at 20 per batch")
		return
	}
	_, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	markPlatform(r.Context(), req.Platform)

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.BatchTime)
	defer cancel()
	start := time.Now()

	var status int
	var out map[string]interface{}
	if req.Platform == "github" {
		status, out = s.batchCommitGitHub(ctx, rid, req, token)
	} else {
		status, out = s.batchCommitGitee(ctx, rid, req, token)
	}
	out["platform"] = req.Platform
	out["branch"] = req.Branch
	out["total_ms"] = time.Since(start).Milliseconds()
	out["request_id"] = rid
	if ctx.Err() == context.DeadlineExceeded {
		out["timeout"] = true
		out["hint"] = "batch window elapsed; completed items above are real, failed items may be retried"
	}
	s.cfg.audit(rid, fp, req.Platform, "POST", "/batch-commit", status, fmt.Sprintf("files=%d %dms", len(req.Files), time.Since(start).Milliseconds()))
	writeJSON(w, status, out)
}

func (s *server) batchCommitGitHub(ctx context.Context, rid string, req batchCommitRequest, token string) (int, map[string]interface{}) {
	fails := func(status int, msg string, detail string) (int, map[string]interface{}) {
		m := map[string]interface{}{"error": msg, "request_id": rid, "atomic": true}
		if detail != "" {
			m["reason"] = detail
		}
		return status, m
	}

	// 1. branch → head commit sha + base tree sha in ONE call
	st, data, err := s.apiJSON(ctx, "github", http.MethodGet,
		"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/branches/"+url.PathEscape(req.Branch),
		nil, nil, token)
	if err != nil {
		return fails(http.StatusBadGateway, "upstream error reading branch", err.Error())
	}
	if st != http.StatusOK {
		return fails(st, "branch not readable", string(data))
	}
	var ref struct {
		Commit struct {
			Sha    string `json:"sha"`
			Commit struct {
				Tree struct {
					Sha string `json:"sha"`
				} `json:"tree"`
			} `json:"commit"`
		} `json:"commit"`
	}
	json.Unmarshal(data, &ref)
	baseTreeSha := ref.Commit.Commit.Tree.Sha
	headSha := ref.Commit.Sha

	// 3. concurrent blob creation
	type blobOut struct {
		sha  string
		errS string
	}
	blobs := make([]blobOut, len(req.Files))
	sem := make(chan struct{}, s.cfg.BatchCnc)
	var wg sync.WaitGroup
	for i, f := range req.Files {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, path, content string) {
			defer wg.Done()
			defer func() { <-sem }()
			st, data, err := s.apiJSON(ctx, "github", http.MethodPost,
				"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/git/blobs",
				nil, map[string]string{"content": base64.StdEncoding.EncodeToString([]byte(content)), "encoding": "base64"}, token)
			var out struct {
				Sha  string `json:"sha"`
				ErrS string `json:"-"`
			}
			_ = json.Unmarshal(data, &out)
			if err != nil {
				blobs[i] = blobOut{errS: err.Error()}
			} else if st/100 != 2 {
				blobs[i] = blobOut{errS: fmt.Sprintf("blob %s -> %d %.120s", path, st, string(data))}
			} else {
				blobs[i] = blobOut{sha: out.Sha}
			}
		}(i, f.Path, f.Content)
	}
	wg.Wait()
	entries := make([]map[string]interface{}, 0, len(req.Files))
	for i, b := range blobs {
		if b.errS != "" {
			return fails(http.StatusBadGateway, "blob creation failed for "+req.Files[i].Path, b.errS)
		}
		s.cfg.SHA.put(shaKey("github", req.Owner, req.Repo, req.Branch, req.Files[i].Path), b.sha)
		entries = append(entries, map[string]interface{}{"path": req.Files[i].Path, "sha": b.sha, "status": 201})
	}

	// 4. tree
	treeArr := make([]map[string]string, 0, len(req.Files))
	for i, f := range req.Files {
		treeArr = append(treeArr, map[string]string{
			"path": f.Path, "mode": "100644", "type": "blob", "sha": blobs[i].sha,
		})
	}
	st, data, err = s.apiJSON(ctx, "github", http.MethodPost,
		"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/git/trees",
		nil, map[string]interface{}{"base_tree": baseTreeSha, "tree": treeArr}, token)
	if err != nil || st/100 != 2 {
		return fails(http.StatusBadGateway, "tree creation failed", string(data))
	}
	var treeOut struct {
		Sha string `json:"sha"`
	}
	json.Unmarshal(data, &treeOut)

	// 5. commit
	st, data, err = s.apiJSON(ctx, "github", http.MethodPost,
		"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/git/commits",
		nil, map[string]interface{}{"message": req.Message, "tree": treeOut.Sha, "parents": []string{headSha}}, token)
	if err != nil || st/100 != 2 {
		return fails(http.StatusBadGateway, "commit creation failed", string(data))
	}
	var commitOut struct {
		Sha string `json:"sha"`
	}
	json.Unmarshal(data, &commitOut)

	// 6. ref update (force:false — a racing writer makes the whole batch fail)
	st, data, err = s.apiJSON(ctx, "github", http.MethodPatch,
		"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/git/refs/heads/"+url.PathEscape(req.Branch),
		nil, map[string]interface{}{"sha": commitOut.Sha, "force": false}, token)
	if err != nil {
		return fails(http.StatusBadGateway, "ref update transport error (commit "+commitOut.Sha[:min(len(commitOut.Sha), 10)]+" exists but branch not moved)", err.Error())
	}
	if st == http.StatusConflict || st == http.StatusUnprocessableEntity {
		return http.StatusConflict, map[string]interface{}{
			"error":           "branch moved during batch: another writer advanced the ref; nothing was merged (atomic, never overwrite)",
			"upstream_status": st,
			"reason":          string(data),
			"commit_created":  commitOut.Sha,
			"request_id":      rid,
			"hint":            "re-run the batch on the current branch head",
		}
	}
	if st/100 != 2 {
		return fails(st, "ref update failed", string(data))
	}

	return http.StatusOK, map[string]interface{}{
		"atomic": true, "commit": commitOut.Sha, "parent": headSha,
		"files": entries, "count": len(entries),
	}
}

func (s *server) batchCommitGitee(ctx context.Context, rid string, req batchCommitRequest, token string) (int, map[string]interface{}) {

	// Prefetch current shas (cache-backed) so creates/updates take the right
	// branch; a per-file expected sha overrides.
	shas := make([]string, len(req.Files))
	preErrs := make([]string, len(req.Files))
	sem := make(chan struct{}, s.cfg.BatchCnc)
	var wg sync.WaitGroup
	for i, f := range req.Files {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, path string) {
			defer wg.Done()
			defer func() { <-sem }()
			sha, err := s.lookupSHA(ctx, "gitee", req.Owner, req.Repo, path, req.Branch, token, req.ExpectedShas[path])
			if err != nil {
				preErrs[i] = err.Error()
			}
			shas[i] = sha
		}(i, f.Path)
	}
	wg.Wait()

	committed := []map[string]interface{}{}
	failed := []map[string]interface{}{}
	for i, f := range req.Files {
		if preErrs[i] != "" {
			failed = append(failed, map[string]interface{}{"path": f.Path, "stage": "prefetch", "error": preErrs[i]})
			continue
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(f.Content))
		payload := map[string]interface{}{
			"access_token": token, "message": req.Message, "content": encoded, "branch": req.Branch,
		}
		method := http.MethodPost // create (gitee: path in URL)
		if shas[i] != "" {
			method = http.MethodPut
			payload["sha"] = shas[i]
		}
		apiPath := fmt.Sprintf("/repos/%s/%s/contents/%s",
			url.PathEscape(req.Owner), url.PathEscape(req.Repo), escapeAPIPath(f.Path))
		st, data, err := s.apiJSON(ctx, "gitee", method, apiPath, nil, payload, token)
		if err != nil {
			failed = append(failed, map[string]interface{}{"path": f.Path, "stage": "write", "error": err.Error()})
			s.cfg.SHA.invalidate(shaKey("gitee", req.Owner, req.Repo, req.Branch, f.Path))
			continue
		}
		if st/100 != 2 {
			failed = append(failed, map[string]interface{}{"path": f.Path, "stage": "write", "status": st, "error": string(data)})
			s.cfg.SHA.invalidate(shaKey("gitee", req.Owner, req.Repo, req.Branch, f.Path))
			continue
		}
		var out struct {
			Content struct {
				SHA string `json:"sha"`
			} `json:"content"`
		}
		json.Unmarshal(data, &out)
		if out.Content.SHA != "" {
			s.cfg.SHA.put(shaKey("gitee", req.Owner, req.Repo, req.Branch, f.Path), out.Content.SHA)
		}
		committed = append(committed, map[string]interface{}{"path": f.Path, "sha": out.Content.SHA, "status": st})
	}

	status := http.StatusOK
	if len(failed) > 0 && len(committed) == 0 {
		status = http.StatusBadGateway
	}
	return status, map[string]interface{}{
		"atomic": false, "committed": committed, "failed": failed,
		"count": len(req.Files), "committed_count": len(committed), "failed_count": len(failed),
	}
}

// batchCommitRequest is the shared payload shape for /batch-commit.
type batchCommitRequest struct {
	Platform string `json:"platform"`
	Owner    string `json:"owner"`
	Repo     string `json:"repo"`
	Branch   string `json:"branch"`
	Message  string `json:"message"`
	Files    []struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	} `json:"files"`
	ExpectedShas map[string]string `json:"expected_shas"`
}

// handleManifest describes every capability so agents can discover them
// instead of guessing from docs.
func (s *server) handleManifest(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"service": "agent-proxy",
		"api":     "1",
		"auth": map[string]interface{}{
			"header": "Authorization: Bearer <token> (preferred)",
			"query":  "?token=<token> (compat; token ends up in proxy logs)",
			"scopes": map[string]string{
				"ro": "read-only: /read /manifest /changes /search /events and GET /proxy",
				"rw": "full access incl. /commit /append and non-GET /proxy",
			},
			"issuance": "operator hashes tokens offline: echo -n <token> | sha256sum; token_hashes.txt line format '<hash>' (rw) or '<hash>:ro' / '<hash>:rw'; edit + kill -HUP to hot-reload",
			"denied":   "writes with an ro token return 403 {\"error\":..., \"scope\":\"ro\", \"request_id\":...}",
		},
		"endpoints": map[string]interface{}{
			"GET /health":   "liveness, no auth; includes token_scopes {ro:n,rw:n} and hooks_ready",
			"GET /manifest": "this document, no auth required but token accepted",
			"GET /read": map[string]interface{}{
				"params": map[string]string{
					"platform": "github|gitee (default gitee)",
					"owner":    "string, required",
					"repo":     "string, required",
					"path":     "file path, required, supports subdirs",
					"branch":   "default main",
				},
				"returns": "content as plain text (server decodes base64); errors carry request_id",
			},
			"POST /commit": map[string]interface{}{
				"body": map[string]string{
					"platform":     "github|gitee (default gitee)",
					"owner":        "string, required",
					"repo":         "string, required",
					"path":         "file path, required (whole-file overwrite)",
					"content":      "plain text, required",
					"message":      "commit message",
					"branch":       "default main",
					"expected_sha": "optional optimistic lock: 409 + current_sha on mismatch",
				},
			},
			"POST /append": map[string]interface{}{
				"body": map[string]string{
					"platform": "github|gitee",
					"owner":    "string, required",
					"repo":     "string, required",
					"path":     "file path, required",
					"text":     "plain text appended as new line(s), required",
					"message":  "commit message",
					"branch":   "default main",
				},
				"response": "{\"appended_lines\":N,\"line_start\":X,\"total_lines\":Y,\"commit\":{...},\"request_id\":...}",
				"note":     "serialized per path, content never lost; under concurrency ORDER IS NOT GUARANTEED — include timestamps in text if order matters. Missing trailing newline is normalized before append",
			},
			"POST /proxy": map[string]interface{}{
				"body": map[string]string{
					"platform": "github|gitee",
					"method":   "GET/POST/PUT/PATCH/DELETE",
					"path":     "starts with '/', no '/'-segment may equal '..'; git refs like 'main...main' are allowed",
					"params":   "query params; numbers/booleans auto-coerced to strings",
					"body":     "upstream JSON body, omit for GET",
				},
				"gitee_rewrite":   "paths /repos/{o}/{r}/issues/{n}[/comments] are auto-rewritten to owner-level /repos/{o}/issues/{n} with params.repo={r} (Gitee API quirk)",
				"upstream_errors": "status preserved; body gets request_id + upstream_status injected (JSON) or wrapped (non-JSON)",
			},
			"GET /changes": map[string]interface{}{
				"params": map[string]string{
					"platform": "github|gitee (gitee filters client-side after fetch)",
					"owner":    "string, required",
					"repo":     "string, required",
					"since":    "RFC3339 timestamp, required, validated locally (400 + reason if malformed)",
					"branch":   "default main",
				},
			},
			"GET /search": map[string]interface{}{
				"params": map[string]string{
					"platform":    "github|gitee",
					"owner":       "string, required",
					"repo":        "string, required",
					"q":           "substring matched against file paths (and content when content=1)",
					"path_prefix": "optional path prefix filter",
					"branch":      "default main",
					"content":     "optional: 1 to grep file contents (max 10 files fetched, 3 matching lines each)",
					"max":         "max path results (default 20, cap 200)",
				},
				"count_semantics": "count = len(paths) normally; with content=1 count = len(content_hits) and path_match_count carries the path-match total. Arrays are [] not null",
			},
			"POST /batch-read": map[string]interface{}{
				"body": map[string]string{
					"platform":        "github|gitee (default github)",
					"owner":           "string, required",
					"repo":            "string, required",
					"ref":             "branch/tag/sha, default main",
					"paths":           "array of file paths, required, cap 50",
					"include_content": "default false (sha+size only)",
					"strict":          "default false (partial success ok); true = 424 if any item fails",
				},
				"response":      "{\"ref\",\"count\",\"failed\",\"partial\",\"total_ms\",\"results\":[{path,status,sha,size,content?,error?}]}",
				"concurrency":   "8 parallel upstream fetches",
				"read_scope_ok": "ro tokens allowed (read-only)",
			},
			"POST /batch-commit": map[string]interface{}{
				"body": map[string]string{
					"platform":      "github|gitee (default github)",
					"owner":         "string, required",
					"repo":          "string, required",
					"branch":        "default main",
					"message":       "commit message",
					"files":         "array of {path, content}, required, cap 20",
					"expected_shas": "optional map {path: sha}; github-batch instead relies on ref compare-and-swap",
				},
				"github":  "Git Data API: blobs (concurrent) + tree + commit + ref update with force:false — ATOMIC, one commit; a racing writer makes the whole batch 409, never overwrite",
				"gitee":   "no tree/commit API: degrades to concurrent per-file writes with atomic:false; response carries committed[] and failed[] lists, no rollback",
				"timeout": "15s batch window; timeout:true on elapsed",
			},
			"GET /metrics": map[string]interface{}{
				"params": map[string]string{
					"window": "1m|5m|1h (default 5m)",
					"format": "json (default) | prometheus",
				},
				"note": "per endpoint|platform: count/errors/429s, p50/p95/max total_ms, upstream_p50_ms and upstream_share (proxy-vs-upstream split); ro tokens OK; no tokens or file content recorded",
			},
			"POST /hooks/{platform}": map[string]interface{}{
				"note":    "webhook receiver for github|gitee — called by the platform, NOT by agents; proxy token NOT required",
				"auth":    "github: X-Hub-Signature-256 (HMAC-SHA256 of raw body with GITHUB_WEBHOOK_SECRET); gitee: X-Gitee-Token (password) or X-Gitee-Signature",
				"secrets": "env only: GITHUB_WEBHOOK_SECRET / GITEE_WEBHOOK_SECRET; never logged or returned",
				"storage": "append-only EVENTS_LOG (default ./events.log), in-memory ring of 2000",
			},
			"GET /events": map[string]interface{}{
				"params": map[string]string{
					"since": "event id cursor (returns events with id > since)",
					"repo":  "optional owner/repo filter (suffix match)",
					"limit": "default 100, cap 500",
				},
				"response": "{\"cursor\":<last id>,\"events\":[...],\"count\":N,\"total_kept\":N}",
			},
		},
		"limits": map[string]string{
			"body":            fmt.Sprintf("%d MB", s.cfg.MaxBody/(1024*1024)),
			"path":            "no '/'-segment equal to '..' (percent-encoded %2e%2e decoded first); no scheme; upstream host is fixed per platform",
			"upstream_errors": "status preserved + X-Request-Id header + request_id + sanitized reason in body",
			"rate_limit":      "local token buckets: github core 1.4/s burst 10, github search 0.4/s burst 5, gitee 10/s burst 20 (env RATE_LIMIT_*=\"rate:burst\" or \"off\"); exceeding returns 429 + retry_after_ms",
			"sha_cache":       "write-path LRU 2000 entries TTL 5min; external push (webhook) clears the repo prefix; any 409/422 invalidates the entry; expected_sha bypasses the cache entirely",
			"batch":           "batch windows 15s (timeout:true + completed items on elapsed); concurrency BATCH_CONCURRENCY default 8",
		},
	})
}

// handleChanges returns commits pushed after a timestamp — cheap incremental
// sync instead of full comparisons. GitHub uses the API's since filter;
// Gitee lacks one, so we fetch the recent page and filter client-side.
func (s *server) handleChanges(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	q := r.URL.Query()
	platform := q.Get("platform")
	if platform == "" {
		platform = "github"
	}
	if platform != "github" && platform != "gitee" {
		writeErrID(w, rid, http.StatusBadRequest, "platform must be github or gitee")
		return
	}
	markPlatform(r.Context(), platform)
	owner, repo := q.Get("owner"), q.Get("repo")
	since := q.Get("since")
	branch := q.Get("branch")
	if branch == "" {
		branch = "main"
	}
	if owner == "" || repo == "" || since == "" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and since (RFC3339) are required")
		return
	}
	sinceTime, err := time.Parse(time.RFC3339, since)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "since must be RFC3339, e.g. 2026-12-05T13:00:00Z")
		return
	}
	base, token, err := s.endpoint(platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	target := fmt.Sprintf("%s/repos/%s/%s/commits", base, url.PathEscape(owner), url.PathEscape(repo))
	parsed, _ := url.Parse(target)
	pq := parsed.Query()
	pq.Set("sha", branch)
	pq.Set("per_page", "100")
	if platform == "gitee" {
		pq.Set("access_token", token)
	}
	parsed.RawQuery = pq.Encode()
	req2, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, parsed.String(), nil)
	req2.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req2.Header.Set("Authorization", "Bearer "+token)
		req2.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := s.cfg.HTTPClient.Do(req2)
	if err != nil {
		s.cfg.audit(rid, fp, platform, "GET", "/changes", 502, sanitizeUpstreamErr(err))
		writeErrID(w, rid, http.StatusBadGateway, sanitizeUpstreamErr(err))
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(rid, fp, platform, "GET", "/changes", resp.StatusCode, "")
	var commits []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message string `json:"message"`
			Author  struct {
				Name string    `json:"name"`
				Date time.Time `json:"date"`
			} `json:"author"`
		} `json:"commit"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody))
	if resp.StatusCode/100 != 2 {
		wrapUpstreamError(w, rid, resp.StatusCode, body)
		return
	}
	if err := json.Unmarshal(body, &commits); err != nil {
		writeErrID(w, rid, http.StatusBadGateway, "bad upstream response: "+err.Error())
		return
	}
	out := make([]map[string]interface{}, 0, len(commits))
	for _, c := range commits {
		if c.Commit.Author.Date.Before(sinceTime) {
			continue
		}
		msg := c.Commit.Message
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		out = append(out, map[string]interface{}{
			"sha": c.SHA[:min(len(c.SHA), 10)], "message": msg,
			"author": c.Commit.Author.Name, "date": c.Commit.Author.Date,
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"since": since, "branch": branch, "count": len(out), "commits": out,
	})
}

// handleSearch lists files matching a path substring / prefix, optionally
// grepping their contents. Cheap tree walk, no vector database.
func (s *server) handleSearch(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	qp := r.URL.Query()
	platform := qp.Get("platform")
	if platform == "" {
		platform = "github"
	}
	markPlatform(r.Context(), platform)
	owner, repo, query := qp.Get("owner"), qp.Get("repo"), qp.Get("q")
	prefix := qp.Get("path_prefix")
	branch := qp.Get("branch")
	if branch == "" {
		branch = "main"
	}
	wantContent := qp.Get("content") == "1"
	maxResults := 20
	if n, err := strconv.Atoi(qp.Get("max")); err == nil && n > 0 && n <= 200 {
		maxResults = n
	}
	if owner == "" || repo == "" || (query == "" && prefix == "") {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and q or path_prefix are required")
		return
	}
	base, token, err := s.endpoint(platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	// Issue #4: the tree request previously authenticated only on GitHub
	// (header); Gitee needs access_token in the query or it silently 401s
	// into an empty result.
	treeTarget := fmt.Sprintf("%s/repos/%s/%s/git/trees/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), url.QueryEscape(branch))
	parsedTree, perr := url.Parse(treeTarget)
	if perr != nil {
		writeErrID(w, rid, http.StatusBadRequest, "bad branch name")
		return
	}
	tq := parsedTree.Query()
	tq.Set("recursive", "1")
	if platform == "gitee" {
		tq.Set("access_token", token)
	}
	parsedTree.RawQuery = tq.Encode()
	req2, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, parsedTree.String(), nil)
	req2.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req2.Header.Set("Authorization", "Bearer "+token)
		req2.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := s.cfg.HTTPClient.Do(req2)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, sanitizeUpstreamErr(err))
		return
	}
	defer resp.Body.Close()
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			Size int    `json:"size"`
		} `json:"tree"`
		Truncated bool `json:"truncated"`
	}
	treeBody, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody))
	if resp.StatusCode/100 != 2 {
		wrapUpstreamError(w, rid, resp.StatusCode, treeBody)
		return
	}
	if err := json.Unmarshal(treeBody, &tree); err != nil {
		writeErrID(w, rid, http.StatusBadGateway, "bad upstream response: "+err.Error())
		return
	}
	s.cfg.audit(rid, fp, platform, "GET", "/search", resp.StatusCode, "")
	ql := strings.ToLower(query)
	paths := []map[string]interface{}{} // never null in JSON (issue #5)
	for _, e := range tree.Tree {
		if e.Type != "blob" {
			continue
		}
		if prefix != "" && !strings.HasPrefix(e.Path, prefix) {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(e.Path), ql) {
			continue
		}
		paths = append(paths, map[string]interface{}{"path": e.Path, "size": e.Size})
		if len(paths) >= maxResults {
			break
		}
	}
	pathMatchCount := len(paths)
	result := map[string]interface{}{
		"count": len(paths), "paths": paths, "truncated_tree": tree.Truncated,
	}
	if wantContent && query != "" {
		// If no path matched the keyword, fall back to grepping all small
		// blobs — path match and content match are independent signals.
		if len(paths) == 0 {
			for _, e := range tree.Tree {
				if e.Type == "blob" && e.Size <= 512*1024 {
					paths = append(paths, map[string]interface{}{"path": e.Path, "size": e.Size})
					if len(paths) >= maxResults {
						break
					}
				}
			}
		}
		type hit struct {
			Path  string   `json:"path"`
			Lines []string `json:"lines"`
		}
		hits := []hit{}
		fetched := 0
		for _, p := range paths {
			if fetched >= 10 {
				break
			}
			if p["size"].(int) > 512*1024 {
				continue
			}
			fetched++
			u := fmt.Sprintf("%s/repos/%s/%s/contents/%s", base,
				url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(p["path"].(string)))
			parsed, _ := url.Parse(u)
			pq := parsed.Query()
			if platform == "gitee" {
				pq.Set("access_token", token)
			}
			pq.Set("ref", branch)
			parsed.RawQuery = pq.Encode()
			cReq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, parsed.String(), nil)
			cReq.Header.Set("User-Agent", "agent-proxy/1.0")
			if platform == "github" {
				cReq.Header.Set("Authorization", "Bearer "+token)
				cReq.Header.Set("Accept", "application/vnd.github+json")
			}
			cResp, err := s.cfg.HTTPClient.Do(cReq)
			if err != nil {
				continue
			}
			var info struct {
				Content  string `json:"content"`
				Encoding string `json:"encoding"`
			}
			err = json.NewDecoder(cResp.Body).Decode(&info)
			cResp.Body.Close()
			if err != nil || info.Encoding != "base64" {
				continue
			}
			plain, derr := base64.StdEncoding.DecodeString(
				strings.NewReplacer("\n", "", "\r", "").Replace(info.Content))
			if derr != nil {
				continue
			}
			lines := []string{}
			for _, line := range strings.Split(string(plain), "\n") {
				if strings.Contains(strings.ToLower(line), ql) {
					lines = append(lines, strings.TrimSpace(line))
					if len(lines) >= 3 {
						break
					}
				}
			}
			if len(lines) > 0 {
				hits = append(hits, hit{Path: p["path"].(string), Lines: lines})
			}
		}
		// Issue #5: count must reflect the primary result set. In content mode
		// that's the content hits — a caller checking count==0 to skip would
		// otherwise miss real matches.
		result["content_hits"] = hits
		result["count"] = len(hits)
		result["path_match_count"] = pathMatchCount
	}
	writeJSON(w, http.StatusOK, result)
}

// ---------- sha cache for the write path (issue #15) ----------

// shaCache memoizes blob shas so consecutive writes to the same file skip the
// GET /contents round trip. A cached sha of "" means "file does not exist"
// (create path) — also a valid cache hit. External changes are handled by:
// TTL, 409/422 responses invalidating the entry, and webhook push events
// clearing the whole repo prefix.
type shaEntry struct {
	key string
	sha string
	exp time.Time
}

type shaCache struct {
	mu    sync.Mutex
	cap   int
	ttl   time.Duration
	m     map[string]*list.Element
	order *list.List
}

func newSHACache(capacity int, ttl time.Duration) *shaCache {
	return &shaCache{cap: capacity, ttl: ttl, m: make(map[string]*list.Element), order: list.New()}
}

func shaKey(platform, owner, repo, branch, path string) string {
	return strings.Join([]string{platform, owner, repo, branch, path}, "|")
}

func repoKeyPrefix(platform, owner, repo string) string {
	return strings.Join([]string{platform, owner, repo, ""}, "|")
}

func (c *shaCache) get(key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.m[key]
	if !ok {
		return "", false
	}
	e := el.Value.(*shaEntry)
	if time.Now().After(e.exp) {
		c.order.Remove(el)
		delete(c.m, key)
		return "", false
	}
	c.order.MoveToFront(el)
	return e.sha, true
}

func (c *shaCache) put(key, sha string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, exists := c.m[key]; exists {
		c.order.MoveToFront(el)
		el.Value.(*shaEntry).sha = sha
		el.Value.(*shaEntry).exp = time.Now().Add(c.ttl)
		return
	}
	if c.order.Len() >= c.cap {
		if back := c.order.Back(); back != nil {
			c.order.Remove(back)
			delete(c.m, back.Value.(*shaEntry).key)
		}
	}
	el := c.order.PushFront(&shaEntry{key: key, sha: sha, exp: time.Now().Add(c.ttl)})
	c.m[key] = el
}

func (c *shaCache) invalidate(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.m[key]; ok {
		c.order.Remove(el)
		delete(c.m, key)
	}
}

func (c *shaCache) invalidatePrefix(prefix string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, el := range c.m {
		if strings.HasPrefix(k, prefix) {
			c.order.Remove(el)
			delete(c.m, k)
		}
	}
}

// ---------- local rate limiting (issue #16, zero-dependency token bucket) ----------

type tokenBucket struct {
	mu     sync.Mutex
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rate, burst float64) *tokenBucket {
	return &tokenBucket{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

// wait blocks until a token is available or ctx expires. Returns the
// remaining wait time when ctx expires first (for a synthetic 429).
func (b *tokenBucket) wait(ctx context.Context) (time.Duration, bool) {
	for {
		b.mu.Lock()
		now := time.Now()
		b.tokens = min64(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
		b.last = now
		if b.tokens >= 1 {
			b.tokens--
			b.mu.Unlock()
			return 0, true
		}
		need := time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
		b.mu.Unlock()
		deadline, hasDeadline := ctx.Deadline()
		if hasDeadline && time.Until(deadline) <= need {
			return need, false
		}
		select {
		case <-time.After(need):
		case <-ctx.Done():
			return need, false
		}
	}
}

func min64(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// buildLimiters creates per-platform/per-class buckets from env
// ("rate:burst" strings; "off" disables). Defaults follow issue #16.
func buildLimiters() map[string]*tokenBucket {
	m := map[string]*tokenBucket{}
	parse := func(key, def string, rate, burst float64) {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "off" {
			return
		}
		if v != "" {
			var r, b float64
			if _, err := fmt.Sscanf(v, "%f:%f", &r, &b); err == nil && r > 0 && b >= 1 {
				rate, burst = r, b
			}
		}
		m[key] = newTokenBucket(rate, burst)
	}
	parse("RATE_LIMIT_GITHUB_CORE", "", 1.4, 25)
	parse("RATE_LIMIT_GITHUB_SEARCH", "", 0.4, 5)
	parse("RATE_LIMIT_GITEE", "", 10, 20)
	return m
}

// ---------- per-request upstream timing (issue #18) ----------

type timingKey struct{}

type reqTiming struct {
	start        time.Time
	upstreamNS   int64
	platformOnce sync.Once
	platform     string
}

func (t *reqTiming) addUpstream(d time.Duration) {
	atomic.AddInt64(&t.upstreamNS, int64(d))
}

func (t *reqTiming) setPlatform(p string) {
	if p == "" {
		return
	}
	t.platformOnce.Do(func() { t.platform = p })
}

func markPlatform(ctx context.Context, platform string) {
	if t, ok := ctx.Value(timingKey{}).(*reqTiming); ok {
		t.setPlatform(platform)
	}
}

// timingRT wraps upstream transport: accumulates upstream time into the
// request's reqTiming and enforces local rate limits (issue #16/#18).
type timingRT struct {
	base http.RoundTripper
}

func (rt timingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	// Rate limit by host + path class.
	var bucket *tokenBucket
	host := req.URL.Host
	class := "core"
	if strings.Contains(req.URL.Path, "/search") {
		class = "search"
	}
	var envKey string
	if strings.Contains(host, "api.github.com") {
		if class == "search" {
			envKey = "RATE_LIMIT_GITHUB_SEARCH"
		} else {
			envKey = "RATE_LIMIT_GITHUB_CORE"
		}
	} else if strings.Contains(host, "gitee.com") {
		envKey = "RATE_LIMIT_GITEE"
	}
	if envKey != "" {
		bucket = loadConfigLimiters[envKey]
	}
	if bucket != nil {
		need, ok := bucket.wait(req.Context())
		if !ok {
			body, _ := json.Marshal(map[string]interface{}{
				"error":          "local rate limit: too many upstream calls (slow down; batch endpoints amortize this)",
				"retry_after_ms": need.Milliseconds(),
			})
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
				Request:    req,
			}, nil
		}
	}
	start := time.Now()
	resp, err := rt.base.RoundTrip(req)
	if t, ok := req.Context().Value(timingKey{}).(*reqTiming); ok {
		t.addUpstream(time.Since(start))
	}
	return resp, err
}

// loadConfigLimiters is set by loadConfig so timingRT can reach the buckets.
var loadConfigLimiters map[string]*tokenBucket

// ---------- runtime metrics (issue #18) ----------

type metricSample struct {
	ts       int64 // unix ms
	totalMS  int64
	upstream int64 // upstream time included in totalMS
	isErr    bool
}

type metricBucket struct {
	samples []metricSample // ring: oldest first, capped
	head    int
	count   int
	errors  int
	limited int // 429 responses seen
}

func (b *metricBucket) add(s metricSample) {
	if b.count < cap(b.samples) {
		b.samples = append(b.samples, s)
		b.count++
		return
	}
	b.samples[b.head] = s
	b.head = (b.head + 1) % cap(b.samples)
}

func (b *metricBucket) window(windowMS int64) []metricSample {
	out := make([]metricSample, 0, b.count)
	now := time.Now().UnixMilli()
	for i := 0; i < b.count; i++ {
		s := b.samples[(b.head+i)%cap(b.samples)]
		if now-s.ts <= windowMS {
			out = append(out, s)
		}
	}
	return out
}

type metricsReg struct {
	mu          sync.Mutex
	buckets     map[string]*metricBucket
	inFlight    int64
	inFlightMax int64
}

func newMetricsReg() *metricsReg {
	return &metricsReg{buckets: make(map[string]*metricBucket)}
}

const metricRingCap = 1024

func (m *metricsReg) record(key string, s metricSample, limited bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.buckets[key]
	if !ok {
		b = &metricBucket{samples: make([]metricSample, 0, metricRingCap)}
		m.buckets[key] = b
	}
	b.add(s)
	if s.isErr {
		b.errors++
	}
	if limited {
		b.limited++
	}
}

// metricsMiddleware wraps every request: times it, captures status, buckets
// by "endpoint|platform". Platform is filled in by handlers via markPlatform.
func (s *server) metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		t := &reqTiming{start: start}
		r = r.WithContext(context.WithValue(r.Context(), timingKey{}, t))
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		inFlight := atomic.AddInt64(&s.cfg.Metrics.inFlight, 1)
		for {
			max := atomic.LoadInt64(&s.cfg.Metrics.inFlightMax)
			if inFlight <= max || atomic.CompareAndSwapInt64(&s.cfg.Metrics.inFlightMax, max, inFlight) {
				break
			}
		}
		next.ServeHTTP(rec, r)
		atomic.AddInt64(&s.cfg.Metrics.inFlight, -1)

		if r.URL.Path == "/metrics" || r.URL.Path == "/health" {
			return // meta endpoints: don't measure ourselves
		}
		platform := t.platform
		if platform == "" {
			platform = r.URL.Query().Get("platform")
			if platform == "" {
				platform = "-"
			}
		}
		totalMS := time.Since(start).Milliseconds()
		s.cfg.Metrics.record(r.URL.Path+"|"+platform, metricSample{
			ts: start.UnixMilli(), totalMS: totalMS,
			upstream: time.Duration(t.upstreamNS).Milliseconds(),
			isErr:    rec.status >= 400,
		}, rec.status == http.StatusTooManyRequests)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// handleMetrics exposes per-endpoint latency/error breakdown with the
// proxy-vs-upstream split (issue #18). Any valid token may read.
func (s *server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	window := 5 * time.Minute
	switch r.URL.Query().Get("window") {
	case "1m":
		window = time.Minute
	case "5m":
		window = 5 * time.Minute
	case "1h":
		window = time.Hour
	}

	s.cfg.Metrics.mu.Lock()
	type view struct {
		Count         int     `json:"count"`
		Errors        int     `json:"errors"`
		Limited       int     `json:"limited_429"`
		P50MS         float64 `json:"p50_ms"`
		P95MS         float64 `json:"p95_ms"`
		MaxMS         int64   `json:"max_ms"`
		UpstreamP50MS float64 `json:"upstream_p50_ms"`
		UpstreamShare float64 `json:"upstream_share"`
	}
	out := map[string]*view{}
	windowMS := window.Milliseconds()
	for key, b := range s.cfg.Metrics.buckets {
		samples := b.window(windowMS)
		if len(samples) == 0 {
			continue
		}
		totals := make([]int64, len(samples))
		ups := make([]int64, len(samples))
		var sumUp int64
		for i, smp := range samples {
			totals[i] = smp.totalMS
			ups[i] = smp.upstream
			sumUp += smp.upstream
		}
		sort.Slice(totals, func(i, j int) bool { return totals[i] < totals[j] })
		sort.Slice(ups, func(i, j int) bool { return ups[i] < ups[j] })
		pct := func(arr []int64, p float64) float64 {
			if len(arr) == 0 {
				return 0
			}
			idx := int(p * float64(len(arr)-1))
			return float64(arr[idx])
		}
		var sumTotal int64
		for _, v := range totals {
			sumTotal += v
		}
		var maxMS int64
		for _, v := range totals {
			if v > maxMS {
				maxMS = v
			}
		}
		share := 0.0
		if sumTotal > 0 {
			share = float64(sumUp) / float64(sumTotal)
		}
		out[key] = &view{
			Count: len(samples), Errors: countErr(samples), Limited: b.limited,
			P50MS: pct(totals, 0.5), P95MS: pct(totals, 0.95), MaxMS: maxMS,
			UpstreamP50MS: pct(ups, 0.5), UpstreamShare: share,
		}
	}
	inFlight := atomic.LoadInt64(&s.cfg.Metrics.inFlight)
	inFlightMax := atomic.LoadInt64(&s.cfg.Metrics.inFlightMax)
	s.cfg.Metrics.mu.Unlock()

	if r.URL.Query().Get("format") == "prometheus" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		var sb strings.Builder
		for key, v := range out {
			id := strings.NewReplacer("/", "_", "|", "_", ".", "_").Replace(strings.Trim(key, "|"))
			fmt.Fprintf(&sb, "agentproxy_count{bucket=%q} %d\n", id, v.Count)
			fmt.Fprintf(&sb, "agentproxy_errors{bucket=%q} %d\n", id, v.Errors)
			fmt.Fprintf(&sb, "agentproxy_limited_total{bucket=%q} %d\n", id, v.Limited)
			fmt.Fprintf(&sb, "agentproxy_p50_ms{bucket=%q} %g\n", id, v.P50MS)
			fmt.Fprintf(&sb, "agentproxy_p95_ms{bucket=%q} %g\n", id, v.P95MS)
			fmt.Fprintf(&sb, "agentproxy_max_ms{bucket=%q} %d\n", id, v.MaxMS)
			fmt.Fprintf(&sb, "agentproxy_upstream_p50_ms{bucket=%q} %g\n", id, v.UpstreamP50MS)
		}
		fmt.Fprintf(&sb, "agentproxy_in_flight %d\nagentproxy_in_flight_max %d\n", inFlight, inFlightMax)
		_, _ = w.Write([]byte(sb.String()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"window":         window.String(),
		"buckets":        out,
		"in_flight":      inFlight,
		"in_flight_max":  inFlightMax,
		"sha_cache_size": func() int { s.cfg.SHA.mu.Lock(); defer s.cfg.SHA.mu.Unlock(); return s.cfg.SHA.order.Len() }(),
		"note":           "upstream_ms is the SUM across concurrent upstream calls: upstream_share > 100% means the request fanned out in parallel (batch endpoints)",
		"request_id":     rid,
	})
}

func countErr(samples []metricSample) int {
	n := 0
	for _, s := range samples {
		if s.isErr {
			n++
		}
	}
	return n
}

// ---------- webhook receiver + event cursor (issue #11) ----------

func verifyHMACSignature(sig, secret string, body []byte) bool {
	if !strings.HasPrefix(sig, "sha256=") {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(sig[7:]), []byte(expected))
}

// handleHook receives platform webhook pushes. It is called by GitHub/Gitee,
// NOT by agents — auth is the webhook signature, never a proxy token.
// Configure the webhook URL as https://<host>/hooks/github (or /hooks/gitee)
// and set GITHUB_WEBHOOK_SECRET / GITEE_WEBHOOK_SECRET in the environment.
func (s *server) handleHook(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	platform := strings.TrimPrefix(r.URL.Path, "/hooks/")
	if platform != "github" && platform != "gitee" {
		writeErrID(w, rid, http.StatusNotFound, "unknown platform: "+platform)
		return
	}
	secret := s.cfg.GitHubWebhookSecret
	if platform == "gitee" {
		secret = s.cfg.GiteeWebhookSecret
	}
	if secret == "" {
		writeErrID(w, rid, http.StatusServiceUnavailable, platform+" webhook secret not configured (GITHUB_WEBHOOK_SECRET / GITEE_WEBHOOK_SECRET)")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "read body failed")
		return
	}
	verified := false
	if platform == "github" {
		verified = verifyHMACSignature(r.Header.Get("X-Hub-Signature-256"), secret, raw)
	} else {
		// Gitee sends the webhook password verbatim in X-Gitee-Token, or an
		// HMAC-SHA256 in X-Gitee-Signature (format "sha256=...").
		if r.Header.Get("X-Gitee-Token") == secret {
			verified = true
		} else {
			verified = verifyHMACSignature(r.Header.Get("X-Gitee-Signature"), secret, raw)
		}
	}
	if !verified {
		s.cfg.audit(rid, "-", platform, "POST", "/hooks/"+platform, 401, "webhook-signature-invalid")
		writeErrID(w, rid, http.StatusUnauthorized, "webhook signature invalid")
		return
	}

	var payload map[string]interface{}
	_ = json.Unmarshal(raw, &payload)
	evType := r.Header.Get("X-GitHub-Event")
	if evType == "" {
		evType = r.Header.Get("X-Gitee-Event")
	}
	if evType == "" {
		evType = "unknown"
	}
	repo := ""
	if repoObj, ok := payload["repository"].(map[string]interface{}); ok {
		if fn, ok := repoObj["full_name"].(string); ok && fn != "" {
			repo = fn
		} else if p, _ := repoObj["path"].(string); p != "" {
			if ns, _ := repoObj["namespace"].(string); ns != "" {
				repo = ns + "/" + p
			} else {
				repo = p
			}
		}
	}
	ref, _ := payload["ref"].(string)
	sha, _ := payload["after"].(string)
	if sha == "" {
		sha, _ = payload["sha"].(string)
	}
	action, _ := payload["action"].(string)

	// Issue #15: an external push means cached shas for this repo may be
	// stale — drop the whole repo prefix immediately.
	if repo != "" {
		if parts := strings.SplitN(repo, "/", 2); len(parts) == 2 {
			s.cfg.SHA.invalidatePrefix(repoKeyPrefix(platform, parts[0], parts[1]))
		}
	}

	ev := map[string]interface{}{
		"ts":       time.Now().UTC().Format(time.RFC3339),
		"platform": platform,
		"event":    evType,
		"repo":     repo,
	}
	if ref != "" {
		ev["ref"] = ref
	}
	if sha != "" {
		ev["sha"] = sha[:min(len(sha), 10)]
	}
	if action != "" {
		ev["action"] = action
	}
	if commits, ok := payload["commits"].([]interface{}); ok {
		ev["commits"] = len(commits)
	} else if n, ok := payload["total_commits_count"].(float64); ok {
		ev["commits"] = int(n)
	}

	s.cfg.EventsMu.Lock()
	ev["id"] = s.cfg.EventsNextID
	s.cfg.EventsNextID++
	s.cfg.Events = append(s.cfg.Events, ev)
	if len(s.cfg.Events) > 2000 {
		s.cfg.Events = s.cfg.Events[len(s.cfg.Events)-2000:]
	}
	b, _ := json.Marshal(ev)
	_, _ = s.cfg.EventsFile.Write(append(b, '\n'))
	s.cfg.EventsMu.Unlock()

	s.cfg.audit(rid, "-", platform, "POST", "/hooks/"+platform, 200, "event="+evType+" repo="+repo)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "event_id": ev["id"], "request_id": rid})
}

// handleEvents serves the append-only webhook event log as a cursor stream:
// GET /events?since=<id>&repo=<owner/repo>&limit=N → events with id > since.
// Any valid token (ro or rw) may read.
func (s *server) handleEvents(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	q := r.URL.Query()
	var since int64 = -1
	if v := q.Get("since"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeErrID(w, rid, http.StatusBadRequest, "since must be a non-negative integer event id")
			return
		}
		since = n
	}
	repo := q.Get("repo")
	limit := 100
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 500 {
		limit = n
	}

	s.cfg.EventsMu.Lock()
	events := []map[string]interface{}{}
	cursor := since
	for _, ev := range s.cfg.Events {
		id, _ := ev["id"].(float64)
		if int64(id) <= since {
			continue
		}
		if repo != "" {
			rp, _ := ev["repo"].(string)
			if rp != repo && !strings.HasSuffix(rp, "/"+repo) {
				continue
			}
		}
		events = append(events, ev)
		cursor = int64(id)
		if len(events) >= limit {
			break
		}
	}
	total := len(s.cfg.Events)
	s.cfg.EventsMu.Unlock()

	s.cfg.audit(rid, fp, "-", "GET", "/events", 200, "")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"cursor":     cursor,
		"count":      len(events),
		"events":     events,
		"total_kept": total,
		"request_id": rid,
	})
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	defer cfg.AuditFile.Close()

	s := &server{cfg: cfg}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/manifest", s.handleManifest)
	mux.HandleFunc("/proxy", s.handleProxy)
	mux.HandleFunc("/commit", s.handleCommit)
	mux.HandleFunc("/append", s.handleAppend)
	mux.HandleFunc("/read", s.handleRead)
	mux.HandleFunc("/changes", s.handleChanges)
	mux.HandleFunc("/search", s.handleSearch)
	mux.HandleFunc("/batch-read", s.handleBatchRead)
	mux.HandleFunc("/batch-commit", s.handleBatchCommit)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/hooks/", s.handleHook)
	mux.HandleFunc("/events", s.handleEvents)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "use /manifest to discover capabilities; known: /health /read /batch-read /commit /batch-commit /append /proxy /changes /search /events /metrics /hooks/{platform}")
	})

	// Issue #19: version the API. Additive-only policy — new endpoints get
	// new paths, existing params grow optional fields only.
	handler := apiVersionHeader(s.metricsMiddleware(mux))

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for range ch {
			if err := cfg.reloadTokens(); err != nil {
				log.Printf("reload tokens failed: %v", err)
				continue
			}
			log.Printf("tokens reloaded, count=%d", len(cfg.TokenCache))
		}
	}()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("agent-proxy listening on %s (tokens=%d, gitee=%v, github=%v)",
		cfg.ListenAddr, len(cfg.TokenCache), cfg.GiteeToken != "", cfg.GitHubToken != "")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}
