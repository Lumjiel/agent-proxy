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
	"context"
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
	"path"
	"strconv"
	"strings"
	"sync"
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
		HTTPClient:  &http.Client{Timeout: time.Duration(timeoutSec) * time.Second},
	}
	if err := c.reloadTokens(); err != nil {
		return nil, err
	}
	return c, nil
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
	owner := q.Get("owner")
	repo := q.Get("repo")
	filePath := q.Get("path")
	branch := q.Get("branch")
	if branch == "" {
		branch = "main"
	}
	if owner == "" || repo == "" || filePath == "" {
		writeErr(w, http.StatusBadRequest, "owner, repo and path are required")
		return
	}
	base, token, err := s.endpoint(platform)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(filePath))
	parsed, err := url.Parse(u)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad path")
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
		writeErr(w, http.StatusInternalServerError, err.Error())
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
		writeErr(w, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(rid, fp, platform, "GET", filePath, resp.StatusCode, "read")

	if resp.StatusCode == http.StatusNotFound {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": "file not found", "path": filePath,
		})
		return
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		writeErr(w, resp.StatusCode, fmt.Sprintf("read failed (%d): %s", resp.StatusCode, string(b)))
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
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": "file not found", "path": filePath,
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
		writeErr(w, http.StatusBadGateway, "bad upstream response: "+err.Error())
		return
	}

	plain := ""
	if info.Content != "" && info.Encoding == "base64" {
		clean := strings.NewReplacer("\n", "", "\r", "").Replace(info.Content)
		decoded, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "content decode failed: "+err.Error())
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

// writeErrID returns a structured error: message + request id so the caller
// can correlate with audit logs without the operator grepping them.
func writeErrID(w http.ResponseWriter, rid string, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg, "request_id": rid})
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
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":            "ok",
		"github_configured": s.cfg.GitHubToken != "",
		"gitee_configured":  s.cfg.GiteeToken != "",
		"token_count":       len(s.cfg.TokenCache),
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

func validProxyPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "://") {
		return false
	}
	clean := path.Clean(p)
	return !strings.Contains(clean, "..")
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

func (s *server) handleProxy(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, scope, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req proxyRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody))
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}

	base, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !validProxyPath(req.Path) {
		writeErr(w, http.StatusBadRequest, "path must start with '/' and contain no '..'")
		return
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if scope == scopeRO && method != http.MethodGet {
		s.cfg.audit(rid, fp, req.Platform, method, req.Path, 403, "scope-denied")
		writeErrID(w, rid, http.StatusForbidden, "token scope is read-only: GET only on /proxy (use an rw token for writes)")
		return
	}

	u, err := url.Parse(base + req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad path: "+err.Error())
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
			writeErr(w, http.StatusBadRequest, "bad body: "+err.Error())
			return
		}
		bodyReader = bytes.NewReader(b)
	}

	out, err := http.NewRequestWithContext(r.Context(), method, u.String(), bodyReader)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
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
		writeErr(w, http.StatusBadGateway, safe)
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
		writeErrID(w, rid, http.StatusForbidden, "token scope is read-only: /commit needs an rw token")
		return
	}

	status, body := s.doCommit(r.Context(), rid, fp, req)
	s.cfg.audit(rid, fp, req.Platform, "COMMIT", req.Path, status, "")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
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

	sha, _, err := s.getFileSHA(ctx, req.Platform, req.Owner, req.Repo, req.Path, req.Branch, token)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		return http.StatusBadGateway, mustJSON(map[string]string{
			"error": safe, "request_id": rid,
			"hint": "upstream unreachable while reading current sha; retry later",
		})
	}
	if req.ExpectedSha != "" && sha != "" && req.ExpectedSha != sha {
		return http.StatusConflict, mustJSON(map[string]string{
			"error":       "sha conflict: file changed since you read it",
			"request_id":  rid,
			"current_sha": sha,
			"hint":        "re-read the file, merge your change, retry with the new current_sha",
		})
	}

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
		writeErrID(w, rid, http.StatusForbidden, "token scope is read-only: /append needs an rw token")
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

	// Read current content (missing file = empty string, then the commit
	// inside doCommit creates it).
	content := ""
	sha, status, err := s.getFileSHA(r.Context(), req.Platform, req.Owner, req.Repo, req.Path, req.Branch, token)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		writeErrID(w, rid, http.StatusBadGateway, safe)
		return
	}
	if sha != "" && status != 404 {
		base, _, _ := s.endpoint(req.Platform)
		u := fmt.Sprintf("%s/repos/%s/%s/contents/%s", base,
			url.PathEscape(req.Owner), url.PathEscape(req.Repo), escapeAPIPath(req.Path))
		parsed, _ := url.Parse(u)
		pq := parsed.Query()
		if req.Platform == "gitee" {
			pq.Set("access_token", token)
		}
		pq.Set("ref", req.Branch)
		parsed.RawQuery = pq.Encode()
		greq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, parsed.String(), nil)
		greq.Header.Set("User-Agent", "agent-proxy/1.0")
		if req.Platform == "github" {
			greq.Header.Set("Authorization", "Bearer "+token)
			greq.Header.Set("Accept", "application/vnd.github+json")
		}
		gresp, err := s.cfg.HTTPClient.Do(greq)
		if err != nil {
			writeErrID(w, rid, http.StatusBadGateway, sanitizeUpstreamErr(err))
			return
		}
		defer gresp.Body.Close()
		if gresp.StatusCode/100 == 2 {
			var info struct {
				Content  string `json:"content"`
				Encoding string `json:"encoding"`
			}
			if err := json.NewDecoder(gresp.Body).Decode(&info); err == nil && info.Encoding == "base64" {
				if decoded, derr := base64.StdEncoding.DecodeString(
					strings.NewReplacer("\n", "", "\r", "").Replace(info.Content)); derr == nil {
					content = string(decoded)
				}
			}
		}
	}

	newContent := content
	if content != "" && !strings.HasSuffix(content, "\n") {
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
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

// handleManifest describes every capability so agents can discover them
// instead of guessing from docs.
func (s *server) handleManifest(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"service": "agent-proxy",
		"auth": map[string]interface{}{
			"header": "Authorization: Bearer <token> (preferred)",
			"query":  "?token=<token> (compat; token ends up in proxy logs)",
			"scopes": map[string]string{
				"ro": "read-only: /read /manifest /changes /search and GET /proxy",
				"rw": "full access incl. /commit /append and non-GET /proxy",
			},
		},
		"endpoints": map[string]interface{}{
			"GET /health":   "liveness, no auth",
			"GET /manifest": "this document, no auth required but token accepted",
			"GET /read": map[string]interface{}{
				"params": map[string]string{
					"platform": "github|gitee (default gitee)",
					"owner":    "string, required",
					"repo":     "string, required",
					"path":     "file path, required, supports subdirs",
					"branch":   "default main",
				},
				"returns": "content as plain text (server decodes base64)",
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
				"note": "serialized per path; safe for log-style writes",
			},
			"POST /proxy": map[string]interface{}{
				"body": map[string]string{
					"platform": "github|gitee",
					"method":   "GET/POST/PUT/PATCH/DELETE",
					"path":     "starts with '/', no '..' allowed",
					"params":   "query params; numbers/booleans auto-coerced to strings",
					"body":     "upstream JSON body, omit for GET",
				},
			},
			"GET /changes": map[string]interface{}{
				"params": map[string]string{
					"platform": "github only (gitee lacks a since filter)",
					"owner":    "string, required",
					"repo":     "string, required",
					"since":    "RFC3339 timestamp, commits pushed after this",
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
					"content":     "optional: 1 to grep file contents (max 10 files)",
					"max":         "max path results (default 20)",
				},
			},
		},
		"limits": map[string]string{
			"body":            fmt.Sprintf("%d MB", s.cfg.MaxBody/(1024*1024)),
			"path":            "no '..', no scheme; upstream host is fixed per platform",
			"upstream_errors": "returned with status code preserved + request_id + sanitized reason",
		},
	})
}

// handleChanges returns commits pushed after a timestamp — cheap incremental
// sync instead of full comparisons. GitHub only (its API has a since filter).
func (s *server) handleChanges(w http.ResponseWriter, r *http.Request) {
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
		platform = "github"
	}
	if platform != "github" {
		writeErrID(w, rid, http.StatusBadRequest, "/changes supports platform=github only (gitee API has no since filter; use /proxy GET /repos/{o}/{r}/commits and filter client-side)")
		return
	}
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
	base, token, err := s.endpoint(platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	target := fmt.Sprintf("%s/repos/%s/%s/commits?sha=%s&since=%s",
		base, url.PathEscape(owner), url.PathEscape(repo), url.QueryEscape(branch), url.QueryEscape(since))
	req2, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	req2.Header.Set("User-Agent", "agent-proxy/1.0")
	req2.Header.Set("Authorization", "Bearer "+token)
	req2.Header.Set("Accept", "application/vnd.github+json")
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
		writeErrID(w, rid, resp.StatusCode, "upstream: "+string(body))
		return
	}
	if err := json.Unmarshal(body, &commits); err != nil {
		writeErrID(w, rid, http.StatusBadGateway, "bad upstream response: "+err.Error())
		return
	}
	out := make([]map[string]interface{}, 0, len(commits))
	for _, c := range commits {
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
	treeTarget := fmt.Sprintf("%s/repos/%s/%s/git/trees/%s?recursive=1",
		base, url.PathEscape(owner), url.PathEscape(repo), url.QueryEscape(branch))
	req2, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, treeTarget, nil)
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, s.cfg.MaxBody)).Decode(&tree); err != nil {
		writeErrID(w, rid, http.StatusBadGateway, "bad upstream response: "+err.Error())
		return
	}
	s.cfg.audit(rid, fp, platform, "GET", "/search", resp.StatusCode, "")
	ql := strings.ToLower(query)
	var paths []map[string]interface{}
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
		result["content_hits"] = hits
	}
	writeJSON(w, http.StatusOK, result)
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
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "use /manifest to discover capabilities; known: /health /read /commit /append /proxy /changes /search")
	})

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
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("agent-proxy listening on %s (tokens=%d, gitee=%v, github=%v)",
		cfg.ListenAddr, len(cfg.TokenCache), cfg.GiteeToken != "", cfg.GitHubToken != "")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}
