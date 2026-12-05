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
	TokenCache   map[string]struct{}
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
		TokenCache:  make(map[string]struct{}),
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
	set := make(map[string]struct{})
	if c.TokenFile != "" {
		data, err := os.ReadFile(c.TokenFile)
		if err != nil {
			return fmt.Errorf("read TOKEN_HASH_FILE: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			h := strings.ToLower(strings.TrimSpace(line))
			if h == "" || strings.HasPrefix(h, "#") {
				continue
			}
			if len(h) != 64 {
				return fmt.Errorf("invalid sha256 hash in token file: %q", h)
			}
			set[h] = struct{}{}
		}
	} else if c.TokenHashes != "" {
		for _, h := range strings.Split(c.TokenHashes, ",") {
			h = strings.ToLower(strings.TrimSpace(h))
			if h != "" {
				set[h] = struct{}{}
			}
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

func (c *config) tokenValid(token string) bool {
	h := hashToken(token)
	c.TokenCacheMu.RLock()
	_, ok := c.TokenCache[h]
	c.TokenCacheMu.RUnlock()
	return ok
}

func (c *config) audit(fp, platform, method, reqPath string, status int, note string) {
	rec := map[string]interface{}{
		"ts":       time.Now().UTC().Format(time.RFC3339),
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

func (s *server) authenticate(r *http.Request) (string, bool) {
	token := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
		token = strings.TrimSpace(h[7:])
	}
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if token == "" {
		return "", false
	}
	if !s.cfg.tokenValid(token) {
		return fingerprint(token), false
	}
	return fingerprint(token), true
}

// handleRead fetches a single file from GitHub/Gitee and returns its content
// as plain text. LLMs are unreliable at decoding base64, so the proxy decodes
// the Contents API payload server-side. All parameters are query-string based
// so that clients limited to simple GET requests can use it.
//
//	GET /read?token=..&platform=gitee&owner=o&repo=r&path=p&branch=main
func (s *server) handleRead(w http.ResponseWriter, r *http.Request) {
	fp, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErr(w, http.StatusUnauthorized, "unauthorized")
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
		s.cfg.audit(fp, platform, "GET", filePath, 502, safe)
		writeErr(w, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(fp, platform, "GET", filePath, resp.StatusCode, "read")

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
		s.cfg.audit(fp, platform, "GET", filePath, http.StatusNotFound, "gitee-array-missing-path")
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
	Platform string            `json:"platform"`
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	Params   map[string]string `json:"params"`
	Body     interface{}       `json:"body"`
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
	fp, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErr(w, http.StatusUnauthorized, "unauthorized")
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
		s.cfg.audit(fp, req.Platform, method, req.Path, 502, safe)
		writeErr(w, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(fp, req.Platform, method, req.Path, resp.StatusCode, "")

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
	Platform string `json:"platform"`
	Owner    string `json:"owner"`
	Repo     string `json:"repo"`
	Path     string `json:"path"`
	Content  string `json:"content"`
	Message  string `json:"message"`
	Branch   string `json:"branch"`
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
	fp, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req commitRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody))
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "gitee"
	}
	if req.Branch == "" {
		req.Branch = "main"
	}
	if req.Owner == "" || req.Repo == "" || req.Path == "" || req.Content == "" {
		writeErr(w, http.StatusBadRequest, "owner, repo, path and content are required")
		return
	}
	if req.Message == "" {
		req.Message = "commit via agent-proxy"
	}
	base, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	sha, _, err := s.getFileSHA(r.Context(), req.Platform, req.Owner, req.Repo, req.Path, req.Branch, token)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		s.cfg.audit(fp, req.Platform, "GET", req.Path, 502, safe)
		writeErr(w, http.StatusBadGateway, safe)
		return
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
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, err := http.NewRequestWithContext(r.Context(), method, target, bytes.NewReader(bodyBytes))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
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
		s.cfg.audit(fp, req.Platform, method, req.Path, 502, "commit: "+safe)
		writeErr(w, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(fp, req.Platform, method, req.Path, resp.StatusCode, "commit")

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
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
	mux.HandleFunc("/proxy", s.handleProxy)
	mux.HandleFunc("/commit", s.handleCommit)
	mux.HandleFunc("/read", s.handleRead)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "use /health, /read, /proxy or /commit")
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
