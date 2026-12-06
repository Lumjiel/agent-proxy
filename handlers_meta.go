package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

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

// handleManifest describes every capability so agents can discover them
// instead of guessing from docs.
func (s *server) handleManifest(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"service": "agent-proxy",
		"api":     "1",
		"auth": map[string]interface{}{
			"header": "Authorization: Bearer <token> (preferred)",
			"basic":  "git sends the token as the HTTP password: git clone https://<token>@<server>/git/github/<owner>/<repo>.git (the username is ignored)",
			"query":  "?token=<token> (compat; token ends up in proxy logs; refused on /git)",
			"scopes": map[string]string{
				"ro": "read-only: /read /manifest /changes /search /events, GET /proxy, and git clone/fetch/pull (/git)",
				"rw": "full access incl. /commit /append, non-GET /proxy and git push",
			},
			"issuance": "operator hashes tokens offline: echo -n <token> | sha256sum; token_hashes.txt line format '<hash>' (rw) or '<hash>:ro' / '<hash>:rw'; edit + kill -HUP to hot-reload",
			"denied":   "writes with an ro token return 403 {\"error\":..., \"scope\":\"ro\", \"request_id\":...}",
		},
		"endpoints": map[string]interface{}{
			"GET+POST /git/{github|gitee}/{owner}/{repo}.git/…": "git remote: clone / fetch / pull / push with plain git. The proxy token is the HTTP password, the platform credential is injected here, packfiles are relayed byte for byte (smart HTTP: info/refs, git-upload-pack, git-receive-pack). ro tokens fetch only; rw tokens push too — force-push and branch deletion are allowed, the platform's own rules are the only limit. Upstream rejecting the server's credential is reported as 502 (not 401). A token in the query string is refused (400).",
			"GET /health": "liveness, no auth; includes token_scopes {ro:n,rw:n} and hooks_ready",
			"GET /pub/c/<key>/<repo>[/<ref>].tar.gz[?prefix=subdir]": "capability-URL download — NO proxy token needed; the unguessable key IS the credential (SHA-256 in pub_keys.txt). The key authorizes; repo/ref named per request; boundary = GitHub token visibility (all account private repos), optionally narrowed by key owner/repo (403 otherwise). GET only (405); invalid key / missing repo 404. Streams GitHub tarball rebuilt in memory with X-Commit-Sha + .install-manifest.json (commit, generated_at, files[] sha256+size). Revoke: delete key line + SIGHUP.",
			"GET /about":    "full operating guide in one call (rules, memory layout, endpoint quick-ref, error table, live config) — call at session start instead of keeping a long prompt; token required, no token values returned",
			"GET /manifest": "this document, no auth required but token accepted",
			"GET /read": map[string]interface{}{
				"params": map[string]string{
					"platform": "github|gitee (default gitee)",
					"owner":    "string, required",
					"repo":     "string, required",
					"path":     "file path, required, supports subdirs",
					"branch":   "default main",
					"sha":      "1 = JSON mode returns real sha + upstream size (needed for expected_sha); default omits it and uses lean raw mode on GitHub (sha empty)",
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
			"idempotency":     "write endpoints /commit /append /batch-commit accept Idempotency-Key header: repeats within 10min replay the first response (X-Idempotent-Replay: 1), preventing duplicate commits on timeout retries; in-memory TTL 10min/500 entries, restart falls back to sha/409",
			"pub_auth":        "/pub uses capability keys, not proxy tokens: key never stored in plaintext (SHA-256 in pub_keys.txt), nginx disables access_log for /pub and rate-limits 10r/m per IP; issue keys with go run ./cmd/genpubkey [label] [owner] [repo] (no owner/repo = unrestricted), URL form /pub/c/<key>/<repo>[/<ref>].tar.gz?prefix=<subdir>",
			"proxy_mode":      "any endpoint accepts ?proxy=auto|direct|on (context-level): auto=GitHub via proxy/Gitee direct, direct=force no proxy (troubleshooting), on=force proxy; invalid values fall back to auto",
			"tls_retry":       "TLS handshake timeout env TLS_HANDSHAKE_TIMEOUT_SEC default 12s (was 5s); idempotent GET/HEAD retried once on network errors via UPSTREAM_RETRIES (default 2 tries) + UPSTREAM_RETRY_BACKOFF_MS (default 250); 4xx/5xx responses never retried. HTTP/2 explicitly disabled.",
			"path":            "no '/'-segment equal to '..' (percent-encoded %2e%2e decoded first); no scheme; upstream host is fixed per platform",
			"upstream_errors": "status preserved + X-Request-Id header + request_id + sanitized reason in body",
			"rate_limit":      "local token buckets: github core 1.4/s burst 25, github search 0.4/s burst 5, gitee 10/s burst 20 (env RATE_LIMIT_*=\"rate:burst\" or \"off\"); exceeding returns 429 + retry_after_ms",
			"sha_cache":       "write-path LRU 2000 entries TTL 5min; external push (webhook) clears the repo prefix; any 409/422 invalidates the entry; expected_sha bypasses the cache entirely",
			"batch":           "batch windows 15s (timeout:true + completed items on elapsed); concurrency BATCH_CONCURRENCY default 8",
		},
	})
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
