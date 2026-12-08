package main

import (
	"fmt"
	"net/http"
	"time"
)

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	scopes := map[string]int{"ro": 0, "rw": 0, "ops": 0}
	s.cfg.TokenCacheMu.RLock()
	for _, sc := range s.cfg.TokenCache {
		scopes[string(sc)]++
	}
	s.cfg.TokenCacheMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":            "ok",
		"version":           version,
		"github_configured": s.cfg.GitHubToken != "",
		"gitee_configured":  s.cfg.GiteeToken != "",
		"token_count":       len(s.cfg.TokenCache),
		"token_scopes":      scopes,
		"time":              time.Now().UTC().Format(time.RFC3339),
	})
}

// handleManifest describes every capability so agents can discover them
// instead of guessing from docs.
func (s *server) handleManifest(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"service": "agent-proxy",
		"api":     "2",
		"auth": map[string]interface{}{
			"header": "Authorization: Bearer <token> (preferred)",
			"basic":  "git sends the token as the HTTP password: git clone https://<token>@<server>/git/github/<owner>/<repo>.git (the username is ignored)",
			"query":  "?token=<token> (compat; token ends up in proxy logs; refused on /git)",
			"scopes": map[string]string{
				"ro": "read-only: /read /batch-read /manifest, GET /proxy, and git clone/fetch/pull (/git)",
				"rw": "full access incl. /commit /append, non-GET /proxy and git push",
			},
			"issuance": "operator hashes tokens offline: echo -n <token> | sha256sum; token_hashes.txt line format '<hash>' (rw) or '<hash>:ro' / '<hash>:rw'; edit + kill -HUP to hot-reload",
			"denied":   "writes with an ro token return 403 {\"error\":..., \"scope\":\"ro\", \"request_id\":...}",
		},
		"endpoints": map[string]interface{}{
			"GET+POST /git/{github|gitee}/{owner}/{repo}.git/…": "git remote: clone / fetch / pull / push with plain git. The proxy token is the HTTP password, the platform credential is injected here, packfiles are relayed byte for byte (smart HTTP: info/refs, git-upload-pack, git-receive-pack). ro tokens fetch only; rw tokens push too — force-push and branch deletion are allowed, the platform's own rules are the only limit. Upstream rejecting the server's credential is reported as 502 (not 401). A token in the query string is refused (400).",
			"GET /about":    "full operating guide in one call (rules, memory layout, endpoint quick-ref, error table, live config) — call at session start instead of keeping a long prompt; token required, no token values returned",
			"GET /manifest": "this document, no auth required but token accepted",
			"POST /session": map[string]interface{}{
				"auth":    "a source-registered repo token; an unregistered token gets 403 because there is no app to bind a session to",
				"returns": `{"session_id","session","app","device","scope","issued_at","expires_at","how_to_use","request_id"}`,
				"use":     "send session_id as " + sessionHeader + " on every call. The id is HMAC-signed by the server (SESSION_SECRET) and bound to your app: it cannot be edited, and another app's id is refused. A verified session is appended to the source line as '· session: <8 hex>' and written into commit trailers as Source-Session",
				"limits":  "one id per call; SESSION_TTL_HOURS (default 24) then it expires and you mint a new one",
				"honest":  "a session proves which session made a call, never which model — nothing the server can observe would prove that",
				"missing": "a call without the header, or with an invalid / expired / mismatched id, still goes through and is recorded as session: none with the reason. The git relay cannot send custom headers, so every git call is session: none",
			},
			"GET /state": map[string]interface{}{
				"auth":    "a source-registered token (ro is enough to read)",
				"params":  map[string]string{"scope": "app:<your app> | shared (default app:<your app>)", "key": "one key; returns the value with rev/bytes/updated_at/updated_by", "prefix": "list keys with that prefix (no values) — used when key is absent"},
				"returns": `{"scope","key","value","rev","bytes","updated_at","updated_by"}` + " or " + `{"scope","prefix","count","keys":[{key,rev,bytes,updated_at,updated_by}]}`,
				"status":  "404 when the key does not exist; 403 when the scope is another app's",
			},
			"PUT /state": map[string]interface{}{
				"auth":   "rw token",
				"body":   `{"scope"?, "key", "value" (any JSON), "expected_rev"?}`,
				"lock":   "expected_rev must equal the current rev (0 = the key must not exist) or the answer is 409 with current_rev — this is how two sessions of one app avoid overwriting each other",
				"status": "400 bad key or missing value, 413 value over the size limit, 507 scope quota reached",
			},
			"POST /state": map[string]interface{}{
				"auth": "rw token",
				"body": `{"scope"?, "key", "entry" (any JSON), "expected_rev"?}`,
				"does": "appends entry to an array value; creates the array when the key is absent. A non-array value answers 409 — use PUT to replace it",
			},
			"DELETE /state": map[string]interface{}{
				"auth":   "rw token",
				"params": map[string]string{"scope": "optional", "key": "required"},
				"does":   "moves the value under .archive/ with a timestamp; nothing is ever hard-deleted. 404 when the key does not exist",
			},
			"GET /read": map[string]interface{}{
				"params": map[string]string{
					"platform": "github|gitee (default gitee)",
					"owner":    "string, required",
					"repo":     "string, required",
					"path":     "file path, required, supports subdirs",
					"branch":   "default main",
					"sha":      "1 = JSON mode returns the real sha + upstream size (needed for expected_sha); default omits it and uses lean raw mode on GitHub (sha empty)",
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
					"expected_sha": "optional optimistic lock: 409 on mismatch; the body carries the platform's reason",
					"issue":        "optional \"37\" or \"#37\": becomes the Issue: #37 trailer; your token's app/device are added by the server (registered tokens only) and any trailer you wrote yourself is replaced",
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
					"issue":    "optional \"37\" or \"#37\": Issue trailer on the append commit (registered tokens only)",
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
				"issue_gate":      "POST issue creation needs a source-registered token (see TOKEN_SOURCES_FILE in the operator docs): the server writes \"> source: <app> · device: <device>\" on the body's first line and adds the source:<app> label, overriding anything the client claimed; unregistered tokens get 403",
				"comment_stamp":   "POST /repos/{o}/{r}/issues/{n}/comments gets the same first-line source stamp for registered tokens (Gitee: owner-level path after rewrite). An unregistered token's comment is forwarded unstamped — it is not an approval and the protocol gate ignores it",
				"upstream_errors": "status preserved; body gets request_id + upstream_status injected (JSON) or wrapped (non-JSON)",
				"use_for":         "everything that is not a file or a git operation: issues, pull requests, releases, actions, search",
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
				"response":    "{\"ref\",\"count\",\"failed\",\"partial\",\"total_ms\",\"results\":[{path,status,sha,size,content?,error?}]}",
				"concurrency": "8 parallel upstream fetches",
			},
			"POST /ops/logs": "server ops (ops-scoped token only): {host:<alias>,lines:1-500,service:<unit>} -> journalctl tail; see /about protocol",
			"POST /ops/test": "server ops (ops-scoped token only): {host:<alias>,service:<unit>} -> is-active + MainPID",
			"GET /health":    "liveness, no auth; includes token_scopes {ro:n,rw:n,ops:n}",
		},
		"limits": map[string]string{
			"body":            fmt.Sprintf("%d MB", s.cfg.MaxBody/(1024*1024)),
			"proxy_mode":      "any endpoint accepts ?proxy=auto|direct|on (context-level): auto=GitHub via proxy/Gitee direct, direct=force no proxy (troubleshooting), on=force proxy; invalid values fall back to auto",
			"tls_retry":       "TLS handshake timeout env TLS_HANDSHAKE_TIMEOUT_SEC default 12s (was 5s); idempotent GET/HEAD retried once on network errors via UPSTREAM_RETRIES (default 2 tries) + UPSTREAM_RETRY_BACKOFF_MS (default 250); 4xx/5xx responses never retried. HTTP/2 explicitly disabled.",
			"path":            "no '/'-segment equal to '..' (percent-encoded %2e%2e decoded first); no scheme; upstream host is fixed per platform",
			"upstream_errors": "status preserved + X-Request-Id header + request_id + sanitized reason in body",
			"git_relay":       "at most 16 git exchanges in flight per token; beyond that the relay answers 429 with Retry-After",
			"sha_cache":       "write-path LRU 2000 entries TTL 5min; any 409/422 invalidates the entry; expected_sha bypasses the cache entirely",
			"batch":           "batch window 15s (timeout:true + completed items on elapsed); concurrency BATCH_CONCURRENCY default 8",
		},
	})
}
