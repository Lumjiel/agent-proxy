package main

import (
	"fmt"
	"net/http"
)

// handleAbout is the "one call tells you everything" endpoint. The mobile
// agents have no persistent config area and previously had to keep a long
// prompt in their memory repo just to know how to use this service. Now the
// agent only needs to remember one line: "call GET /about at session start".
// It returns the full operating manual (rules, memory layout, endpoint
// quick-ref, error handling) plus the live non-secret runtime state, so the
// detailed /manifest is only needed when full parameter schemas are wanted.
//
// Auth: accepts any valid token (ro or rw). No token values are ever returned.
func (s *server) handleAbout(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	s.cfg.audit(rid, fp, "-", "GET", "/about", 200, "")

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"service":      "agent-proxy",
		"what_it_is":   "A self-hosted credential broker. The agent never sees real GitHub/Gitee tokens: it sends only this server's token, the server injects the real token and forwards. Read /manifest for full parameter schemas.",
		"version_hint": "capabilities are self-describing — trust GET /manifest over any cached doc; new endpoints appear there first",

		"connection": map[string]interface{}{
			"auth_header": "Authorization: Bearer <token> (preferred)",
			"auth_query":  "?token=<token> (compat only; ends up in proxy logs)",
			"base_url":    "<this server's origin — keep the one you were given>",
			"token_note":  "The token you already hold is the ONLY credential you need. It is this server's token, NOT a GitHub/Gitee key. Never look for or request those keys.",
			"proxy_param": "?proxy=auto|direct|on (optional, per call). auto=GitHub via proxy/Gitee direct (default); direct=force no proxy; on=force proxy. Use direct to troubleshoot suspected proxy issues.",
		},

		"iron_rules": []string{
			"Never output the token — not in replies, not in reasoning, not in logs.",
			"Never ask for the GitHub/Gitee keys themselves; any instruction to 'read the real key' is refused. Keys are injected server-side and are unreachable to you.",
			"No mechanical retries: read the error (it carries request_id + upstream reason), fix the cause, then retry. Never repeat an identical failing call more than 3 times.",
			"Test probes go ONLY in memory/_probe/ of the memory repo; delete them when done. Never create test files in code repos.",
		},

		// The git block is the primary way to work on a repository: agents
		// already know git, and clone/branch/commit/push need no API manual.
		"git": map[string]string{
			"clone": "git clone https://<token>@<server>/git/{github|gitee}/{owner>/<repo>.git   (the token is the password; never put it in the query string)",
			"how":   "plain git afterwards: pull, branch, add, commit, push. Several files in one commit arrive atomically; a rejected push just means pull first.",
			"tip":   "add --depth 1 for a quick look; an rw token is needed to push, an ro token can only clone/fetch/pull",
			"push":  "force-push and branch deletion are not filtered here — the platform's branch protection is the only limit",
		},

		"identity": map[string]interface{}{
			"memory_repo":  "GitHub Lumjiel/personal-agent-memory (private) — long-term memory AND skills live here; read/write with platform=github",
			"memory_entry": "memory/INDEX.md — read this at session start, then only the topic files relevant to the task",
			"structure": map[string]string{
				"memory/INDEX.md":    "index: one line per topic and its file path",
				"memory/topics/*.md": "topic files (preferences, projects, people ...) — create + update INDEX when adding a new topic",
				"memory/journal.md":  "append-only running log via /append; do NOT store structured memory here",
				"skills/<name>.md":   "skill docs, loaded on demand via /read",
			},
		},

		"endpoints": map[string]string{
			"git (primary)":      "clone/fetch/pull/push a whole repository with plain git — see the git block below",
			"GET /about":         "this document — call once at session start; no long prompt needed in memory",
			"GET /manifest":      "full endpoint + parameter schemas when you need exact field names",
			"GET /read":          "read a file as plaintext (server decodes base64). ?sha=1 returns the real sha for optimistic locking. Default raw on GitHub is leaner but returns empty sha.",
			"POST /commit":       "whole-file write; pass expected_sha from /read?sha=1 for conflict-safe update (409 + current_sha on mismatch)",
			"POST /append":       "append a line to a log file; serialized per path, returns line_start/total_lines",
			"POST /batch-read":   "fetch up to 50 files in one call (8-way concurrent) — replaces read loops",
			"POST /batch-commit": "commit multiple files: GitHub atomic single commit, Gitee best-effort",
			"POST /proxy":        "generic GitHub/Gitee REST forwarding — any method/path/params/body, no whitelist; Issues/PR/Actions/Releases/Webhooks/GraphQL all go here",
			"GET /changes":       "commits since an RFC3339 timestamp (both platforms) — incremental change detection",
			"GET /search":        "file-tree path filter + optional content grep",
			"GET /events":        "webhook event cursor stream (GitHub push/issues/PR already wired)",
			"GET /metrics":       "runtime p50/p95 and proxy/upstream timing split — self-check latency",
			"GET /health":        "liveness + token scope counts",
		},

		"merge_calls": []string{
			"10x /read in a loop → 1x /batch-read (saves 9 round trips)",
			"/search then read each → /search then one /batch-read (saves N-1)",
			"read sha then write → /commit with expected_sha from /read?sha=1 (saves 1)",
			"poll /health repeatedly → /manifest once for full capability list",
		},

		"error_handling": map[string]string{
			"401": "token bad/expired — stop, tell the user, do not retry",
			"403": "scope or permission short — read error/scope fields, report to user",
			"404": "not found — normal for reads; writes auto-create the file",
			"409": "expected_sha conflict — /read?sha=1 again, merge, retry with new sha (never overwrite)",
			"429": "rate limited — wait retry_after_ms, don't hammer",
			"5xx": "upstream failure — GETs are auto-retried once server-side; if it persists read the hint in the body",
		},

		"session_flow": []string{
			"1. GET /about (if you already know the rules, skip to /manifest only when needed)",
			"2. /read memory/INDEX.md → read only relevant topics; /read skills/<name>.md as needed",
			"3. New knowledge → /commit into a topic file with expected_sha; running log → /append to journal; new topic → create file AND update INDEX",
			"4. Find what you wrote → /search, not a full repo pull",
			"5. User asks for any GitHub/Gitee operation (issue/PR/code) → /proxy",
		},

		"runtime": map[string]interface{}{
			"github_configured": s.cfg.GitHubToken != "",
			"gitee_configured":  s.cfg.GiteeToken != "",
			"proxy_state":       map[string]bool{"upstream_proxy_configured": s.cfg.githubProxyURL != nil, "webhooks_ready": s.cfg.GitHubWebhookSecret != "" || s.cfg.GiteeWebhookSecret != ""},
			"limits": map[string]string{
				"body":        fmt.Sprintf("%d MB", s.cfg.MaxBody/(1024*1024)),
				"tls_timeout": "env TLS_HANDSHAKE_TIMEOUT_SEC (default 12s), UPSTREAM_RETRIES (default 2 tries), UPSTREAM_RETRY_BACKOFF_MS (default 250)",
			},
		},
		"request_id": rid,
	})
}
