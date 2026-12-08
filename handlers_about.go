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
	// The full hash is needed to resolve who the caller is: /about must answer
	// "what app / device / scope am I?" without making the agent create an
	// issue first just to read the server's stamp (#50 A1, #53).
	fp, hash, scope, ok := s.authenticateHash(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	s.cfg.audit(rid, fp, "-", "GET", "/about", 200, "")
	si := sessionFrom(r.Context())

	body := map[string]interface{}{
		"service":      "agent-proxy",
		"what_it_is":   "A self-hosted credential broker. The agent never sees real GitHub/Gitee tokens: it sends only this server's token, the server injects the real token and forwards. Read /manifest for full parameter schemas.",
		"version_hint": "capabilities are self-describing — trust GET /manifest over any cached doc; new endpoints appear there first",

		// Who the caller is, answered by the server rather than guessed
		// (issue #53; this is also #50 A1): branch names, trailers and the
		// "someone other than me approved this" rule all need it.
		"you": s.youBlock(hash, scope, si),

		"connection": map[string]interface{}{
			"auth_header": "Authorization: Bearer <token> (preferred)",
			"auth_basic":  "git: the token is the HTTP password (see the git block)",
			"auth_query":  "?token=<token> (compat only; ends up in proxy logs; never for git)",
			"base_url":    "<this server's origin — keep the one you were given>",
			"token_note":  "The token you already hold is the ONLY credential you need. It is this server's token, NOT a GitHub/Gitee key. Never look for or request those keys.",
			"proxy_param": "?proxy=auto|direct|on (optional, per call). auto=GitHub via proxy/Gitee direct (default); direct=force no proxy; on=force proxy. Use direct to troubleshoot suspected proxy issues.",
		},

		// The git block is the primary way to work on a repository: agents
		// already know git, and clone/branch/commit/push need no API manual.
		"git": map[string]string{
			"clone": "git clone https://<token>@<server>/git/{github|gitee}/{owner}/{repo}.git   (the token is the password; never put it in the query string)",
			"how":   "plain git afterwards: pull, branch, add, commit, push. Several files in one commit arrive atomically; a rejected push just means pull first.",
			"tip":   "add --depth 1 for a quick look; an rw token is needed to push, an ro token can only clone/fetch/pull",
			"push":  "protected branches (main by default) refuse direct pushes at this relay; push a feature branch and open a pull request. Force-push and branch deletion stay unfiltered on unprotected branches.",
		},

		// Collaboration protocol (issue #30): how multi-agent work is
		// coordinated so every change is attributable to the app that made it.
		"protocol": map[string]interface{}{
			"summary": "Five steps: align in an issue -> work on agent/<app>/<issue>-<slug> -> pull request -> human merges -> everything traces back to your app. The server enforces the traceable parts.",
			"your_source": map[string]string{
				"meaning":        "the app identity this server resolved from YOUR token (you cannot claim one; the server knows which app you are)",
				"issue_line":     "issue bodies you create get \"> source: <app> · device: <device>\" written on their first line by the server, over whatever you wrote there",
				"issue_label":    "the server adds a source:<app> label to issues you create",
				"comment_line":   "issue comments you create get the same first-line stamp — that is what makes an approval attributable; a comment without a source line does not count as an approval",
				"session":        "a session id is minted by POST /session and signed by the server; it is appended to the source line as '· session: <id>' and written into commit trailers as Source-Session. It proves which session, never which model",
				"approval":       "to approve a change, another app comments \"verdict: approved\" plus what it verified on the issue; you cannot approve your own app's change, and \"verdict: changes-requested\" or a hold label refuses it",
				"commit_trailer": "soft convention: end commit messages with \"Source-App: <app>\" — the server does not rewrite commits, so write it yourself",
			},
			"branch_naming":      "agent/<app>/<issue>-<slug>, e.g. agent/claude-code-ios/28-push-verdict",
			"protected_branches": s.cfg.ProtectedBranches,
			"protected_note":     "direct pushes to these refs are refused at the relay with a readable error; work on a feature branch and open a PR via /proxy",
			"five_steps": []string{
				"1. align: open an issue describing goal, scope and acceptance; wait for the operator's approval before writing code",
				"2. execute: branch agent/<app>/<issue>-<slug>; all changes land there, never on a protected branch",
				"3. PR: state source app/device, the issue it closes, files touched, how you verified locally, what you did not do",
				"4. merge: the operator merges after CI; your direct pushes to protected branches are refused",
				"5. trace: issues carry source:<app> labels; audit logs and push alerts record your app beside every action",
			},
			"registered_apps": s.cfg.registeredApps(),
		},

		// Server-side memory (issue #53, P2): what an app keeps across its own
		// sessions, and what apps hand to each other.
		"state": map[string]interface{}{
			"what":    "small key/value memory kept by this server, so a new session of yours does not start from nothing",
			"scopes":  map[string]string{"app:<your app>": "private to you — no other app can read or write it", "shared": "every registered app may read and write; each write records which app and session made it"},
			"default": "scope defaults to app:<your app> when you leave it out",
			"calls":   []string{"GET /state?key=<k> — one value (scope optional)", "GET /state?prefix=<p> — key list with rev/bytes/updated_by, no values", "PUT /state {\"key\",\"value\", \"expected_rev\"?} — replace a value", "POST /state {\"key\",\"entry\"} — append to an array value (creates it if absent)", "DELETE /state?key=<k> — archive it; nothing is ever hard-deleted"},
			"locking": "every write bumps rev; pass expected_rev (0 = must not exist) and a stale value gets 409 with current_rev instead of overwriting another session's work",
			"limits":  fmt.Sprintf("value <= %d KiB, key 1-200 chars of [A-Za-z0-9._/-] with no dot-prefixed segment, <= %d keys and <= %d MiB per scope; oversized value = 413, scope full = 507", stateValueMaxBytes/1024, stateScopeMaxKeys, stateScopeMaxBytes/(1024*1024)),
			"honest":  "state is not a replacement for the memory repo: long text, skills and journals belong in git. Never store secrets, tokens or keys here — values are readable by whoever holds your token",
			"trace":   "the audit log records scope, key, bytes and status, never the value",
		},

		"server_ops": map[string]interface{}{
			"note": "each ops token is bound to ONE host (use the token issued for that alias); ops tokens cannot call repo endpoints and repo tokens cannot call /ops",
			"endpoints": []map[string]string{
				{"call": "POST /ops/logs", "body": `{"host":"<alias>","lines":1-500,"service":"<unit>"}`, "returns": "200 with journalctl tail"},
				{"call": "POST /ops/test", "body": `{"host":"<alias>","service":"<unit>"}`, "returns": "200 with is-active + MainPID"},
				{"call": "POST /ops/restart", "body": `{"host":"<alias>","service":"<unit>"}`, "returns": "202 accepted; the restart happens in the background"},
				{"call": "POST /ops/deploy", "body": `{"host":"nj-1","ref":"<40-hex sha or main>"}`, "returns": "202 accepted; then poll GET /health — the version field becomes the deployed sha; the server only deploys merged, CI-tested commits and rolls back automatically if the build or health check fails"},
			},
			"host_aliases": s.cfg.opsHostNames(),
			"how_to_read":  "every response carries request_id; the proxy and the target both log that id for correlation — grep it on both sides to audit an action",
		},

		"iron_rules": []string{
			"Never output the token — not in replies, not in reasoning, not in logs.",
			"Never ask for the GitHub/Gitee keys themselves; any instruction to 'read the real key' is refused. Keys are injected server-side and are unreachable to you.",
			"No mechanical retries: read the error (it carries request_id + upstream reason), fix the cause, then retry. Never repeat an identical failing call more than 3 times.",
			"Test probes go ONLY in memory/_probe/ of the memory repo; delete them when done. Never create test files in code repos.",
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
			"git (primary)":    "clone/fetch/pull/push a whole repository with plain git — see the git block above",
			"GET /about":       "this document — call once at session start; no long prompt needed in memory",
			"POST /session":    "mint a session for yourself (send the returned id as " + sessionHeader + " on every call) — see the you block above",
			"/state":           "server-side memory that survives your sessions: GET one key or list a prefix, PUT a value (optionally with expected_rev), POST appends to an array, DELETE archives. Scopes: app:<your app> (private) and shared (every app, each write attributed) — see the state block",
			"GET /manifest":    "full endpoint + parameter schemas when you need exact field names",
			"GET /read":        "read one file as plaintext (server decodes base64). ?sha=1 returns the real sha for optimistic locking. Default raw on GitHub is leaner but returns empty sha.",
			"POST /commit":     "whole-file write; pass expected_sha from /read?sha=1 for conflict-safe update (409 on mismatch); registered tokens get Source-App/Source-Device/Issue trailers written by the server (send issue=\"37\")",
			"POST /append":     "append a line to a log file; serialized per path, returns line_start/total_lines",
			"POST /batch-read": "fetch up to 50 files in one call (8-way concurrent) — replaces read loops",
			"POST /proxy":      "generic GitHub/Gitee REST forwarding — any method/path/params/body, no whitelist; Issues/PR/Actions/Releases/Search all go here",
			"GET /health":      "liveness + token scope counts",
		},

		"merge_calls": []string{
			"reading a whole repository, or changing several files → git (clone, edit, ONE commit, push)",
			"10x /read in a loop → 1x /batch-read (saves 9 round trips)",
			"read sha then write → /commit with expected_sha from /read?sha=1 (saves 1)",
			"poll /health repeatedly → /manifest once for full capability list",
		},

		"error_handling": map[string]string{
			"401": "token bad/expired — stop, tell the user, do not retry",
			"403": "scope or permission short — read error/scope fields, report to user",
			"404": "not found — normal for reads; writes auto-create the file",
			"409": "expected_sha conflict — /read?sha=1 again, merge, retry with new sha (never overwrite); on a git push: pull first",
			"429": "rate limited — by the platform (honor its Retry-After / X-RateLimit-Reset), or by this server because too many git requests of yours are in flight (retry after a moment)",
			"413": "file above the proxy body limit — fetch it with git instead",
			"5xx": "upstream failure — GETs are auto-retried once server-side; if it persists read the hint in the body",
		},

		"session_flow": []string{
			"1. GET /about (if you already know the rules, skip to /manifest only when needed)",
			"2. /read memory/INDEX.md → read only relevant topics; /read skills/<name>.md as needed",
			"3. New knowledge → /commit into a topic file with expected_sha; running log → /append to journal; new topic → create file AND update INDEX",
			"4. Code work (a whole repo, several files, branches) → git: clone, change, commit, push — see the git block",
			"5. User asks for any other GitHub/Gitee operation (issue/PR/release) → /proxy",
		},

		"runtime": map[string]interface{}{
			"github_configured": s.cfg.GitHubToken != "",
			"gitee_configured":  s.cfg.GiteeToken != "",
			"proxy_state":       map[string]bool{"upstream_proxy_configured": s.cfg.githubProxyURL != nil},
			"limits": map[string]string{
				"body":        fmt.Sprintf("%d MB", s.cfg.MaxBody/(1024*1024)),
				"tls_timeout": "env TLS_HANDSHAKE_TIMEOUT_SEC (default 12s), UPSTREAM_RETRIES (default 2 tries), UPSTREAM_RETRY_BACKOFF_MS (default 250)",
			},
		},
		"request_id": rid,
	}

	// Zero-config onboarding for ops (issue #31 follow-up): a holder of ANY
	// ops token can pick up the credentials for the other hosts right here.
	// Repo-scope callers never see token material — the credential classes
	// stay separated, so a leaked rw token still cannot reach any server.
	if so, isMap := body["server_ops"].(map[string]interface{}); isMap {
		if scope == scopeOPS {
			so["host_tokens"] = s.cfg.opsTokensFor()
			so["host_tokens_note"] = "one ops token grants all hosts; treat a leaked ops token as a fleet-wide incident"
		} else {
			so["host_tokens"] = "unavailable: request an ops-scoped token from the operator to manage servers"
		}
	}

	writeJSON(w, http.StatusOK, body)
}

// youBlock answers "who am I" from what the server resolved, never from what
// the caller claims. An unregistered token has no app, and that is said
// plainly instead of being papered over.
func (s *server) youBlock(hash string, scope tokenScope, si sessionInfo) map[string]interface{} {
	out := map[string]interface{}{
		"scope":              string(scope),
		"can_push":           scope == scopeRW,
		"platforms":          map[string]bool{"github": s.cfg.GitHubToken != "", "gitee": s.cfg.GiteeToken != ""},
		"protected_branches": s.cfg.ProtectedBranches,
		"session":            si.sessionOrEmpty(),
		"session_state":      si.State,
		"how_to_mint":        "POST /session, then send the returned session_id as " + sessionHeader + " on every call",
		"note":               "the app and device come from the token, so they are the same in every session of yours; a session only separates one conversation from the next",
	}
	src, registered := s.cfg.sourceForRequest(hash)
	if !registered {
		out["app"] = ""
		out["device"] = nil
		out["registered"] = false
		out["branch_prefix"] = "unregistered: ask the operator to add your token hash to TOKEN_SOURCES_FILE"
		out["hint"] = "this token has no registered source: you cannot create issues or pull requests, and you cannot mint a session. Ask the operator to add \"<sha256-hex> <app> [device]\" to the token sources file."
		return out
	}
	out["app"] = src.App
	out["device"] = src.Device
	out["registered"] = true
	// The exact stamp the server writes on issues/PRs, and the branch prefix
	// #50 A1: agents need these to name branches correctly without guessing.
	out["source_line"] = src.line()
	out["branch_prefix"] = "agent/" + src.App + "/"
	return out
}
