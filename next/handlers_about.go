// handlers_about.go — /health and /about.
//
// /about is the one call an agent needs at session start: it answers "who am
// I" from what the server resolved (never from what the caller claims) and
// says what this build can do.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// aboutRecentEvents is how many of the current month's events /about carries
// inline: enough to see what just happened, small enough that a session start
// stays cheap. The full log is one call away.
const aboutRecentEvents = 10

// version is stamped at build time (-ldflags "-X main.version=...").
var version = "dev"

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"version": version,
		"apps":    len(s.reg.apps()),
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *server) handleAbout(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	id, _, ok := s.authenticate(r)
	s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusOK, "")

	q := r.URL.Query()
	owner := strings.TrimSpace(q.Get("owner"))
	repo := strings.TrimSpace(q.Get("repo"))
	if owner != "" || repo != "" {
		if owner == "" || repo == "" || !eventsSegRe.MatchString(owner) || !eventsSegRe.MatchString(repo) {
			s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusBadRequest, "bad owner or repo")
			writeErrID(w, rid, http.StatusBadRequest,
				"owner and repo must both be given and may only contain letters, digits, dot, underscore and hyphen: "+
					"GET /about?owner=Lumjiel&repo=agent-proxy")
			return
		}
	}

	you := map[string]interface{}{
		"registered": ok,
		"app":        id.App,
		"capability": string(id.Cap),
		"roles":      rolesOrEmpty(id.Roles),
	}
	if !ok {
		you["app"], you["capability"] = "", ""
		you["how"] = "this token is not registered as an APP: it can call /health and /about and nothing else. " +
			"Ask the operator for a token from POST /admin/token/issue."
	}

	resp := map[string]interface{}{
		"service": "agent-proxy",
		"layer":   "0 identity (#59) + 1 code space (#64) + 2 server space (#60) + 3 collaboration (#61) + 4 memory (#63)",
		"what_it_is": "A self-hosted credential broker. An APP holds one token for this server; the server holds the " +
			"real GitHub/Gitee credentials and injects them. The APP never sees them.",
		"you": you,

		"rotate_risk": "POST /auth/token/rotate lets whoever holds a valid root ticket replace it; for a legitimate holder this is a forced sign-out, and it grants no new capability.",

		"identity_model": map[string]interface{}{
			"app":        "permanent identity; one root token per APP, never expires, revocable",
			"capability": []string{"ro", "rw", "ops", "admin"},
			"roles":      "which classes of server this APP may touch; the vocabulary is defined by layer 2",
			"session":    "a root ticket can mint a 10-minute session ticket; sessions are in-memory, die on restart, and cannot mint more sessions or rotate the root",
			"no_device":  "there is no device field: the APP is the identity",
		},

		"auth": map[string]string{
			"header":  "Authorization: Bearer <token>",
			"basic":   "git sends the token as the HTTP password",
			"query":   "a token in the query string is never accepted — it would leak into logs",
			"unknown": "an unregistered, revoked or expired ticket gets 401 on everything except /health and /about",
		},

		"endpoints": aboutEndpoints(),

		"ops": map[string]interface{}{
			"listener": "POST /ops/exec, /admin/* and /ui/* are served on a separate port; the main port does not have them",
			"call":     `{"host": "gy-1", "cmd": "systemctl status sing-box", "timeout": 120}`,
			"returns":  "exit_code, stdout, stderr, duration_ms, truncated, timed_out",
			"limits":   "one command per call, timeout <= 600s, no interactive stdin, 1 MiB of output per stream",
			"boundary": "your roles decide which machines you may touch; what the command may do is decided on the machine (system user + sudo), not here",
			"deploy": map[string]string{
				"call":     `{"host": "nj-1", "project": "agent-proxy", "ref": "main"}`,
				"recipe":   "the machine reads /etc/agent-ops/deploy/<project>.recipe: where the code comes from, how it is built, what is replaced, which service is restarted, which health port answers, how the preflight runs",
				"rails":    "the machine refuses a ref that is not already merged, preflights the new build on a spare port, backs up, swaps atomically, restarts, then requires health and the expected version — and restores the previous file itself if any of that fails",
				"one_call": "the whole deployment is one host-side command, so a deploy that restarts this very service does not lose its caller and can still roll back",
				"answer":   "a non-zero exit_code comes with a note that says which of three things happened: the machine refused before touching anything, the machine rolled back by itself, or the connection dropped while the service restarted — in that last case the outcome is unknown, so check GET /health for the version",
			},
			"machines": machineList(s.hosts.list()),
		},

		"iron_rules": aboutIronRules(),

		"collab": map[string]interface{}{
			"start_work": []string{
				"GET /about?owner=<owner>&repo=<repo>   one call: who you are, what this build can do, the project file (goal, status, decisions, in_flight, next, blockers) and the last " + fmt.Sprint(aboutRecentEvents) + " events the server recorded for that project",
				"then: GET /state?scope=shared&prefix=apps/ (what other APPs say they are good at) and GET /state?scope=shared&key=inbox/<your app> (tasks someone handed to you)",
			},
			"write_at_key_moments": "after each meaningful step and each merged PR, update in_flight / next / decisions — small increments, never saved up for the end",
			"expected_rev":         "always send expected_rev when updating an existing key; a 409 means read, merge, retry",
			"claims":               s.claimSummary(),
			"events":               "the server appends objective events to shared/project/<owner>/<repo>/log-<YYYYMM> by itself; you do not write them — read them with GET /events?owner=<owner>&repo=<repo>",
		},

		"guide": map[string]string{
			"manual":  "GET /agents.md — the operating manual, served by this server so every project gets the same rules",
			"order":   "read it first, then the project's own AGENTS.md, which adds project detail and wins on conflict",
			"roadmap": "each project keeps one long-lived roadmap issue: the only place that says what comes next",
		},

		"memory": s.memoryBlock(id.App),

		"registered_apps": s.reg.apps(),
		"request_id":      rid,
	}

	if owner != "" {
		project, projectNote := s.aboutProject(owner, repo)
		resp["project"] = project
		if projectNote != "" {
			resp["project_note"] = projectNote
		}
		resp["recent_events"] = s.aboutRecent(owner, repo)
	}

	writeJSON(w, http.StatusOK, resp)
}

// aboutProject reads the shared project file for /about. It never fails the
// call: a missing or unreadable file comes back as null plus a note that says
// what to do, because /about is a session-start call and refusing to answer
// would cost more than an empty block.
func (s *server) aboutProject(owner, repo string) (interface{}, string) {
	key := fmt.Sprintf("project/%s/%s", owner, repo)
	rec, found, err := s.state.read(stateSharedScope, key)
	switch {
	case err != nil:
		return nil, "the project file could not be read: " + err.Error()
	case !found:
		return nil, "no project file at " + stateSharedScope + "/" + key + " yet; POST /admin/project/init creates it"
	}
	return map[string]interface{}{
		"value":      rec.Value,
		"key":        stateSharedScope + "/" + key,
		"rev":        rec.Rev,
		"updated_at": rec.UpdatedAt,
		"updated_by": rec.UpdatedBy.App,
	}, ""
}

// aboutRecent returns the last few events of the current month, oldest first,
// with the same key rules as GET /events (documented key first, older key as
// fallback).
func (s *server) aboutRecent(owner, repo string) map[string]interface{} {
	month := time.Now().UTC().Format("200601")
	out := map[string]interface{}{"month": month}
	rec, found, key, olderFound, err := s.readEventLog(owner, repo, month)
	out["key"] = stateSharedScope + "/" + key
	if olderFound {
		out["older_key"] = stateSharedScope + "/" + eventsLegacyKey(owner, repo, month)
	}

	events := make([]json.RawMessage, 0, aboutRecentEvents)
	switch {
	case err != nil:
		out["events"] = events
		out["note"] = "the event log could not be read: " + err.Error()
		return out
	case !found:
		out["events"] = events
		out["note"] = "no events were recorded for this month"
		return out
	case json.Unmarshal(rec.Value, &events) != nil:
		out["events"] = make([]json.RawMessage, 0)
		out["note"] = "the log key holds something that is not an event array; the server left it untouched"
		return out
	}

	total := len(events)
	truncated := total > aboutRecentEvents
	if truncated {
		events = events[total-aboutRecentEvents:]
	}
	out["events"] = events
	out["total"] = total
	out["truncated"] = truncated
	out["note"] = fmt.Sprintf("the last %d of this month's events, oldest first; the full log is GET /events?owner=%s&repo=%s&month=%s",
		len(events), owner, repo, month)
	return out
}

// machineList renders the machine table for /about: alias + role only. The
// address and the SSH user are the proxy's business, not the caller's.
func machineList(ms []machine) []map[string]string {
	out := make([]map[string]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, map[string]string{"host": m.Alias, "role": m.Role})
	}
	return out
}

func rolesOrEmpty(r []string) []string {
	if r == nil {
		return []string{}
	}
	return r
}

// aboutEndpoints is the one list of what this build serves. /about returns it
// as JSON and the overview page renders the same list, so a person and an
// agent can never be shown two different answers.
func aboutEndpoints() map[string]string {
	return map[string]string{
		"GET /":                      "this overview page, for people; the same document as GET /about, rendered",
		"GET /health":                "liveness + version + registered APP count",
		"GET /about":                 "this document; add ?owner=<owner>&repo=<repo> and it also carries that project's file and the last 10 events the server recorded for it, so a session starts with one call",
		"GET /hooks/pre-push":        "a pre-push hook with your own APP name already in it: install it once per clone and a commit without the Source-App / Issue trailers is refused before the push instead of after",
		"GET /agents.md":             "the operating manual for every agent: iron rules, the change workflow, branch and issue conventions, the gate. Project-specific additions live in that project's own AGENTS.md",
		"GET /client/ap":             "the `ap` client script itself, plain text; byte-identical to scripts/ap in the repo",
		"GET /client/git-credential": "standalone git credential helper sh script: host match is the gate, it never prints a ticket for another host",
		"GET /client/install":        "POSIX sh installer: drops `ap` into ~/.local/bin and the helper into ~/.config/agent-proxy, sets the global credential helper; idempotent, never prints the token",
		"GET|PUT|POST|DELETE /state": "key/value memory: scope shared or app:<you>; PUT replaces, POST appends to an array, DELETE archives",
		"GET /events":                "what the server itself recorded for one project: GET /events?owner=Lumjiel&repo=agent-proxy[&month=YYYYMM][&limit=N] — the last N objective events (merged PRs, issues opened and closed, pushed branches, project writes), oldest first. Best effort, not a ledger",
		"GET /recall":                "search memory by literal substring: hits carry a snippet and a pointer, never the whole value",
		"POST /claim":                "claim an issue atomically: 200 you got it, 409 someone else did",
		"POST /claim/release":        "give an issue back: only the holder or an admin token may release it; the claim is archived, never deleted",
		"POST /auth/token":           "root ticket mints a 10-minute session ticket; the session cannot mint more sessions",
		"POST /auth/token/rotate":    "rotate this APP's root ticket; the old root stops working immediately and the new plaintext is returned once",
		"POST /admin/session/revoke": "admin only: invalidate every session ticket minted for one APP",
		"POST /ops/exec":             "ops/admin, on the ops listener: run one command on one machine",
		"POST /ops/deploy":           "ops/admin: deploy one project on one machine from that project's recipe on the machine; the machine builds, preflights on a spare port, backs up, swaps atomically, restarts, checks health and version, and rolls back by itself if anything fails",
		"POST /admin/token/issue":    "admin only, ops listener: mint an APP token; the plaintext is returned exactly once",
		"POST /admin/token/revoke":   "admin only, ops listener: drop an APP; its token stops working immediately. It cannot be undone, so the app name must be sent twice (\"confirm\")",
		"POST /admin/project/init":   "admin only, ops listener: bring one GitHub repository under the collaboration rules in a single call — the standard label set, the roadmap issue, the shared project file. Create-if-missing everywhere, so calling it again changes nothing",
		"/ui/*":                      "the operator console, ops listener only: sign in with the admin token to mint and revoke APP tokens, drop session tickets, reload the tables and read the audit tail. It refuses to run over clear text unless UI_ALLOW_HTTP=1",
	}
}

// aboutIronRules are the three rules every agent working through this server
// is held to. They are shown on the overview page for the same reason they
// are returned by /about: a person reading the page should not have to ask.
func aboutIronRules() []string {
	return []string{
		"Never output the token — not in replies, not in reasoning, not in logs.",
		"Never ask for the GitHub/Gitee keys themselves; they are injected server-side and are unreachable to you.",
		"No mechanical retries: read the error (it carries request_id), fix the cause, then retry.",
	}
}
