// handlers_about.go — /health and /about.
//
// /about is the one call an agent needs at session start: it answers "who am
// I" from what the server resolved (never from what the caller claims) and
// says what this build can do.
package main

import (
	"net/http"
	"time"
)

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

	you := map[string]interface{}{
		"registered": ok,
		"app":        id.App,
		"capability": string(id.Cap),
		"roles":      rolesOrEmpty(id.Roles),
	}
	if !ok {
		you["app"], you["capability"] = "", ""
		you["hint"] = "this token is not registered as an APP: it can call /health and /about and nothing else. " +
			"Ask the operator for a token from POST /admin/token/issue."
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"service": "agent-proxy",
		"layer":   "0 identity (issue #59); layers 1-4 land in later builds",
		"what_it_is": "A self-hosted credential broker. An APP holds one token for this server; the server holds the " +
			"real GitHub/Gitee credentials and injects them. The APP never sees them.",
		"you": you,

		"identity_model": map[string]interface{}{
			"app":        "permanent identity; one token per APP, never expires, revocable",
			"capability": []string{"ro", "rw", "ops", "admin"},
			"roles":      "which classes of server this APP may touch; the vocabulary is defined by layer 2",
			"no_session": "there is no session token: an APP's identity is the same in every conversation",
			"no_device":  "there is no device field: the APP is the identity",
		},

		"auth": map[string]string{
			"header":  "Authorization: Bearer <token>",
			"basic":   "git sends the token as the HTTP password",
			"query":   "a token in the query string is never accepted — it would leak into logs",
			"unknown": "an unregistered token gets 403 on everything except /health and /about",
		},

		"endpoints": map[string]string{
			"GET /health":              "liveness + version + registered APP count",
			"GET /about":               "this document",
			"POST /admin/token/issue":  "admin only: mint an APP token; the plaintext is returned exactly once",
			"POST /admin/token/revoke": "admin only: drop an APP; its token stops working immediately",
			"/ui/*":                    "reserved for the operator console; returns 501 in this build",
		},

		"iron_rules": []string{
			"Never output the token — not in replies, not in reasoning, not in logs.",
			"Never ask for the GitHub/Gitee keys themselves; they are injected server-side and are unreachable to you.",
			"No mechanical retries: read the error (it carries request_id), fix the cause, then retry.",
		},

		"registered_apps": s.reg.apps(),
		"request_id":      rid,
	})
}

func rolesOrEmpty(r []string) []string {
	if r == nil {
		return []string{}
	}
	return r
}
