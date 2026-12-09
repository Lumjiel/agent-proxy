// handlers_guide.go — the operating manual the server hands to every agent.
// The rules live here rather than being copied into each repository, so one
// change reaches every project that works through this proxy.
//
// GET /agents.md returns the manual as plain markdown. It is deliberately
// project-agnostic: anything specific to one repository belongs in that
// repository's own AGENTS.md, which the agent reads as well.
package main

import (
	_ "embed"
	"io"
	"net/http"
)

//go:embed agents_guide.md
var agentGuide string

// handleGuide serves the manual. No token is needed: it carries no secret and
// no project detail, and an agent that cannot authenticate still has to know
// the rules before it can fix its own authentication.
func (s *server) handleGuide(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeErrID(w, rid, http.StatusMethodNotAllowed, "the manual is read-only: use GET")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	// The manual changes with the binary, so a copy cached by a proxy must be
	// revalidated rather than served stale for a day.
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, agentGuide)
}
