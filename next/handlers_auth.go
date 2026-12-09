// handlers_auth.go — short-lived session tickets and self-service rotation.
//
// Stage 2 (short tickets): an APP trades its permanent root ticket for a
// 10-minute session ticket. Session tickets are equivalent to the root for
// everyday endpoints, but cannot mint more sessions or rotate the root.
package main

import (
	"net/http"
)

// handleRotate rotates an APP's root ticket: the new ticket is minted and
// written to the registry before the old hash is dropped. If the write fails
// the old ticket keeps working. The new plaintext is returned exactly once.
func (s *server) handleRotate(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())
	kind := ticketKindFrom(r.Context())

	if kind == "session" {
		s.auditAuth(rid, id.App, r.Method, r.URL.Path, http.StatusForbidden,
			"session ticket may not rotate the root", kind, "")
		writeErrID(w, rid, http.StatusForbidden, "会话票不能轮换根票")
		return
	}

	tok, err := newToken()
	if err != nil {
		s.auditAuth(rid, id.App, r.Method, r.URL.Path, http.StatusInternalServerError,
			"rotate: mint failed", kind, "")
		writeErrID(w, rid, http.StatusInternalServerError, "could not mint a new ticket")
		return
	}
	newHash := hashToken(tok)
	old, err := s.reg.rotate(id.App, newHash)
	if err != nil {
		s.auditAuth(rid, id.App, r.Method, r.URL.Path, http.StatusConflict,
			"rotate failed: "+err.Error(), kind, "")
		writeErrID(w, rid, http.StatusConflict, err.Error())
		return
	}
	s.revoked.add(old.Hash)
	s.auditAuth(rid, id.App, r.Method, r.URL.Path, http.StatusOK,
		"root rotated", kind, fingerprint(newHash))

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"app":        id.App,
		"token":      tok,
		"token_fp":   fingerprint(newHash),
		"shown_once": "this is the only time the new root ticket is returned; the old ticket stops working immediately.",
		"request_id": rid,
	})
}

type sessionRevokeRequest struct {
	App string `json:"app"`
}

// handleSessionRevoke invalidates every session ticket minted for an APP.
// Root and admin tickets are unaffected; only the short-lived sessions die.
func (s *server) handleSessionRevoke(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())

	var req sessionRevokeRequest
	if status, err := s.readJSONBody(r, &req); err != nil {
		s.audit(rid, id.App, r.Method, r.URL.Path, status, "bad body")
		writeErrID(w, rid, status, err.Error())
		return
	}
	if req.App == "" {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusBadRequest, "missing app")
		writeErrID(w, rid, http.StatusBadRequest, "app is required")
		return
	}
	s.sessions.revokeApp(req.App)
	s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusOK, "sessions revoked "+req.App)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"revoked":    req.App,
		"effect":     "every session ticket for this APP stops working immediately",
		"request_id": rid,
	})
}

// handleAuthToken mints a session ticket from the caller's root ticket.
// Session tickets are refused here: otherwise a session could renew itself
// forever, which defeats the short-ticket model.
func (s *server) handleAuthToken(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())
	kind := ticketKindFrom(r.Context())

	if kind == "session" {
		s.auditAuth(rid, id.App, r.Method, r.URL.Path, http.StatusForbidden,
			"session ticket may not mint a session", kind, "")
		writeErrID(w, rid, http.StatusForbidden, "会话票不能再换新会话票")
		return
	}

	tok, hash, exp, err := s.sessions.mint(id)
	if err != nil {
		s.auditAuth(rid, id.App, r.Method, r.URL.Path, http.StatusInternalServerError,
			"mint session failed", kind, "")
		writeErrID(w, rid, http.StatusInternalServerError, "could not mint a session ticket")
		return
	}
	s.auditAuth(rid, id.App, r.Method, r.URL.Path, http.StatusOK,
		"session minted", kind, fingerprint(hash))

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"app":        id.App,
		"token":      tok,
		"expires_in": int(sessionTTL.Seconds()),
		"expires_at": exp.UTC().Format("2006-01-02T15:04:05Z"),
		"token_fp":   fingerprint(hash),
		"request_id": rid,
	})
}
