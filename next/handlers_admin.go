// handlers_admin.go — minting and revoking APP tokens (issue #59).
//
// Both calls need the admin capability. The plaintext of a freshly minted
// token is returned exactly once, in the response body; the server keeps only
// its sha256, so a lost token is replaced by revoking and re-issuing, never
// recovered.
package main

import (
	"net/http"
)

type issueRequest struct {
	App        string   `json:"app"`
	Capability string   `json:"capability"`
	Roles      []string `json:"roles"`
	// Allow is an optional source-IP allowlist (issue #60 §5). Empty means
	// "any source address"; a non-empty list is a closed set of CIDRs.
	Allow []string `json:"allow"`
}

type revokeRequest struct {
	App string `json:"app"`
	// Confirm must repeat the app name. Revoking cannot be undone — the APP
	// is locked out of every call until a new token is issued — so a mistyped
	// or half-filled request must not be able to do it.
	Confirm string `json:"confirm"`
}

func (s *server) handleTokenIssue(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())

	var req issueRequest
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
	if !validCapability(req.Capability) {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusBadRequest, "bad capability")
		writeErrID(w, rid, http.StatusBadRequest, "capability must be one of ro, rw, ops, admin")
		return
	}

	tok, err := newToken()
	if err != nil {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusInternalServerError, "mint failed")
		writeErrID(w, rid, http.StatusInternalServerError, "could not generate a token")
		return
	}
	hash := hashToken(tok)
	if err := s.reg.add(req.App, capability(req.Capability), req.Roles, req.Allow, hash); err != nil {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusConflict, err.Error())
		writeErrID(w, rid, http.StatusConflict, err.Error())
		return
	}
	s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusOK, "issued "+req.App+" fp="+fingerprint(hash))

	stored, _ := s.reg.entry(req.App)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"app":        req.App,
		"capability": string(stored.Cap),
		"roles":      rolesOrEmpty(stored.Roles),
		"allow":      rolesOrEmpty(stored.Allow),
		"token":      tok,
		"token_fp":   fingerprint(hash),
		"shown_once": "this is the only time the token is returned; the server stores only its sha256. " +
			"Store it now — a lost token is replaced by revoking and re-issuing, never recovered.",
		"request_id": rid,
	})
}

func (s *server) handleTokenRevoke(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())

	var req revokeRequest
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
	// Existence first: asking the operator to confirm a revoke of something
	// that is not registered would be asking a question with no answer.
	if _, known := s.reg.entry(req.App); !known {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusNotFound, "revoke unknown app")
		writeJSON(w, http.StatusNotFound, map[string]interface{}{
			"error":      "no APP by that name",
			"app":        req.App,
			"how":        "GET /about lists the registered APPs; POST /admin/token/issue mints a new one",
			"request_id": rid,
		})
		return
	}
	if req.Confirm != req.App {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusBadRequest, "revoke without confirm")
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error":      "revoking an APP cannot be undone",
			"app":        req.App,
			"how":        "send the app name twice: {\"app\":\"" + req.App + "\",\"confirm\":\"" + req.App + "\"}",
			"request_id": rid,
		})
		return
	}
	e, err := s.reg.remove(req.App)
	if err != nil {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusNotFound, err.Error())
		writeErrID(w, rid, http.StatusNotFound, err.Error())
		return
	}
	s.revoked.add(e.Hash)
	s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusOK, "revoked "+req.App+" fp="+fingerprint(e.Hash))

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"revoked":    req.App,
		"token_fp":   fingerprint(e.Hash),
		"effect":     "that token stops working immediately, for every call",
		"request_id": rid,
	})
}
