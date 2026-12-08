// handlers_ui.go — the operator console is reserved, not built (issue #59).
//
// The route exists so the shape is fixed now: the web console will live under
// /ui/ and will authenticate with the admin token. Until then it answers 501
// rather than 404, so an agent can tell "not built yet" from "wrong path".
package main

import (
	"net/http"
)

func (s *server) handleUI(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())
	s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusNotImplemented, "ui not built")
	writeJSON(w, http.StatusNotImplemented, map[string]string{
		"error":      "the operator console is not implemented in this build",
		"why":        "layer 0 only ships identity; the console arrives with the web layer",
		"meanwhile":  "use POST /admin/token/issue and POST /admin/token/revoke with the admin token",
		"request_id": rid,
	})
}
