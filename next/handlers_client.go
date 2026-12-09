// handlers_client.go — the client-side scripts the broker hands out to a fresh
// container: `ap`, the git credential helper, and the installer. They carry no
// secret, so like /agents.md they are served without a token.
package main

import (
	"io"
	"net/http"

	clientassets "agent-proxy"
)

type clientAsset struct {
	body        string
	contentType string
}

// clientAssets maps the public path to its embedded bytes. The bytes are the
// repo's scripts/ files verbatim; the embed package is the only copy.
var clientAssets = map[string]clientAsset{
	"/client/ap":             {clientassets.Ap, "text/plain; charset=utf-8"},
	"/client/git-credential": {clientassets.GitCredential, "text/plain; charset=utf-8"},
	"/client/install":        {clientassets.Install, "text/plain; charset=utf-8"},
}

// handleClient serves one embedded client script. No token: an agent that has
// not authenticated yet still has to be able to install the tooling.
func (s *server) handleClient(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	asset, ok := clientAssets[r.URL.Path]
	if !ok {
		s.handleUnknown(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeErrID(w, rid, http.StatusMethodNotAllowed, "client scripts are read-only: use GET")
		return
	}
	w.Header().Set("Content-Type", asset.contentType)
	w.Header().Set("Content-Disposition", "inline")
	// The script changes with the binary, so a proxy must not serve a stale copy.
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, asset.body)
}
