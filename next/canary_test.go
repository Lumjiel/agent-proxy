package main

import (
	"net/http"
	"testing"
)

func TestRootMintOnlyCanaryPerApp(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	s.cfg.RootMintOnlyApps = map[string]bool{"doubao": true}

	root := issueApp(t, ops, admin, "doubao", "rw")
	other := issueApp(t, ops, admin, "personal-agent", "rw")

	// A restricted root ticket cannot hit an everyday endpoint.
	status, _ := call(t, ts, http.MethodGet, "/state?scope=app:doubao", root, nil)
	if status != http.StatusForbidden {
		t.Errorf("restricted root on /state: status %d, want 403", status)
	}

	// Minting a session stays allowed.
	status, out := call(t, ts, http.MethodPost, "/auth/token", root, nil)
	if status != http.StatusOK {
		t.Errorf("mint under canary: status %d body %v", status, out)
	}
	sess, _ := out["token"].(string)

	// Self-rotation stays allowed, otherwise the canary app locks itself out.
	status, _ = call(t, ts, http.MethodPost, "/auth/token/rotate", root, nil)
	if status != http.StatusOK {
		t.Errorf("rotate under canary: status %d, want 200", status)
	}

	// Session tickets are unaffected by the root restriction.
	status, _ = call(t, ts, http.MethodGet, "/state?scope=app:doubao", sess, nil)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		t.Errorf("session ticket blocked by canary: status %d", status)
	}

	// An APP outside the canary list keeps its normal access.
	status, _ = call(t, ts, http.MethodGet, "/state?scope=app:personal-agent", other, nil)
	if status == http.StatusForbidden || status == http.StatusUnauthorized {
		t.Errorf("non-canary app blocked: status %d", status)
	}
}

func TestRootMintOnlyGlobalRestrictsEveryApp(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	s.cfg.RootMintOnlyGlobal = true

	root := issueApp(t, ops, admin, "doubao", "rw")
	status, _ := call(t, ts, http.MethodGet, "/state?scope=app:doubao", root, nil)
	if status != http.StatusForbidden {
		t.Errorf("global canary: restricted root on /state: status %d, want 403", status)
	}
}
