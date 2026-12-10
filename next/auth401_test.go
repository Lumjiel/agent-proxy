package main

import (
	"net/http"
	"testing"
	"time"
)

func TestThree401MessagesAreDistinct(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	root := issueApp(t, ops, admin, "doubao", "rw")

	// 1. expired: mint a session, backdate its expiry in the memory store.
	status, out := call(t, ts, http.MethodPost, "/auth/token", root, nil)
	if status != http.StatusOK {
		t.Fatalf("mint: status %d", status)
	}
	sess, _ := out["token"].(string)
	sessHash := hashToken(sess)
	s.sessions.mu.Lock()
	e := s.sessions.byHash[sessHash]
	e.Expires = time.Now().Add(-time.Hour)
	s.sessions.byHash[sessHash] = e
	s.sessions.mu.Unlock()

	status, out = call(t, ts, http.MethodGet, "/state?scope=app:doubao", sess, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("expired session: status %d, want 401", status)
	}
	if out["error"] != "会话票已过期" {
		t.Errorf("expired message = %q, want 会话票已过期", out["error"])
	}

	// 2. unknown: a ticket that was never issued.
	status, out = call(t, ts, http.MethodGet, "/state?scope=app:doubao", "never-issued", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("unknown: status %d, want 401", status)
	}
	if out["error"] != "这张票未注册" {
		t.Errorf("unknown message = %q, want 这张票未注册", out["error"])
	}

	// 3. revoked: issue a second APP, revoke it, its root ticket must read as
	// revoked rather than unknown.
	other := issueApp(t, ops, admin, "to-be-revoked", "rw")
	if status, _ := call(t, ops, http.MethodPost, "/admin/token/revoke", admin,
		map[string]interface{}{"app": "to-be-revoked", "confirm": "to-be-revoked"}); status != http.StatusOK {
		t.Fatalf("revoke: want 200")
	}
	status, out = call(t, ts, http.MethodGet, "/state?scope=app:doubao", other, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("revoked root: status %d, want 401", status)
	}
	if out["error"] != "这张票已被吊销" {
		t.Errorf("revoked message = %q, want 这张票已被吊销", out["error"])
	}
}

func TestSessionRevokeDropsAllSessionsForApp(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	root := issueApp(t, ops, admin, "doubao", "rw")

	status, out := call(t, ts, http.MethodPost, "/auth/token", root, nil)
	if status != http.StatusOK {
		t.Fatalf("mint: status %d body %v", status, out)
	}
	sess, _ := out["token"].(string)

	// The session is accepted before the revoke.
	status, _ = call(t, ts, http.MethodGet, "/state?scope=app:doubao", sess, nil)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		t.Fatalf("session refused before revoke: status %d", status)
	}

	if status, _ := call(t, ops, http.MethodPost, "/admin/session/revoke", admin,
		map[string]interface{}{"app": "doubao"}); status != http.StatusOK {
		t.Fatalf("session revoke: want 200")
	}

	// The revoked session is now refused.
	status, out = call(t, ts, http.MethodGet, "/state?scope=app:doubao", sess, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("revoked session: status %d, want 401", status)
	}
	if out["error"] != "会话票已过期" && out["error"] != "这张票已被吊销" {
		t.Errorf("revoked session message = %q", out["error"])
	}

	// A freshly minted session after the revoke works again.
	status, out = call(t, ts, http.MethodPost, "/auth/token", root, nil)
	if status != http.StatusOK {
		t.Fatalf("re-mint after revoke: status %d", status)
	}
	sess2, _ := out["token"].(string)
	status, _ = call(t, ts, http.MethodGet, "/state?scope=app:doubao", sess2, nil)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		t.Fatalf("fresh session refused after revoke: status %d", status)
	}
}
