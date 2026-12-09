package main

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestRotateReplacesRootTicket(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	root := issueApp(t, ops, admin, "doubao", "rw")

	status, out := call(t, ts, http.MethodPost, "/auth/token/rotate", root, nil)
	if status != http.StatusOK {
		t.Fatalf("rotate: status %d body %v", status, out)
	}
	newRoot, _ := out["token"].(string)
	if newRoot == "" {
		t.Fatal("rotate: no new token in response")
	}

	// The old root ticket stops working immediately.
	status, out = call(t, ts, http.MethodGet, "/state?scope=app:doubao", root, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("old root after rotate: status %d, want 401", status)
	}
	if out["error"] != "这张票已被吊销" {
		t.Errorf("old root message = %q", out["error"])
	}

	// The new root ticket is accepted on an everyday endpoint.
	status, _ = call(t, ts, http.MethodGet, "/about", newRoot, nil)
	if status != http.StatusOK {
		t.Fatalf("new root on /about: status %d, want 200", status)
	}
	status, _ = call(t, ts, http.MethodGet, "/state?scope=app:doubao", newRoot, nil)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		t.Fatalf("new root refused on /state: status %d", status)
	}
}

func TestRotateFailureKeepsOldTicket(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	root := issueApp(t, ops, admin, "doubao", "rw")

	// Point the registry at a read-only directory so the atomic registry
	// write fails after the new token is minted. The old ticket must not be
	// dropped before that write succeeds.
	dir := filepath.Dir(s.reg.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod read-only: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()

	status, out := call(t, ts, http.MethodPost, "/auth/token/rotate", root, nil)
	if status == http.StatusOK {
		t.Fatalf("expected rotate to fail, got 200: %v", out)
	}

	// The old ticket is still valid after the failed rotation.
	status, _ = call(t, ts, http.MethodGet, "/about", root, nil)
	if status != http.StatusOK {
		t.Fatalf("old ticket dead after failed rotate: status %d", status)
	}
}
