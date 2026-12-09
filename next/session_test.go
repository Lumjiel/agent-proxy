package main

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
)

func TestSessionMintEquivalenceAndAuditKind(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	root := issueApp(t, ops, admin, "doubao", "rw")

	// A root ticket mints a 10-minute session ticket.
	status, out := call(t, ts, http.MethodPost, "/auth/token", root, nil)
	if status != http.StatusOK {
		t.Fatalf("mint session: status %d body %v", status, out)
	}
	sess, _ := out["token"].(string)
	if sess == "" {
		t.Fatal("mint session: no token in response")
	}
	if got := int(out["expires_in"].(float64)); got != 600 {
		t.Errorf("expires_in = %d, want 600", got)
	}
	if fp, _ := out["token_fp"].(string); fp == "" {
		t.Error("mint session: no token_fp")
	}

	// A session ticket is accepted on an everyday endpoint: it must not be
	// refused as an unknown or restricted credential.
	status, _ = call(t, ts, http.MethodGet, "/state?scope=app:doubao", sess, nil)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		t.Fatalf("session ticket refused on /state: status %d", status)
	}

	// A session ticket cannot mint another session (no infinite renewal).
	status, out = call(t, ts, http.MethodPost, "/auth/token", sess, nil)
	if status != http.StatusForbidden {
		t.Fatalf("session re-mint: status %d, want 403; body %v", status, out)
	}

	// The root ticket still works after minting.
	status, _ = call(t, ts, http.MethodGet, "/about", root, nil)
	if status != http.StatusOK {
		t.Fatalf("root ticket on /about: status %d", status)
	}

	// Audit carries ticket kind + fp8, never the plaintext.
	raw, err := os.ReadFile(s.cfg.AuditFile)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var sawRoot, sawSession, mintFpMatch bool
	for _, line := range splitLines(string(raw)) {
		if line == "" {
			continue
		}
		var rec map[string]interface{}
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec["ticket"] == "root" {
			sawRoot = true
		}
		if rec["ticket"] == "session" {
			sawSession = true
		}
		if rec["path"] == "/auth/token" && rec["status"].(float64) == 200 &&
			rec["fp"] == fingerprint(hashToken(sess)) {
			mintFpMatch = true
		}
	}
	if !sawRoot {
		t.Error("audit has no ticket=root line")
	}
	if !sawSession {
		t.Error("audit has no ticket=session line")
	}
	if !mintFpMatch {
		t.Error("mint line does not carry the minted session fingerprint")
	}
	if containsPlaintext(string(raw), root, sess) {
		t.Error("audit log holds a token plaintext")
	}
}

func splitLines(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == '\n' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(c)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func containsPlaintext(body string, tokens ...string) bool {
	for _, tok := range tokens {
		if tok != "" && containsStr(body, tok) {
			return true
		}
	}
	return false
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
