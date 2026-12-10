package main

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestIssuedTokenWorksAndIsNeverStoredInPlaintext(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)

	status, out := call(t, ops, http.MethodPost, "/admin/token/issue", admin,
		map[string]interface{}{"app": "personal-agent", "capability": "rw", "roles": []string{"deploy"}})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}
	tok, _ := out["token"].(string)
	if tok == "" {
		t.Fatal("no token returned")
	}
	if out["token_fp"] != fingerprint(hashToken(tok)) {
		t.Errorf("token_fp = %v, want the fingerprint of the issued token", out["token_fp"])
	}
	if shown, _ := out["shown_once"].(string); !strings.Contains(shown, "only time") {
		t.Errorf("shown_once = %q, want it to warn that this is the only copy", shown)
	}

	raw, err := os.ReadFile(s.cfg.RegistryFile)
	if err != nil {
		t.Fatalf("read registry: %v", err)
	}
	if strings.Contains(string(raw), tok) {
		t.Error("the registry holds the token plaintext")
	}

	_, about := call(t, ts, http.MethodGet, "/about", tok, nil)
	you, _ := about["you"].(map[string]interface{})
	if you["registered"] != true || you["app"] != "personal-agent" {
		t.Errorf("the issued token does not resolve to personal-agent: %v", you)
	}
}

func TestIssueRejectsBadInput(t *testing.T) {
	_, _, ops, admin := newTestServer(t)

	cases := []struct {
		name string
		body map[string]interface{}
		want int
	}{
		{"missing app", map[string]interface{}{"capability": "rw"}, http.StatusBadRequest},
		{"bad capability", map[string]interface{}{"app": "x", "capability": "root"}, http.StatusBadRequest},
		{"bad app name", map[string]interface{}{"app": "Bad App", "capability": "rw"}, http.StatusConflict},
		{"bad role", map[string]interface{}{"app": "x", "capability": "rw", "roles": []string{"Deploy"}}, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, out := call(t, ops, http.MethodPost, "/admin/token/issue", admin, tc.body)
			if status != tc.want {
				t.Errorf("status = %d, want %d (body %v)", status, tc.want, out)
			}
		})
	}

	// One token per APP: a second issue for the same app is refused.
	issueApp(t, ops, admin, "personal-agent", "rw")
	status, _ := call(t, ops, http.MethodPost, "/admin/token/issue", admin,
		map[string]interface{}{"app": "personal-agent", "capability": "rw"})
	if status != http.StatusConflict {
		t.Errorf("second token for the same app: status = %d, want 409", status)
	}
}

func TestRevokeStopsTheTokenForEveryCall(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "rw")

	if status, _ := call(t, ts, http.MethodGet, "/nope", tok, nil); status != http.StatusNotFound {
		t.Fatalf("before revoke: status = %d, want 404 (registered but unserved path)", status)
	}
	status, out := call(t, ops, http.MethodPost, "/admin/token/revoke", admin,
		map[string]interface{}{"app": "personal-agent", "confirm": "personal-agent"})
	if status != http.StatusOK {
		t.Fatalf("revoke: status = %d, want 200 (body %v)", status, out)
	}
	if out["revoked"] != "personal-agent" {
		t.Errorf("revoked = %v, want personal-agent", out["revoked"])
	}

	if status, _ := call(t, ts, http.MethodGet, "/nope", tok, nil); status != http.StatusUnauthorized {
		t.Errorf("after revoke: status = %d, want 401", status)
	}
	// /about still answers — it is how the app finds out it was revoked.
	_, about := call(t, ts, http.MethodGet, "/about", tok, nil)
	you, _ := about["you"].(map[string]interface{})
	if you["registered"] != false {
		t.Errorf("after revoke /about still reports the app as registered: %v", you)
	}

	if status, _ := call(t, ops, http.MethodPost, "/admin/token/revoke", admin,
		map[string]interface{}{"app": "personal-agent"}); status != http.StatusNotFound {
		t.Errorf("revoking twice: status = %d, want 404", status)
	}
}

func TestRevokeNeedsAnApp(t *testing.T) {
	_, _, ops, admin := newTestServer(t)
	if status, _ := call(t, ops, http.MethodPost, "/admin/token/revoke", admin,
		map[string]interface{}{}); status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", status)
	}
}
