package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestTokenIsReadFromTheHeaderOnly(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/about?token=leaky", nil)
	if got := tokenFromRequest(req); got != "" {
		t.Errorf("query-string token = %q, want \"\" (a token in a URL is a leak)", got)
	}

	req = httptest.NewRequest(http.MethodGet, "/about", nil)
	req.Header.Set("Authorization", "Bearer abc123")
	if got := tokenFromRequest(req); got != "abc123" {
		t.Errorf("bearer token = %q, want abc123", got)
	}

	req = httptest.NewRequest(http.MethodGet, "/about", nil)
	req.SetBasicAuth("git", "abc123")
	if got := tokenFromRequest(req); got != "abc123" {
		t.Errorf("basic password = %q, want abc123", got)
	}
}

func TestAboutAnswersAnUnregisteredTokenAndSaysSo(t *testing.T) {
	_, ts, _, _ := newTestServer(t)

	status, out := call(t, ts, http.MethodGet, "/about", "stranger", nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (/about is how a stranger finds out it is a stranger)", status)
	}
	you, _ := out["you"].(map[string]interface{})
	if you == nil {
		t.Fatalf("/about has no you block: %v", out)
	}
	if you["registered"] != false {
		t.Errorf("you.registered = %v, want false", you["registered"])
	}
	if hint, _ := you["hint"].(string); !strings.Contains(hint, "/admin/token/issue") {
		t.Errorf("you.hint = %q, want it to name the way to get a token", hint)
	}
}

func TestAboutReportsTheServerResolvedIdentity(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "rw", "deploy", "proxy")

	_, out := call(t, ts, http.MethodGet, "/about", tok, nil)
	you, _ := out["you"].(map[string]interface{})
	if you == nil {
		t.Fatalf("/about has no you block: %v", out)
	}
	if you["registered"] != true || you["app"] != "personal-agent" || you["capability"] != "rw" {
		t.Errorf("you = %v, want registered personal-agent/rw", you)
	}
	roles, _ := you["roles"].([]interface{})
	if len(roles) != 2 || roles[0] != "deploy" || roles[1] != "proxy" {
		t.Errorf("you.roles = %v, want [deploy proxy]", you["roles"])
	}

	model, _ := out["identity_model"].(map[string]interface{})
	if model == nil || model["session"] == nil || model["no_device"] == nil {
		t.Errorf("identity_model must state the session model and no_device: %v", out["identity_model"])
	}
}

func TestAdminCallsNeedTheAdminCapability(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	rw := issueApp(t, ops, admin, "personal-agent", "rw")
	opsTok := issueApp(t, ops, admin, "deploy-bot", "ops")

	for _, tok := range []string{rw, opsTok} {
		status, out := call(t, ops, http.MethodPost, "/admin/token/issue", tok,
			map[string]interface{}{"app": "new-app", "capability": "ro"})
		if status != http.StatusForbidden {
			t.Errorf("token %q: status = %d, want 403 (body %v)", tok, status, out)
		}
	}
	for _, tok := range []string{"stranger", ""} {
		status, out := call(t, ops, http.MethodPost, "/admin/token/issue", tok,
			map[string]interface{}{"app": "new-app", "capability": "ro"})
		if status != http.StatusUnauthorized {
			t.Errorf("token %q: status = %d, want 401 (body %v)", tok, status, out)
		}
	}
	if apps := registeredAppsVia(t, ts, admin); len(apps) != 2 {
		t.Errorf("registered apps = %v, want exactly the two already issued", apps)
	}
}

// registeredAppsVia lists registered apps through /about.
func registeredAppsVia(t *testing.T, ts *httptest.Server, admin string) []interface{} {
	t.Helper()
	_, out := call(t, ts, http.MethodGet, "/about", admin, nil)
	apps, _ := out["registered_apps"].([]interface{})
	return apps
}

func TestUnregisteredTokenIsAuditedWithAFingerprintNotTheToken(t *testing.T) {
	s, ts, _, _ := newTestServer(t)

	if status, _ := call(t, ts, http.MethodGet, "/state", "stranger-token", nil); status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
	raw, err := os.ReadFile(s.cfg.AuditFile)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	line := string(raw)
	if strings.Contains(line, "stranger-token") {
		t.Error("the audit log holds a token plaintext")
	}
	if !strings.Contains(line, fingerprint(hashToken("stranger-token"))) {
		t.Errorf("audit line lacks the token fingerprint: %s", line)
	}
	if !strings.Contains(line, "auth-denied") {
		t.Errorf("audit line lacks the reason: %s", line)
	}
}

func TestBodyLargerThanTheLimitIsRefused(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	s.cfg.MaxBody = 16

	big := map[string]interface{}{"app": "x", "capability": "ro", "roles": []string{strings.Repeat("a", 512)}}
	status, _ := call(t, ops, http.MethodPost, "/admin/token/issue", admin, big)
	if status != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", status)
	}
}
