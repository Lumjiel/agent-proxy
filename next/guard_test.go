package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAllowlistIsOffByDefaultAndClosedWhenSet(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)

	// No allow field: any source address is fine.
	open := issueApp(t, ops, admin, "open-app", "rw")
	if status, _ := call(t, ts, http.MethodGet, "/state", open, nil); status != http.StatusNotFound {
		t.Errorf("app without an allowlist: status = %d, want 404 (registered, path unserved)", status)
	}

	// An allowlist that does not cover the caller.
	status, out := call(t, ops, http.MethodPost, "/admin/token/issue", admin,
		map[string]interface{}{"app": "closed-app", "capability": "rw", "allow": []string{"10.0.0.0/8"}})
	if status != http.StatusOK {
		t.Fatalf("issue closed-app: status = %d (body %v)", status, out)
	}
	closed, _ := out["token"].(string)
	if allow, _ := out["allow"].([]interface{}); len(allow) != 1 || allow[0] != "10.0.0.0/8" {
		t.Errorf("allow = %v, want the canonical CIDR", out["allow"])
	}

	status, out = call(t, ts, http.MethodGet, "/state", closed, nil)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %v)", status, out)
	}
	if out["source"] != "127.0.0.1" {
		t.Errorf("source = %v, want 127.0.0.1", out["source"])
	}

	// An allowlist that covers the caller.
	_, out = call(t, ops, http.MethodPost, "/admin/token/issue", admin,
		map[string]interface{}{"app": "local-app", "capability": "rw", "allow": []string{"127.0.0.1"}})
	local, _ := out["token"].(string)
	if status, _ := call(t, ts, http.MethodGet, "/state", local, nil); status != http.StatusNotFound {
		t.Errorf("app allowed from loopback: status = %d, want 404", status)
	}
}

func TestForwardedForIsIgnoredUnlessTrusted(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	_, out := call(t, ops, http.MethodPost, "/admin/token/issue", admin,
		map[string]interface{}{"app": "closed-app", "capability": "rw", "allow": []string{"10.0.0.0/8"}})
	tok, _ := out["token"].(string)

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/state", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Forwarded-For", "10.1.2.3")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("with TRUST_XFF off, a client-written header must not grant access: status = %d, want 403", resp.StatusCode)
	}

	s.cfg.TrustXFF = true
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/state", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 10.1.2.3")
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("with TRUST_XFF on, the rightmost entry decides: status = %d, want 404", resp.StatusCode)
	}
}

func TestRepeatedRejectionsAreThrottled(t *testing.T) {
	s, ts, _, _ := newTestServer(t)
	s.guard = newAuthGuard(time.Minute, 2, "", 0)

	for i := 0; i < 2; i++ {
		if status, _ := call(t, ts, http.MethodGet, "/state", "bad-token", nil); status != http.StatusForbidden {
			t.Fatalf("attempt %d: status = %d, want 403", i+1, status)
		}
	}
	status, out := call(t, ts, http.MethodGet, "/state", "bad-token", nil)
	if status != http.StatusTooManyRequests {
		t.Fatalf("third attempt: status = %d, want 429 (body %v)", status, out)
	}
	// A request without a credential is not a guess, but the address is
	// already throttled, so it is refused too.
	if status, _ := call(t, ts, http.MethodGet, "/about", "", nil); status != http.StatusTooManyRequests {
		t.Errorf("no-credential call from a throttled address: status = %d, want 429", status)
	}
}

func TestAnAbsentCredentialIsNotCountedAsAFailure(t *testing.T) {
	s, ts, _, _ := newTestServer(t)
	s.guard = newAuthGuard(time.Minute, 1, "", 0)

	for i := 0; i < 5; i++ {
		if status, _ := call(t, ts, http.MethodGet, "/about", "", nil); status != http.StatusOK {
			t.Fatalf("no-credential call %d: status = %d, want 200", i+1, status)
		}
	}
}

func TestRejectionBurstRaisesOneAlertWithoutTheToken(t *testing.T) {
	alerts := make(chan map[string]interface{}, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var payload map[string]interface{}
		_ = json.Unmarshal(raw, &payload)
		alerts <- payload
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	s, ts, _, _ := newTestServer(t)
	s.guard = newAuthGuard(time.Minute, 2, hook.URL, time.Minute)

	for i := 0; i < 4; i++ {
		call(t, ts, http.MethodGet, "/state", "guessed-token", nil)
	}
	select {
	case a := <-alerts:
		if a["event"] != "auth_failures" {
			t.Errorf("event = %v, want auth_failures", a["event"])
		}
		if a["token_fp"] != fingerprint(hashToken("guessed-token")) {
			t.Errorf("token_fp = %v, want the fingerprint of the rejected token", a["token_fp"])
		}
		if text, _ := a["text"].(string); strings.Contains(text, "guessed-token") {
			t.Errorf("the alert carries the token plaintext: %q", text)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no alert arrived")
	}
	select {
	case a := <-alerts:
		t.Errorf("a second alert went out inside the cooldown: %v", a)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestRegistryLineCarriesRolesAndCIDRs(t *testing.T) {
	entries, err := parseRegistry([]byte(goodHash + " personal-agent ops deploy proxy 10.0.0.0/8 2001:db8::/32\n"))
	if err != nil {
		t.Fatalf("parseRegistry: %v", err)
	}
	e := entries[0]
	if len(e.Roles) != 2 || e.Roles[0] != "deploy" || e.Roles[1] != "proxy" {
		t.Errorf("roles = %v, want [deploy proxy]", e.Roles)
	}
	if len(e.Allow) != 2 || e.Allow[0] != "10.0.0.0/8" || e.Allow[1] != "2001:db8::/32" {
		t.Errorf("allow = %v, want the two CIDRs", e.Allow)
	}
	if e.allowsAddr(mustAddr(t, "10.1.2.3")) != true || e.allowsAddr(mustAddr(t, "192.168.0.1")) != false {
		t.Error("allowsAddr does not follow the CIDR list")
	}
}

func TestRegistryRejectsAnUnknownTrailingField(t *testing.T) {
	_, err := parseRegistry([]byte(goodHash + " personal-agent ops deploy 10.0.0.0/8 nonsense\n"))
	if err == nil {
		t.Fatal("parseRegistry accepted a field that is neither a role nor a CIDR")
	}
	if !strings.Contains(err.Error(), "line 1") {
		t.Errorf("error = %q, want it to name the line", err)
	}
}
