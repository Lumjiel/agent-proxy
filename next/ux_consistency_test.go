package main

import (
	"net/http"
	"strings"
	"testing"
)

// The operator's rule: the same thing must look the same everywhere. Every
// refusal that tells the caller what to do next says it under one name —
// "how" — and carries the request id, so nobody has to learn three vocabularies.

func TestClaimReleaseGivesTheIssueBack(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	holder := issueApp(t, ops, admin, "holder", "rw")
	other := issueApp(t, ops, admin, "other", "rw")

	if status, out := call(t, ts, http.MethodPost, "/claim", holder, map[string]interface{}{"issue": 7}); status != http.StatusOK {
		t.Fatalf("claim: status = %d, want 200 (body %v)", status, out)
	}

	status, out := call(t, ts, http.MethodPost, "/claim/release", holder, map[string]interface{}{"issue": 7})
	if status != http.StatusOK {
		t.Fatalf("release: status = %d, want 200 (body %v)", status, out)
	}
	if out["released"] != true || out["app"] != "holder" || out["released_by"] != "holder" {
		t.Errorf("release answer = %v, want released by the holder", out)
	}
	if rel, _ := out["archive"].(string); rel == "" {
		t.Errorf("archive = %v, want the archived path (nothing is deleted)", out["archive"])
	}
	if _, found := s.claimOf(7); found {
		t.Errorf("the claim is still held after release")
	}

	// The issue is free again: someone else can take it.
	if status, out := call(t, ts, http.MethodPost, "/claim", other, map[string]interface{}{"issue": 7}); status != http.StatusOK {
		t.Fatalf("claim after release: status = %d, want 200 (body %v)", status, out)
	}
}

func TestClaimReleaseRefusesAStrangerButNotAnAdmin(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	holder := issueApp(t, ops, admin, "holder", "rw")
	stranger := issueApp(t, ops, admin, "stranger", "rw")

	if status, _ := call(t, ts, http.MethodPost, "/claim", holder, map[string]interface{}{"issue": 9}); status != http.StatusOK {
		t.Fatalf("claim: want 200")
	}

	status, out := call(t, ts, http.MethodPost, "/claim/release", stranger, map[string]interface{}{"issue": 9})
	if status != http.StatusConflict {
		t.Fatalf("stranger release: status = %d, want 409 (body %v)", status, out)
	}
	if out["claimed_by"] != "holder" {
		t.Errorf("claimed_by = %v, want the holder named", out["claimed_by"])
	}
	if how, _ := out["how"].(string); !strings.Contains(how, "/claim/release") {
		t.Errorf("how = %q, want it to name the way to get it released", how)
	}

	// The operator's unblock button: an admin token may release anyone's claim.
	if status, out := call(t, ts, http.MethodPost, "/claim/release", admin, map[string]interface{}{"issue": 9}); status != http.StatusOK {
		t.Fatalf("admin release: status = %d, want 200 (body %v)", status, out)
	}
}

func TestClaimReleaseOnAnUnheldIssue(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "nobody", "rw")

	status, out := call(t, ts, http.MethodPost, "/claim/release", tok, map[string]interface{}{"issue": 42})
	if status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body %v)", status, out)
	}
	if how, _ := out["how"].(string); !strings.Contains(how, "/claim") {
		t.Errorf("how = %q, want it to say there is nothing to release", how)
	}
}

func TestClaimReleaseNeedsWriteCapability(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	ro := issueApp(t, ops, admin, "reader", "ro")

	if status, _ := call(t, ts, http.MethodPost, "/claim/release", ro, map[string]interface{}{"issue": 1}); status != http.StatusForbidden {
		t.Errorf("ro release: status = %d, want 403", status)
	}
}

// Revoking an APP cannot be undone, so the app name must be sent twice. A
// mistyped or half-filled request must not be able to lock an APP out.
func TestRevokeNeedsTheAppNameTwice(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "careful", "rw")

	status, out := call(t, ops, http.MethodPost, "/admin/token/revoke", admin, map[string]interface{}{"app": "careful"})
	if status != http.StatusBadRequest {
		t.Fatalf("revoke without confirm: status = %d, want 400 (body %v)", status, out)
	}
	if how, _ := out["how"].(string); !strings.Contains(how, "confirm") {
		t.Errorf("how = %q, want it to show exactly what to send", how)
	}
	// The APP must still work: a refused revoke changes nothing.
	if status, _ := call(t, ts, http.MethodGet, "/about", tok, nil); status != http.StatusOK {
		t.Errorf("after the refused revoke the APP is locked out: status = %d", status)
	}
	// A wrong confirm is refused too — it is not a presence check.
	if status, _ := call(t, ops, http.MethodPost, "/admin/token/revoke", admin,
		map[string]interface{}{"app": "careful", "confirm": "careles"}); status != http.StatusBadRequest {
		t.Errorf("revoke with a wrong confirm: status = %d, want 400", status)
	}
}

// One vocabulary for "what to do next": every refusal below must answer under
// "how" and carry the request id, and none of them may reintroduce the old
// names.
func TestEveryRefusalSaysWhatToDoNextTheSameWay(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "worker", "rw")
	other := issueApp(t, ops, admin, "rival", "rw")

	if status, _ := call(t, ts, http.MethodPost, "/claim", tok, map[string]interface{}{"issue": 3}); status != http.StatusOK {
		t.Fatalf("claim: want 200")
	}

	type probe struct {
		name   string
		main   bool
		method string
		path   string
		token  string
		body   map[string]interface{}
		want   int
	}
	probes := []probe{
		{"unknown path", true, http.MethodGet, "/nope", tok, nil, http.StatusNotFound},
		{"unknown path on the ops listener", false, http.MethodGet, "/nope", tok, nil, http.StatusNotFound},
		{"claim lost", true, http.MethodPost, "/claim", other, map[string]interface{}{"issue": 3}, http.StatusConflict},
		{"release by a stranger", true, http.MethodPost, "/claim/release", other, map[string]interface{}{"issue": 3}, http.StatusConflict},
		{"release nothing", true, http.MethodPost, "/claim/release", tok, map[string]interface{}{"issue": 99}, http.StatusNotFound},
		{"revoke without confirm", false, http.MethodPost, "/admin/token/revoke", admin, map[string]interface{}{"app": "worker"}, http.StatusBadRequest},
		{"revoke an unknown app", false, http.MethodPost, "/admin/token/revoke", admin, map[string]interface{}{"app": "ghost", "confirm": "ghost"}, http.StatusNotFound},
	}

	for _, p := range probes {
		t.Run(p.name, func(t *testing.T) {
			srv := ts
			if !p.main {
				srv = ops
			}
			status, out := call(t, srv, p.method, p.path, p.token, p.body)
			if status != p.want {
				t.Fatalf("status = %d, want %d (body %v)", status, p.want, out)
			}
			how, _ := out["how"].(string)
			if strings.TrimSpace(how) == "" {
				t.Errorf("no how: the answer does not say what to do next (%v)", out)
			}
			if rid, _ := out["request_id"].(string); rid == "" {
				t.Errorf("no request_id: the answer cannot be quoted to the operator (%v)", out)
			}
			for _, old := range []string{"hint", "see", "meanwhile"} {
				if _, ok := out[old]; ok {
					t.Errorf("answer still uses %q for the next step; the one name is \"how\"", old)
				}
			}
		})
	}
}
