package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func deployCall(t *testing.T, ops *httptest.Server, token string, body map[string]interface{}) (int, map[string]interface{}) {
	t.Helper()
	return call(t, ops, http.MethodPost, "/ops/deploy", token, body)
}

func TestDeploySendsOneDeployLineToTheMachine(t *testing.T) {
	s, _, ops, admin, argsFile := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")
	t.Setenv("FAKE_SSH_STDOUT", "deployed agent-proxy: f41f9a3 -> af5044e")

	status, out := deployCall(t, ops, tok, map[string]interface{}{
		"host": "nj-1", "project": "agent-proxy", "ref": "main",
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}
	if out["exit_code"] != float64(0) || out["project"] != "agent-proxy" || out["ref"] != "main" {
		t.Errorf("response = %v, want exit 0 for agent-proxy@main", out)
	}
	if out["role"] != "deploy" {
		t.Errorf("role = %v, want deploy", out["role"])
	}

	// One line, in the target's own vocabulary, carrying the request id and
	// the calling APP — no command text, nothing the target has to parse out
	// of a shell string.
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read ssh args: %v", err)
	}
	line := string(raw)
	if !strings.Contains(line, "deploy agent-proxy main ") || !strings.Contains(line, "personal-agent") {
		t.Errorf("ssh argv = %q, want a deploy line for agent-proxy@main from personal-agent", line)
	}
	if strings.Contains(line, "exec ") {
		t.Errorf("ssh argv = %q, want a deploy line, not an exec line", line)
	}

	audit, err := os.ReadFile(s.cfg.AuditFile)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(audit), `"path":"/ops/deploy"`) ||
		!strings.Contains(string(audit), "agent-proxy@main") ||
		!strings.Contains(string(audit), `"host":"nj-1"`) {
		t.Errorf("audit does not record the deploy: %s", audit)
	}
}

func TestDeployRefusesAMachineTheAppDoesNotCover(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")

	status, out := deployCall(t, ops, tok, map[string]interface{}{
		"host": "gy-1", "project": "agent-proxy", "ref": "main",
	})
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %v)", status, out)
	}
	if out["host_role"] != "sandbox" {
		t.Errorf("host_role = %v, want sandbox", out["host_role"])
	}
}

func TestDeployValidatesItsInput(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")

	cases := []struct {
		name string
		body map[string]interface{}
		want int
	}{
		{"unknown host", map[string]interface{}{"host": "zz-9", "project": "agent-proxy", "ref": "main"}, http.StatusNotFound},
		{"empty project", map[string]interface{}{"host": "nj-1", "project": "  ", "ref": "main"}, http.StatusBadRequest},
		{"project with a slash", map[string]interface{}{"host": "nj-1", "project": "../../etc", "ref": "main"}, http.StatusBadRequest},
		{"uppercase project", map[string]interface{}{"host": "nj-1", "project": "Agent-Proxy", "ref": "main"}, http.StatusBadRequest},
		{"ref with a space", map[string]interface{}{"host": "nj-1", "project": "agent-proxy", "ref": "main --upload-pack=x"}, http.StatusBadRequest},
		{"empty ref", map[string]interface{}{"host": "nj-1", "project": "agent-proxy", "ref": ""}, http.StatusBadRequest},
		{"timeout above the cap", map[string]interface{}{"host": "nj-1", "project": "agent-proxy", "ref": "main", "timeout": 601}, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if status, out := deployCall(t, ops, tok, tc.body); status != tc.want {
				t.Errorf("status = %d, want %d (body %v)", status, tc.want, out)
			}
		})
	}
}

// A deploy that fails on the machine has already rolled itself back; the
// answer must say so, so nobody repairs a half-updated service by hand.
func TestDeploySaysAFailedDeployRolledItselfBack(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")
	t.Setenv("FAKE_SSH_EXIT", "2")
	t.Setenv("FAKE_SSH_STDERR", "rolled back: health check failed")

	status, out := deployCall(t, ops, tok, map[string]interface{}{
		"host": "nj-1", "project": "agent-proxy", "ref": "main",
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 with exit_code 2 (body %v)", status, out)
	}
	if out["exit_code"] != float64(2) {
		t.Errorf("exit_code = %v, want 2", out["exit_code"])
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, "rolled this deploy back") {
		t.Errorf("note = %q, want it to say the machine rolled back by itself", note)
	}
}

// A refusal happens before anything is touched, and the answer must not
// dress it up as a rollback.
func TestDeploySaysARefusalChangedNothing(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")
	t.Setenv("FAKE_SSH_EXIT", "2")
	t.Setenv("FAKE_SSH_STDERR", "ref deadbeef does not exist in the origin repo")

	_, out := deployCall(t, ops, tok, map[string]interface{}{
		"host": "nj-1", "project": "agent-proxy", "ref": "main",
	})
	note, _ := out["note"].(string)
	if !strings.Contains(note, "nothing was changed") {
		t.Errorf("note = %q, want it to say nothing was changed", note)
	}
	if strings.Contains(note, "rolled") {
		t.Errorf("note = %q, want no rollback claim for a refusal", note)
	}
}

// Deploying the service the caller is talking through drops the ssh
// connection: exit 255 says nothing about the outcome, and the answer has to
// say exactly that instead of claiming a rollback.
func TestDeploySaysALostConnectionProvesNothing(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")
	t.Setenv("FAKE_SSH_EXIT", "255")
	t.Setenv("FAKE_SSH_STDERR", "building agent-proxy c805268 ...\npreflight ok on port 8799\n")

	_, out := deployCall(t, ops, tok, map[string]interface{}{
		"host": "nj-1", "project": "agent-proxy", "ref": "main",
	})
	note, _ := out["note"].(string)
	if !strings.Contains(note, "says nothing about the outcome") || !strings.Contains(note, "/health") {
		t.Errorf("note = %q, want it to say the outcome is unknown and where to check", note)
	}
	if strings.Contains(note, "rolled this deploy back") {
		t.Errorf("note = %q, want no rollback claim when the connection was lost", note)
	}
}

func TestDeployAnswersOnBothListeners(t *testing.T) {
	_, ts, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")

	for name, srv := range map[string]*httptest.Server{"ops": ops, "main": ts} {
		status, out := call(t, srv, http.MethodPost, "/ops/deploy", tok,
			map[string]interface{}{"host": "nj-1", "project": "agent-proxy", "ref": "main"})
		if status != http.StatusOK {
			t.Errorf("%s listener: status = %d, want 200 (body %v)", name, status, out)
		}
	}
}
