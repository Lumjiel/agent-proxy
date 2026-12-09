package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSSH writes a stand-in for the ssh binary. It records the argv it was
// given, emits whatever the environment asks for, and can leave a child
// behind so a test can prove the process group was killed.
func fakeSSH(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ssh")
	script := `#!/bin/sh
printf '%s' "$*" > "$FAKE_SSH_ARGS"
if [ -n "${FAKE_SSH_CHILD:-}" ]; then
  sh -c "sleep 3; echo late > $FAKE_SSH_CHILD" &
fi
if [ -n "${FAKE_SSH_STDOUT:-}" ]; then printf '%s' "$FAKE_SSH_STDOUT"; fi
if [ -n "${FAKE_SSH_STDERR:-}" ]; then printf '%s' "$FAKE_SSH_STDERR" >&2; fi
if [ -n "${FAKE_SSH_BIG:-}" ]; then head -c "$FAKE_SSH_BIG" /dev/zero | tr '\0' 'x'; fi
if [ -n "${FAKE_SSH_SLEEP:-}" ]; then sleep "$FAKE_SSH_SLEEP"; fi
exit "${FAKE_SSH_EXIT:-0}"
`
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake ssh: %v", err)
	}
	return p
}

// opsServer boots a server whose machines resolve to a fake ssh binary.
func opsServer(t *testing.T) (*server, *httptest.Server, *httptest.Server, string, string) {
	t.Helper()
	s, ts, ops, admin := newTestServer(t)
	s.cfg.SSHPath = fakeSSH(t)
	s.cfg.SSHKeyPath = "/dev/null"
	argsFile := filepath.Join(t.TempDir(), "args")
	t.Setenv("FAKE_SSH_ARGS", argsFile)
	setTables(t, s, goodMachines, goodRoles)
	return s, ts, ops, admin, argsFile
}

// setTables points the server at fresh machine tables and reloads them.
func setTables(t *testing.T, s *server, machines, roles string) {
	t.Helper()
	mp, rp := writeTables(t, machines, roles)
	s.cfg.MachinesFile, s.cfg.MachineRoles = mp, rp
	s.hosts = newHosts(mp, rp)
	if err := s.hosts.reload(); err != nil {
		t.Fatalf("reload hosts: %v", err)
	}
}

func execCall(t *testing.T, ops *httptest.Server, token string, body map[string]interface{}) (int, map[string]interface{}) {
	t.Helper()
	return call(t, ops, http.MethodPost, "/ops/exec", token, body)
}

func TestExecRunsOnAMachineTheAppCovers(t *testing.T) {
	s, _, ops, admin, argsFile := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")
	t.Setenv("FAKE_SSH_STDOUT", "active (running)")
	t.Setenv("FAKE_SSH_STDERR", "a warning")
	t.Setenv("FAKE_SSH_EXIT", "3")

	status, out := execCall(t, ops, tok, map[string]interface{}{
		"host": "nj-1", "cmd": "systemctl status sing-box", "timeout": 30,
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}
	if out["exit_code"] != float64(3) {
		t.Errorf("exit_code = %v, want 3", out["exit_code"])
	}
	if out["stdout"] != "active (running)" || out["stderr"] != "a warning" {
		t.Errorf("stdout/stderr = %q / %q", out["stdout"], out["stderr"])
	}
	if out["truncated"] != false || out["timed_out"] != false {
		t.Errorf("truncated/timed_out = %v / %v, want false / false", out["truncated"], out["timed_out"])
	}
	if out["role"] != "deploy" {
		t.Errorf("role = %v, want deploy", out["role"])
	}

	// The command must reach ssh as one base64 argument, so the target's
	// positional parsing cannot split or reinterpret it.
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read ssh args: %v", err)
	}
	line := string(raw)
	if !strings.Contains(line, "exec ") || !strings.Contains(line, "deployer@10.0.0.1") {
		t.Errorf("ssh argv = %q, want an exec payload for the nj-1 machine", line)
	}
	if !strings.Contains(line, base64.StdEncoding.EncodeToString([]byte("systemctl status sing-box"))) {
		t.Errorf("ssh argv does not carry the base64 command: %q", line)
	}

	// Audit keeps the command text.
	audit, err := os.ReadFile(s.cfg.AuditFile)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(audit), "systemctl status sing-box") {
		t.Errorf("audit lacks the command text: %s", audit)
	}
	if !strings.Contains(string(audit), `"host":"nj-1"`) {
		t.Errorf("audit lacks the host: %s", audit)
	}
}

func TestExecRefusesAMachineTheAppDoesNotCover(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")

	status, out := execCall(t, ops, tok, map[string]interface{}{"host": "gy-1", "cmd": "id"})
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %v)", status, out)
	}
	if out["host_role"] != "sandbox" {
		t.Errorf("host_role = %v, want sandbox", out["host_role"])
	}
	roles, _ := out["your_roles"].([]interface{})
	if len(roles) != 1 || roles[0] != "deploy" {
		t.Errorf("your_roles = %v, want [deploy]", out["your_roles"])
	}
}

func TestAnAppWithTwoRolesReachesBothMachineClasses(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy", "proxy")

	for _, host := range []string{"nj-1", "kr-1"} {
		status, out := execCall(t, ops, tok, map[string]interface{}{"host": host, "cmd": "uptime"})
		if status != http.StatusOK {
			t.Errorf("%s: status = %d, want 200 (body %v)", host, status, out)
		}
	}
}

// Authority for exec is the role check: capability gates the code surface,
// roles gate machines (operator decision 2026-12-08 - one APP, one token,
// roles decide machines). A rw APP whose roles cover the machine runs; a rw
// APP without the role, and an unregistered token, are refused.
func TestExecNeedsTheOpsCapability(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	rw := issueApp(t, ops, admin, "reader", "rw", "deploy")

	if status, _ := execCall(t, ops, rw, map[string]interface{}{"host": "nj-1", "cmd": "id"}); status != http.StatusOK {
		t.Errorf("rw app with the deploy role: status = %d, want 200", status)
	}
	noRole := issueApp(t, ops, admin, "roleless", "rw")
	if status, body := execCall(t, ops, noRole, map[string]interface{}{"host": "nj-1", "cmd": "id"}); status != http.StatusForbidden {
		t.Errorf("rw app without a role: status = %d, want 403", status)
	} else if s, _ := body["error"].(string); s == "" {
		t.Errorf("role refusal carries no reason: %v", body)
	}
	if status, _ := execCall(t, ops, "stranger", map[string]interface{}{"host": "nj-1", "cmd": "id"}); status != http.StatusUnauthorized {
		t.Errorf("unregistered token: status = %d, want 401", status)
	}
}

func TestExecValidatesItsInput(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")

	cases := []struct {
		name string
		body map[string]interface{}
		want int
	}{
		{"unknown host", map[string]interface{}{"host": "zz-9", "cmd": "id"}, http.StatusNotFound},
		{"empty cmd", map[string]interface{}{"host": "nj-1", "cmd": "  "}, http.StatusBadRequest},
		{"timeout above the cap", map[string]interface{}{"host": "nj-1", "cmd": "id", "timeout": 601}, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if status, out := execCall(t, ops, tok, tc.body); status != tc.want {
				t.Errorf("status = %d, want %d (body %v)", status, tc.want, out)
			}
		})
	}
}

func TestExecTruncatesOversizedOutput(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")
	t.Setenv("FAKE_SSH_BIG", "1200000")

	status, out := execCall(t, ops, tok, map[string]interface{}{"host": "nj-1", "cmd": "cat /var/log/huge"})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if out["truncated"] != true {
		t.Errorf("truncated = %v, want true", out["truncated"])
	}
	stdout, _ := out["stdout"].(string)
	if len(stdout) > maxOutput+64 {
		t.Errorf("stdout is %d bytes, want it capped near %d", len(stdout), maxOutput)
	}
}

func TestExecTimeoutKillsTheWholeProcessGroup(t *testing.T) {
	old := execGrace
	execGrace = 100 * time.Millisecond
	t.Cleanup(func() { execGrace = old })

	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")
	child := filepath.Join(t.TempDir(), "late")
	t.Setenv("FAKE_SSH_CHILD", child)
	t.Setenv("FAKE_SSH_SLEEP", "5")

	start := time.Now()
	status, out := execCall(t, ops, tok, map[string]interface{}{"host": "nj-1", "cmd": "sleep 100", "timeout": 1})
	elapsed := time.Since(start)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 with timed_out (body %v)", status, out)
	}
	if out["timed_out"] != true {
		t.Errorf("timed_out = %v, want true", out["timed_out"])
	}
	if elapsed > 4*time.Second {
		t.Errorf("the call took %s; the timeout did not fire", elapsed)
	}
	// The child would write its file after 3s if it survived the kill.
	time.Sleep(3500 * time.Millisecond)
	if _, err := os.Stat(child); err == nil {
		t.Error("a child of the killed ssh survived: the process group was not killed")
	}
}

func TestExecReportsTheTargetsOwnTimeout(t *testing.T) {
	_, _, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")
	t.Setenv("FAKE_SSH_EXIT", "124") // what `timeout` returns when it kills the command

	_, out := execCall(t, ops, tok, map[string]interface{}{"host": "nj-1", "cmd": "sleep 100", "timeout": 5})
	if out["timed_out"] != true {
		t.Errorf("timed_out = %v, want true for exit code 124", out["timed_out"])
	}
	if out["exit_code"] != float64(124) {
		t.Errorf("exit_code = %v, want 124", out["exit_code"])
	}
}

// /admin and /ui stay exclusive to the ops listener (token administration
// must never be reachable where the public nginx block points). /ops/exec is
// deliberately served on BOTH listeners since the layer-1 switchover: this
// deployment fronts the proxy with a single nginx server block, and machine
// authority is the role check inside the handler, so the main listener is
// safe for it.
func TestDangerousEndpointsSplitAcrossListeners(t *testing.T) {
	_, ts, ops, admin, _ := opsServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy")

	if status, _ := call(t, ts, http.MethodPost, "/admin/token/issue", admin,
		map[string]interface{}{"app": "x", "capability": "ro"}); status != http.StatusNotFound {
		t.Errorf("main listener /admin/token/issue: status = %d, want 404", status)
	}
	if status, _ := call(t, ts, http.MethodPost, "/ui", tok, nil); status != http.StatusNotFound {
		t.Errorf("main listener /ui: status = %d, want 404", status)
	}
	// exec answers on both listeners.
	if status, _ := execCall(t, ops, tok, map[string]interface{}{"host": "nj-1", "cmd": "id"}); status != http.StatusOK {
		t.Errorf("ops listener /ops/exec: status = %d, want 200", status)
	}
	if status, _ := call(t, ts, http.MethodPost, "/ops/exec", tok, map[string]interface{}{"host": "nj-1", "cmd": "id"}); status != http.StatusOK {
		t.Errorf("main listener /ops/exec: status = %d, want 200", status)
	}
}

func TestMachineWithoutARoleIsRefused(t *testing.T) {
	s, _, ops, admin, _ := opsServer(t)
	setTables(t, s, goodMachines, "nj-1 deploy\n")
	tok := issueApp(t, ops, admin, "personal-agent", "ops", "deploy", "proxy", "sandbox")

	status, out := execCall(t, ops, tok, map[string]interface{}{"host": "gy-1", "cmd": "id"})
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %v)", status, out)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "no role") {
		t.Errorf("error = %q, want it to say the machine has no role", msg)
	}
}
