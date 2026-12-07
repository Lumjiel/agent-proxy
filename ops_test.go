package main

// Tests for the /ops endpoints (issue #31). The real boundary lives on the
// server (SSH forced command), so these cover the proxy's half: scope
// isolation, host binding, parameter validation, ssh argv construction and
// the JSONL audit trail. A fake ssh on PATH captures argv without a network.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func opsTestConfig(t *testing.T, tokens map[string]tokenScope, binds map[string]string) *config {
	t.Helper()
	cfg := testConfig(t, map[string]string{})
	for tok, scope := range tokens {
		cfg.TokenCache[hashToken(tok)] = scope
	}
	cfg.OpsTokenHost = binds
	cfg.opsHosts = map[string]opsHost{"sh": {Addr: "1.2.3.4", Port: "2222", User: "root"}}
	cfg.OpsKeyPath = "/fake/ops_key"
	return cfg
}

// fakeSSH creates a fake ssh binary that records argv and prints a result.
// It returns (path to binary, path to argv log); tests inject it via
// cfg.OpsSSHPath so no real SSH connection is made.
func fakeSSH(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "ssh-argv.log")
	var bin string
	var script string
	if runtime.GOOS == "windows" {
		bin = filepath.Join(dir, "fake-ssh.bat")
		script = "@echo off\r\necho %* > \"" + log + "\"\r\necho fake journal output\r\nexit /b 0\r\n"
	} else {
		bin = filepath.Join(dir, "fake-ssh")
		// append: a test may fire several ops calls and wants every argv
		script = "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + log + "\necho fake journal output\nexit 0\n"
	}
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, log
}

func opsPost(t *testing.T, p *httptest.Server, tok, body string) *http.Response {
	t.Helper()
	return opsPostAt(t, p, tok, "/ops/logs", body)
}

func opsPostAt(t *testing.T, p *httptest.Server, tok, path, body string) *http.Response {
	t.Helper()
	return doReq(t, http.MethodPost, p.URL+path,
		map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"},
		[]byte(body))
}

func TestOpsScopeIsolation(t *testing.T) {
	cfg := opsTestConfig(t, map[string]tokenScope{
		"opstok": scopeOPS, "rwtok": scopeRW, "rotok": scopeRO,
	}, nil)
	sshBin, _ := fakeSSH(t)
	cfg.OpsSSHPath = sshBin
	p := newTestProxy(t, cfg)
	body := `{"host":"sh","lines":5,"service":"sing-box"}`

	// ops token -> /ops works
	if resp := opsPost(t, p, "opstok", body); resp.StatusCode != http.StatusOK {
		t.Errorf("ops token: status = %d, want 200: %s", resp.StatusCode, bodyOf(t, resp))
	}
	// normal tokens -> /ops refused (middleware)
	for _, tok := range []string{"rwtok", "rotok"} {
		if resp := opsPost(t, p, tok, body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s on /ops: status = %d, want 403", tok, resp.StatusCode)
		}
	}
	// ops token -> a repo endpoint refused (middleware). /about is the
	// self-describing endpoint and stays open to everyone by design.
	resp := doReq(t, http.MethodGet, p.URL+"/read", map[string]string{"Authorization": "Bearer opstok"}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("ops token on /read: status = %d, want 403", resp.StatusCode)
	}
}

func TestOpsHostBindingAndValidation(t *testing.T) {
	cfg := opsTestConfig(t, map[string]tokenScope{"opstok": scopeOPS},
		map[string]string{hashToken("opstok"): "sh"})
	sshBin, _ := fakeSSH(t)
	cfg.OpsSSHPath = sshBin
	p := newTestProxy(t, cfg)

	cases := []struct {
		name, body string
		want       int
	}{
		{"good", `{"host":"sh","lines":5,"service":"sing-box"}`, 200},
		{"bad host", `{"host":"../etc","lines":5,"service":"x"}`, 400},
		{"unknown host", `{"host":"other","lines":5,"service":"x"}`, 400},
		{"lines too big", `{"host":"sh","lines":999,"service":"x"}`, 400},
		{"lines zero", `{"host":"sh","lines":0,"service":"x"}`, 400},
		{"bad service", `{"host":"sh","lines":5,"service":"x;id"}`, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := opsPost(t, p, "opstok", tc.body)
			if resp.StatusCode != tc.want {
				t.Errorf("status = %d, want %d: %s", resp.StatusCode, tc.want, bodyOf(t, resp))
			}
		})
	}
	// An ops token bound to "sh" cannot reach another host: register one.
	cfg.opsHosts["other"] = opsHost{Addr: "5.6.7.8", Port: "22", User: "root"}
	resp := opsPost(t, p, "opstok", `{"host":"other","lines":5,"service":"x"}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("host-bound violation: status = %d, want 403", resp.StatusCode)
	}
}

func TestOpsBuildsSafeSSHArgvAndLogs(t *testing.T) {
	sshBin, log := fakeSSH(t)
	cfg := opsTestConfig(t, map[string]tokenScope{"opstok": scopeOPS}, nil)
	cfg.OpsSSHPath = sshBin
	// Source registration so the log carries the app identity.
	sf := filepath.Join(t.TempDir(), "sources.txt")
	os.WriteFile(sf, []byte(hashToken("opstok")+" personal-agent iPhone\n"), 0o600)
	cfg.SourceFile = sf
	cfg.reloadSources()
	p := newTestProxy(t, cfg)

	resp := opsPost(t, p, "opstok", `{"host":"sh","lines":12,"service":"sing-box"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, bodyOf(t, resp))
	}
	var got struct {
		OK     bool   `json:"ok"`
		Output string `json:"output"`
		RID    string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(bodyOf(t, resp)), &got); err != nil {
		t.Fatal(err)
	}
	if !got.OK || !strings.Contains(got.Output, "fake journal") {
		t.Errorf("unexpected response: %+v", got)
	}

	// argv must be positional: key, options, target, payload — never sh -c.
	argvBytes, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	argv := string(argvBytes)
	if !strings.Contains(argv, "-i /fake/ops_key") || !strings.Contains(argv, "root@1.2.3.4") {
		t.Errorf("argv missing key/target: %q", argv)
	}
	if !strings.Contains(argv, "logs 12 sing-box "+got.RID+" personal-agent") {
		t.Errorf("payload missing or wrong: %q", argv)
	}
	if strings.Contains(argv, "sh -c") || strings.Contains(argv, ";") {
		t.Errorf("argv must never use a shell string: %q", argv)
	}

	// proxy-side audit line: one JSON object with the same request_id.
	f, err := os.Open(cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var line string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.Contains(sc.Text(), got.RID) {
			line = sc.Text()
		}
	}
	if line == "" {
		t.Fatal("no audit line with the request_id")
	}
	var rec map[string]interface{}
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["source_app"] != "personal-agent" || rec["host"] != "sh" || rec["action"] != "logs" || rec["exit_code"] != float64(0) {
		t.Errorf("audit = %v", rec)
	}
}

func TestOpsDeployRefValidation(t *testing.T) {
	cfg := opsTestConfig(t, map[string]tokenScope{"opstok": scopeOPS}, nil)
	sshBin, _ := fakeSSH(t)
	cfg.OpsSSHPath = sshBin
	p := newTestProxy(t, cfg)

	cases := []struct {
		name, body string
		want       int
	}{
		{"good short sha", `{"host":"sh","service":"agent-proxy","ref":"7d75620"}`, 200},
		{"good full sha", `{"host":"sh","service":"agent-proxy","ref":"7d75620abcabcabcabcabcabcabcabcabcabcab"}`, 200},
		{"good tag", `{"host":"sh","service":"agent-proxy","ref":"v1.2-rc_1"}`, 200},
		{"empty ref", `{"host":"sh","service":"agent-proxy"}`, 400},
		{"origin variant has a slash", `{"host":"sh","service":"agent-proxy","ref":"origin/main"}`, 400},
		{"refs variant has a slash", `{"host":"sh","service":"agent-proxy","ref":"refs/heads/x"}`, 400},
		{"leading dash", `{"host":"sh","service":"agent-proxy","ref":"--upload-pack"}`, 400},
		{"revision range", `{"host":"sh","service":"agent-proxy","ref":"a..b"}`, 400},
		{"command chars", `{"host":"sh","service":"agent-proxy","ref":"x;id"}`, 400},
		{"too long", fmt.Sprintf(`{"host":"sh","service":"agent-proxy","ref":"%s"}`, strings.Repeat("a", 65)), 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := opsPostAt(t, p, "opstok", "/ops/deploy", tc.body)
			if resp.StatusCode != tc.want {
				t.Errorf("status = %d, want %d: %s", resp.StatusCode, tc.want, bodyOf(t, resp))
			}
		})
	}
}

func TestOpsDeployAndRestartPayloadsAndAudit(t *testing.T) {
	sshBin, log := fakeSSH(t)
	cfg := opsTestConfig(t, map[string]tokenScope{"opstok": scopeOPS}, nil)
	cfg.OpsSSHPath = sshBin
	sf := filepath.Join(t.TempDir(), "sources.txt")
	os.WriteFile(sf, []byte(hashToken("opstok")+" personal-agent\n"), 0o600)
	cfg.SourceFile = sf
	cfg.reloadSources()
	p := newTestProxy(t, cfg)

	resp := opsPostAt(t, p, "opstok", "/ops/deploy",
		`{"host":"sh","service":"agent-proxy","ref":"7d75620"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("deploy: status = %d, want 200: %s", resp.StatusCode, bodyOf(t, resp))
	}
	resp2 := opsPostAt(t, p, "opstok", "/ops/restart",
		`{"host":"sh","service":"agent-proxy"}`)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("restart: status = %d, want 200: %s", resp2.StatusCode, bodyOf(t, resp2))
	}

	argvBytes, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	argv := string(argvBytes)
	deployRID := resp.Header.Get("X-Request-Id")
	restartRID := resp2.Header.Get("X-Request-Id")
	if !strings.Contains(argv, "deploy agent-proxy 7d75620 "+deployRID+" personal-agent") {
		t.Errorf("deploy payload missing or wrong: %q", argv)
	}
	if !strings.Contains(argv, "restart agent-proxy "+restartRID+" personal-agent") {
		t.Errorf("restart payload missing or wrong: %q", argv)
	}

	// proxy-side audit lines carry the new actions with their params
	f, err := os.Open(cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	found := map[string]map[string]interface{}{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec map[string]interface{}
		if json.Unmarshal([]byte(sc.Text()), &rec) == nil {
			if a, _ := rec["action"].(string); a == "deploy" || a == "restart" {
				found[a] = rec
			}
		}
	}
	if len(found) != 2 {
		t.Fatalf("audit lines = %d, want one deploy + one restart", len(found))
	}
	if rec := found["deploy"]; rec["source_app"] != "personal-agent" || rec["exit_code"] != float64(0) {
		t.Errorf("deploy audit = %v", rec)
	}
	if params, ok := found["deploy"]["params"].(map[string]interface{}); !ok || params["ref"] != "7d75620" {
		t.Errorf("deploy audit params = %v", found["deploy"]["params"])
	}
}

func TestOpsTokenParsingWithHostBinding(t *testing.T) {
	hash := hashToken("opstok")
	cases := []struct {
		line  string
		scope tokenScope
		host  string
	}{
		{hash, scopeRW, ""},
		{hash + ":ro", scopeRO, ""},
		{hash + ":rw", scopeRW, ""},
		{hash + ":ops", scopeOPS, ""},
		{hash + ":ops:sh", scopeOPS, "sh"}, // two colons: the regression
		{hash + ":ops:my-host_1", scopeOPS, "my-host_1"},
	}
	for _, tc := range cases {
		t.Run(tc.line[len(hash):], func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "tokens.txt")
			os.WriteFile(f, []byte(tc.line+"\n"), 0o600)
			cfg := testConfig(t, map[string]string{})
			cfg.TokenFile = f
			cfg.SourceFile = filepath.Join(t.TempDir(), "missing.txt")
			cfg.OpsHostsFile = filepath.Join(t.TempDir(), "missing.txt")
			if err := cfg.reloadTokens(); err != nil {
				t.Fatalf("reloadTokens(%q): %v", tc.line, err)
			}
			if got := cfg.TokenCache[hash]; got != tc.scope {
				t.Errorf("scope = %q, want %q", got, tc.scope)
			}
			if got := cfg.OpsTokenHost[hash]; got != tc.host {
				t.Errorf("bound host = %q, want %q", got, tc.host)
			}
		})
	}
	// Bad inputs must be refused, never silently ignored.
	for _, bad := range []string{hash + ":ops:Bad_Host", hash + ":ops:", hash + ":ops:sh:extra", hash + ":bogus"} {
		f := filepath.Join(t.TempDir(), "tokens.txt")
		os.WriteFile(f, []byte(bad+"\n"), 0o600)
		cfg := testConfig(t, map[string]string{})
		cfg.TokenFile = f
		if err := cfg.reloadTokens(); err == nil {
			t.Errorf("accepted bad line %q", bad)
		}
	}
}
