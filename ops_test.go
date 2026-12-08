package main

// Tests for the /ops endpoints (issue #31). The real boundary lives on the
// server (SSH forced command), so these cover the proxy's half: scope
// isolation, host binding, parameter validation, ssh argv construction and
// the JSONL audit trail. A fake ssh on PATH captures argv without a network.

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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

// fakeSSH creates a fake ssh binary whose stdout carries an "ARGV:<args>"
// line; the handler captures stdout into its audit record, so tests assert
// against cfg.AuditLog and no shared log file exists.
func fakeSSH(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var bin string
	var script string
	// Everything goes to stdout: the handler captures it into the audit
	// record, so no shared log file and no concurrent-append weirdness.
	if runtime.GOOS == "windows" {
		bin = filepath.Join(dir, "fake-ssh.bat")
		script = "@echo off\r\necho ARGV:%*\r\necho fake journal output\r\nexit /b 0\r\n"
	} else {
		bin = filepath.Join(dir, "fake-ssh")
		script = "#!/bin/sh\necho \"ARGV:$*\"\necho fake journal output\nexit 0\n"
	}
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func opsPost(t *testing.T, p *httptest.Server, tok, body string) *http.Response {
	t.Helper()
	return doReq(t, http.MethodPost, p.URL+"/ops/logs",
		map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"},
		[]byte(body))
}

func TestOpsScopeIsolation(t *testing.T) {
	cfg := opsTestConfig(t, map[string]tokenScope{
		"opstok": scopeOPS, "rwtok": scopeRW, "rotok": scopeRO,
	}, nil)
	cfg.OpsSSHPath = fakeSSH(t)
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
	cfg.OpsSSHPath = fakeSSH(t)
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
	cfg := opsTestConfig(t, map[string]tokenScope{"opstok": scopeOPS}, nil)
	cfg.OpsSSHPath = fakeSSH(t)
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

	auditBytes, _ := os.ReadFile(cfg.AuditLog)
	argv := string(auditBytes)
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

// waitPayload polls the fake-ssh argv log until substr is recorded. The
// log is append-shared across background goroutines; on Windows concurrent
// cmd redirects to the same file can drop lines, so callers serialize:
// fire one 202, wait for its payload, then fire the next.
func waitPayload(t *testing.T, log, substr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(log); err == nil && strings.Contains(string(b), substr) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	b, _ := os.ReadFile(log)
	t.Fatalf("payload %q not recorded within 5s\nlog: %q", substr, string(b))
}

func TestOpsDeployAndRestart(t *testing.T) {
	cfg := opsTestConfig(t, map[string]tokenScope{"opstok": scopeOPS}, nil)
	cfg.OpsSSHPath = fakeSSH(t)
	p := newTestProxy(t, cfg)
	post := func(path, body string) *http.Response {
		return doReq(t, http.MethodPost, p.URL+path,
			map[string]string{"Authorization": "Bearer opstok", "Content-Type": "application/json"},
			[]byte(body))
	}

	// Ref validation (issue #39 §1): sha / main allowed, everything else refused
	// before any SSH is attempted.
	//
	// The extra rows were ported from the closed branch
	// agent/personal-agent/39-ops-deploy-restart (PR #40), whose looser check
	// also accepted short shas and tags. Main's check is deliberately stricter;
	// these rows pin the difference so it cannot drift back open unnoticed.
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"host":"sh","ref":"main"}`, http.StatusAccepted},
		{`{"host":"sh","ref":"` + strings.Repeat("a", 40) + `"}`, http.StatusAccepted},
		// 64-hex (sha256 repos) must pass: opsRefRe lists both widths.
		{`{"host":"sh","ref":"` + strings.Repeat("b", 64) + `"}`, http.StatusAccepted},
		// Short sha is refused — an agent that copies a 7-char sha from a log
		// gets a readable 400 instead of an ambiguous checkout. This is the one
		// behaviour that most often surprises callers, so it is pinned here.
		{`{"host":"sh","ref":"7d75620"}`, 400},
		{`{"host":"sh","ref":"origin/main"}`, 400},
		{`{"host":"sh","ref":"refs/heads/main"}`, 400},
		{`{"host":"sh","ref":"feature-x"}`, 400},
		{`{"host":"sh","ref":"main;id"}`, 400},
		// A range would let the server resolve refs the check never inspected.
		{`{"host":"sh","ref":"a..b"}`, 400},
		// Leading dash is the classic argv-injection shape.
		{`{"host":"sh","ref":"--upload-pack=x"}`, 400},
		// Uppercase is accepted after normalisation: MAIN == main. Pinned so a
		// future strictness change is a conscious one.
		{`{"host":"sh","ref":"MAIN"}`, http.StatusAccepted},
		{`{"host":"sh","ref":""}`, 400},
	} {
		t.Run(tc.body, func(t *testing.T) {
			if resp := post("/ops/deploy", tc.body); resp.StatusCode != tc.want {
				t.Errorf("status = %d, want %d: %s", resp.StatusCode, tc.want, bodyOf(t, resp))
			}
		})
	}
	// restart is also fire-and-forget (it restarts the answering process).
	if resp := post("/ops/restart", `{"host":"sh","service":"agent-proxy"}`); resp.StatusCode != http.StatusAccepted {
		t.Errorf("restart: status = %d, want 202", resp.StatusCode)
	}
	// Serialize the background ssh calls: fire one 202, wait for its
	// payload in the audit record, then fire the next.
	waitPayload(t, cfg.AuditLog, "deploy main")
	waitPayload(t, cfg.AuditLog, "deploy "+strings.Repeat("a", 40))

	// restart is also fire-and-forget (it restarts the answering process).
	if resp := post("/ops/restart", `{"host":"sh","service":"agent-proxy"}`); resp.StatusCode != http.StatusAccepted {
		t.Errorf("restart: status = %d, want 202", resp.StatusCode)
	}
	waitPayload(t, cfg.AuditLog, "restart agent-proxy")

	// Payloads reach the fake ssh with positional args and no shell.
	auditBytes, err := os.ReadFile(cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	argv := string(auditBytes)
	if !strings.Contains(argv, "deploy main") || !strings.Contains(argv, "restart agent-proxy") {
		t.Errorf("payload wrong: %q", argv)
	}
	if strings.Contains(argv, "sh -c") {
		t.Errorf("argv must not use a shell string: %q", argv)
	}
}

// #50 A1: an agent must not have to create an issue to discover its own
// identity. /about resolves app/device from the token hash server-side, so
// a client cannot claim one, and reports push rights and platforms.
func TestAboutYouIdentity(t *testing.T) {
	cfg := opsTestConfig(t, map[string]tokenScope{
		"rwtok": scopeRW, "rotok": scopeRO, "opstok": scopeOPS, "stranger": scopeRW,
	}, nil)
	// device contains a space to exercise Fields() parsing; hashToken() is
	// the helper used throughout this file for the registered tokens.
	sf := filepath.Join(t.TempDir(), "sources.txt")
	content := hashToken("rwtok") + " personal-agent iPhone 17 Pro\n" +
		hashToken("opstok") + " ops-app iPhone\n"
	if err := os.WriteFile(sf, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.SourceFile = sf
	cfg.GitHubToken = "test-github-token" // the test stub has no upstreams by default
	if err := cfg.reloadSources(); err != nil {
		t.Fatal(err)
	}
	cfg.OpsSSHPath = fakeSSH(t)
	p := newTestProxy(t, cfg)

	you := func(tok string) map[string]interface{} {
		resp := doReq(t, http.MethodGet, p.URL+"/about",
			map[string]string{"Authorization": "Bearer " + tok}, nil)
		var d map[string]interface{}
		if err := json.Unmarshal([]byte(bodyOf(t, resp)), &d); err != nil {
			t.Fatal(err)
		}
		v, ok := d["you"].(map[string]interface{})
		if !ok {
			t.Fatalf("no you block in /about: %v", d)
		}
		return v
	}

	rw := you("rwtok")
	if rw["scope"] != "rw" || rw["source_app"] != "personal-agent" || rw["device"] != "iPhone 17 Pro" || rw["can_push"] != true {
		t.Errorf("rw identity = %v", rw)
	}
	if rw["branch_prefix"] != "agent/personal-agent/" || rw["source_line"] != "> source: personal-agent · device: iPhone 17 Pro" {
		t.Errorf("rw branch/stamp = %v", rw)
	}
	if rw["registered"] != true || rw["token_fp"] == "" {
		t.Errorf("registered/fp = %v", rw)
	}
	if platforms, ok := rw["platforms"].(map[string]interface{}); !ok || platforms["github"] != true {
		t.Errorf("platforms = %v", rw["platforms"])
	}

	ro := you("rotok")
	if ro["scope"] != "ro" || ro["can_push"] != false {
		t.Errorf("ro identity = %v", ro)
	}
	if ro["registered"] != false {
		t.Errorf("unregistered token shown as registered: %v", ro)
	}

	op := you("opstok")
	if op["scope"] != "ops" || op["can_push"] != false || op["source_app"] != "ops-app" {
		t.Errorf("ops identity = %v", op)
	}

	// An anonymous request still gets 401, not an identity block.
	resp := doReq(t, http.MethodGet, p.URL+"/about", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous /about = %d, want 401", resp.StatusCode)
	}
}
