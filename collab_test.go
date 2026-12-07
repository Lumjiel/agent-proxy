package main

// End-to-end coverage of the collaboration protocol (issue #30): branch
// protection at the relay, source attribution on issue creation, and the
// source registry itself. Each case maps to an acceptance item.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeSources creates a token sources file and points cfg at it.
func writeSources(t *testing.T, cfg *config, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token_sources.txt")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.SourceFile = p
	if err := cfg.reloadSources(); err != nil {
		t.Fatal(err)
	}
	return p
}

// proxyWithSource builds a proxy backed by the fake platform, with cfg's
// alerts on the sink and the source registry filled in. Both the API bases
// and the git bases point at the fake host: /proxy must not reach the real
// platforms from a test.
func proxyWithSource(t *testing.T, sink *alertSink, cfg *config, up *fakeGitHost) *httptest.Server {
	t.Helper()
	cfg.GitHubBase, cfg.GiteeBase = up.srv.URL, up.srv.URL
	cfg.GitHubToken, cfg.GiteeToken = "gh-real-token", "gt-fake-token"
	cfg.GitHubGitBase, cfg.GiteeGitBase = up.srv.URL, up.srv.URL
	if sink != nil {
		cfg.AlertURL, cfg.AlertCooldown = sink.srv.URL, time.Minute
	}
	return newTestProxy(t, cfg)
}

func TestPushToAProtectedBranchIsRefusedAtTheRelay(t *testing.T) {
	// The fake platform would have accepted the push; what is under test is
	// that the relay refuses it first and says why.
	up := newFakeGitHost(t, http.StatusOK)
	up.reply = func([]byte) []byte { return pushStatusReport(false, "unpack ok", "ok refs/heads/main") }
	sink := newAlertSink(t)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	writeSources(t, cfg, hashToken("tok-rw")+" claude-code-ios iPhone 17 Pro")
	p := proxyWithSource(t, sink, cfg, up)
	url := p.URL + "/git/github/acme/demo.git/git-receive-pack"

	body := pushBody(zeroOID + " " + strings.Repeat("a", 40) + " refs/heads/main")
	resp := doReq(t, http.MethodPost, url, pushHeaders(""), body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 from the relay itself", resp.StatusCode)
	}
	text := bodyOf(t, resp)
	if !strings.Contains(text, "protected") || !strings.Contains(text, "refs/heads/main") {
		t.Errorf("the error must name the protected ref, got: %s", text)
	}
	// The push never reached the platform.
	if got := up.count(); got != 0 {
		t.Errorf("the platform saw %d requests; the relay must refuse before forwarding", got)
	}

	// The operator learns who tried it, with the server-resolved app identity.
	a := sink.await(t, 1)[0]
	if a["event"] != "push_refused" || a["source_app"] != "claude-code-ios" {
		t.Errorf("alert = %v; want event push_refused naming the source app", a)
	}

	// Unprotected branches still go through untouched. A fresh body is
	// needed: the first push consumed its request body in parsePushCommands.
	ok := pushBody(zeroOID + " " + strings.Repeat("b", 40) + " refs/heads/agent/claude-code-ios/30-collab")
	if resp := doReq(t, http.MethodPost, url, pushHeaders(""), ok); resp.StatusCode != http.StatusOK {
		t.Errorf("a feature-branch push got %d, want 200: %s", resp.StatusCode, bodyOf(t, resp))
	}
}

func TestProtectionCanBeTurnedOffAndScoped(t *testing.T) {
	cases := []struct {
		env, want string
	}{
		{"main,release", "main,release"},
		{"off", ""},
		{"", "main"},
	}
	for _, c := range cases {
		t.Setenv("PROTECTED_BRANCHES", c.env)
		got := strings.Join(protectBranches(), ",")
		if got != c.want {
			t.Errorf("PROTECTED_BRANCHES=%q -> %q, want %q", c.env, got, c.want)
		}
	}
	// Unset falls back to the default as well.
	t.Setenv("PROTECTED_BRANCHES", "")
	os.Unsetenv("PROTECTED_BRANCHES")
	if got := strings.Join(protectBranches(), ","); got != "main" {
		t.Errorf("unset -> %q, want main", got)
	}
}

func TestIssueCreationRequiresARegisteredSource(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-a": "rw", "tok-b": "rw"})
	writeSources(t, cfg, hashToken("tok-a")+" claude-code-ios iPhone 17 Pro")
	p := proxyWithSource(t, nil, cfg, up)
	endpoint := p.URL + "/proxy"
	call := func(tok, body string) *http.Response {
		return doReq(t, http.MethodPost, endpoint,
			map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"},
			[]byte(`{"platform":"github","method":"POST","path":"/repos/acme/demo/issues","body":`+body+`}`))
	}

	// Acceptance 4: an unregistered token is refused; the platform never sees it.
	resp := call("tok-b", `{"title":"align: fix the thing","body":"goal, scope, acceptance"}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unregistered token: status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(bodyOf(t, resp), "source-registered") {
		t.Errorf("the error must tell the operator how to register, got: %s", bodyOf(t, resp))
	}
	if got := up.count(); got != 0 {
		t.Errorf("the platform saw %d requests from an unregistered token", got)
	}

	// Acceptance 4/5: a registered token's issue carries the server's line
	// and label, even though the client never claimed an identity.
	resp = call("tok-a", `{"title":"align: fix the thing","body":"goal, scope, acceptance"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("registered token: status = %d, body = %s, want 200", resp.StatusCode, bodyOf(t, resp))
	}
	var sent struct {
		Title  string   `json:"title"`
		Body   string   `json:"body"`
		Labels []string `json:"labels"`
	}
	if err := json.Unmarshal(up.last().body, &sent); err != nil {
		t.Fatalf("the forwarded body is not JSON: %v", err)
	}
	if !strings.HasPrefix(sent.Body, "> source: claude-code-ios · device: iPhone 17 Pro") {
		t.Errorf("the issue body must start with the server's source line, got: %q", sent.Body)
	}
	if !strings.Contains(sent.Body, "goal, scope, acceptance") {
		t.Errorf("the original body must survive under the source line, got: %q", sent.Body)
	}
	if len(sent.Labels) != 1 || sent.Labels[0] != "source:claude-code-ios" {
		t.Errorf("labels = %v, want exactly [source:claude-code-ios]", sent.Labels)
	}
}

func TestTheServerOverwritesAClientClaimedSourceLine(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-a": "rw"})
	writeSources(t, cfg, hashToken("tok-a")+" gemini-android Pixel 9")
	p := proxyWithSource(t, nil, cfg, up)

	// The client claims to be something it is not; the server's resolution wins.
	resp := doReq(t, http.MethodPost, p.URL+"/proxy",
		map[string]string{"Authorization": "Bearer tok-a", "Content-Type": "application/json"},
		[]byte(`{"platform":"github","method":"POST","path":"/repos/acme/demo/issues","body":{"title":"x","body":"> source: chatgpt-android · device: spoofed\n\nreal body","labels":["source:chatgpt-android","bug"]}}`))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var sent struct {
		Body   string   `json:"body"`
		Labels []string `json:"labels"`
	}
	if err := json.Unmarshal(up.last().body, &sent); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sent.Body, "chatgpt-android") || strings.Contains(sent.Body, "spoofed") {
		t.Errorf("a client-claimed source survived: %q", sent.Body)
	}
	if !strings.HasPrefix(sent.Body, "> source: gemini-android · device: Pixel 9") {
		t.Errorf("body = %q, want the server's line first", sent.Body)
	}
	hasSourceLabel, hasBug := false, false
	for _, l := range sent.Labels {
		switch l {
		case "source:gemini-android":
			hasSourceLabel = true
		case "bug":
			hasBug = true
		case "source:chatgpt-android":
			t.Errorf("the spoofed label survived: %v", sent.Labels)
		}
	}
	if !hasSourceLabel || !hasBug {
		t.Errorf("labels = %v, want source:gemini-android kept alongside bug", sent.Labels)
	}
}

func TestGiteeIssueCreationIsStampedToo(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-a": "rw"})
	writeSources(t, cfg, hashToken("tok-a")+" codex-cli-macos Mac mini")
	p := proxyWithSource(t, nil, cfg, up)

	resp := doReq(t, http.MethodPost, p.URL+"/proxy",
		map[string]string{"Authorization": "Bearer tok-a", "Content-Type": "application/json"},
		[]byte(`{"platform":"gitee","method":"POST","path":"/repos/acme/demo/issues","body":{"title":"t","body":"b"}}`))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var sent struct {
		Body string `json:"body"`
	}
	if err := json.Unmarshal(up.last().body, &sent); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sent.Body, "> source: codex-cli-macos · device: Mac mini") {
		t.Errorf("gitee body = %q, want the source line first", sent.Body)
	}
}

func TestSourcesFileIsOptionalAndStrict(t *testing.T) {
	// Absent file: the table is simply empty.
	m, err := loadSources(filepath.Join(t.TempDir(), "missing.txt"))
	if err != nil || len(m) != 0 {
		t.Fatalf("missing file: err=%v len=%d, want an empty table and no error", err, len(m))
	}
	dir := t.TempDir()
	// A malformed line is a hard error: an operator pasting a real token
	// instead of its hash must not have it silently ignored.
	for _, bad := range []string{
		"not-a-hash some-app",
		hashToken("x")[:63] + " some-app",
		hashToken("x") + " Bad_App",
		hashToken("x"),
	} {
		p := filepath.Join(dir, "s.txt")
		if err := os.WriteFile(p, []byte(bad+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSources(p); err == nil {
			t.Errorf("loadSources accepted %q", bad)
		}
	}
	// A good line parses, device text included.
	p := filepath.Join(dir, "good.txt")
	if err := os.WriteFile(p, []byte("# comment\n"+hashToken("x")+" claude-code-ios iPhone 17 Pro / iOS 26.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err = loadSources(p)
	if err != nil || len(m) != 1 {
		t.Fatalf("good file: err=%v len=%d", err, len(m))
	}
	src := m[hashToken("x")]
	if src.App != "claude-code-ios" || src.Device != "iPhone 17 Pro / iOS 26.1" {
		t.Errorf("parsed %+v", src)
	}
}

func TestAuditCarriesTheSourceApp(t *testing.T) {
	cfg := testConfig(t, map[string]string{"tok-a": "rw"})
	writeSources(t, cfg, hashToken("tok-a")+" claude-code-ios iPhone")
	hash := hashToken("tok-a")
	if got := cfg.sourceField(hash[:8]); got != "claude-code-ios" {
		t.Errorf("sourceField = %q, want claude-code-ios", got)
	}
	if got := cfg.sourceField(hash); got != "" {
		t.Error("sourceField accepted a full hash; it is fingerprint-keyed by design")
	}
	if got := cfg.sourceField("-"); got != "" {
		t.Errorf("sourceField(\"-\") = %q, want empty", got)
	}
	if got := cfg.sourceField(strings.Repeat("a", 8)); got != "" {
		t.Errorf("sourceField of an unknown fp = %q, want empty", got)
	}
}

func TestAttributionKeysOffTheTokenOnly(t *testing.T) {
	// Attribution comes from which token made the call, not from anything
	// the request carries: nothing in a query or header can change the
	// identity the server records.
	cfg := testConfig(t, map[string]string{"tok-a": "rw"})
	writeSources(t, cfg, hashToken("tok-a")+" claude-code-ios iPhone")
	src, ok := cfg.sourceForRequest(hashToken("tok-a"))
	if !ok || src.App != "claude-code-ios" {
		t.Fatalf("sourceForRequest = %+v ok=%v", src, ok)
	}
	if src.line() != "> source: claude-code-ios · device: iPhone" {
		t.Errorf("line = %q", src.line())
	}
	if src.label() != "source:claude-code-ios" {
		t.Errorf("label = %q", src.label())
	}
	// An unregistered token yields nothing, even for a write.
	if _, ok := cfg.sourceForRequest(hashToken("tok-b")); ok {
		t.Error("an unregistered token resolved to a source")
	}
}

// Real git compresses receive-pack bodies with gzip; the guard must see
// through it, and the platform must still receive exactly what the client
// sent (found live: the plain-body tests passed while every real push
// sailed through, because parsePushCommands used to bail on any
// Content-Encoding).
func TestAGzippedPushToAProtectedBranchIsStillRefused(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	up.reply = func([]byte) []byte { return pushStatusReport(false, "unpack ok", "ok refs/heads/main") }
	sink := newAlertSink(t)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	writeSources(t, cfg, hashToken("tok-rw")+" claude-code-ios iPhone 17 Pro")
	p := proxyWithSource(t, sink, cfg, up)

	raw := pushBody(zeroOID + " " + strings.Repeat("a", 40) + " refs/heads/main")
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	hdr := pushHeaders("")
	hdr["Content-Encoding"] = "gzip"
	resp := doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/git-receive-pack", hdr, buf.Bytes())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want the relay's 403 despite the compressed body", resp.StatusCode)
	}
	if !strings.Contains(bodyOf(t, resp), "refs/heads/main is protected") {
		t.Errorf("the error must name the protected ref, got: %s", bodyOf(t, resp))
	}
	if got := up.count(); got != 0 {
		t.Errorf("the platform saw %d requests from a compressed push", got)
	}
	a := sink.await(t, 1)[0]
	if a["event"] != "push_refused" {
		t.Errorf("alert event = %v, want push_refused", a["event"])
	}

	// Forwarding fidelity: a compressed push to an unprotected branch must
	// hand the platform a byte-identical inflated body.
	ok := pushBody(zeroOID + " " + strings.Repeat("b", 40) + " refs/heads/agent/x/1")
	buf.Reset()
	zw = gzip.NewWriter(&buf)
	zw.Write(ok)
	zw.Close()
	resp = doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/git-receive-pack", hdr, buf.Bytes())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("feature-branch gzip push: status = %d, body = %s, want 200", resp.StatusCode, bodyOf(t, resp))
	}
	// The fake host saw every git-receive-pack body; the last one is the
	// feature-branch push and must match the inflated bytes.
	forwarded := up.last().body
	if !bytes.Equal(forwarded, ok) {
		t.Errorf("the platform received %d bytes, want the %d inflated bytes byte for byte", len(forwarded), len(ok))
	}
}

// A body that claims gzip but is not one must still reach the platform
// untouched, byte for byte.
func TestAFakeGzipBodyIsForwardedUntouched(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	// Protection on, but the ref is unprotected: the push must go through.
	cfg.ProtectedBranches = []string{"main"}
	writeSources(t, cfg, hashToken("tok-rw")+" claude-code-ios iPhone")
	p := proxyWithSource(t, nil, cfg, up)

	body := pushBody(zeroOID + " " + strings.Repeat("c", 40) + " refs/heads/agent/x/2")
	resp := doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/git-receive-pack",
		map[string]string{"Authorization": "Basic " + basicAuth("git", "tok-rw"), "Content-Encoding": "gzip"}, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if !bytes.Equal(up.last().body, body) {
		t.Errorf("the platform received %d bytes, want the original %d byte for byte", len(up.last().body), len(body))
	}
}

// End-to-end with a real git client and branch protection ON: this is the
// combination that caught nothing until it ran live — plain-body unit tests
// pass and the main end-to-end suite runs unprotected, while every real push
// (which real git gzips) sailed past the guard. Skip conditions match
// TestGitRelayEndToEnd: no git / no git-http-backend means skipped, and CI
// is the authority there.
func TestGitRelayProtectedBranchEndToEnd(t *testing.T) {
	gitHTTPBackend(t)
	scratch := t.TempDir()
	g := newGitRunner(t)
	backend := gitHTTPBackend(t)
	repos := filepath.Join(scratch, "platform")
	bare := filepath.Join(repos, "acme", "demo.git")
	if err := os.MkdirAll(filepath.Dir(bare), 0o755); err != nil {
		t.Fatal(err)
	}
	origin := startGitOrigin(t, backend, repos, "Basic "+basicAuth("x-access-token", "gh-real-token"))
	g.must(scratch, "init", "-q", "--bare", "-b", "main", bare)
	g.must(scratch, "config", "-f", filepath.Join(bare, "config"), "http.receivepack", "true")
	seed := filepath.Join(scratch, "seed")
	g.must(scratch, "init", "-q", "-b", "main", seed)
	writeFile(t, filepath.Join(seed, "README.md"), "# demo")
	g.must(seed, "add", "README.md")
	g.must(seed, "commit", "-q", "-m", "init")
	g.must(seed, "push", "-q", bare, "main")
	seedSHA := g.must(seed, "rev-parse", "HEAD")

	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken = "gh-real-token"
	cfg.GitHubGitBase = origin.URL
	cfg.ProtectedBranches = []string{"main"}
	p := newTestProxy(t, cfg)
	host := strings.TrimPrefix(p.URL, "http://")
	remote := "http://tok-rw@" + host + "/git/github/acme/demo.git"

	work := filepath.Join(scratch, "work")
	g.must(scratch, "clone", "-q", remote, work)
	g.must(work, "config", "user.email", "verify@localhost")
	g.must(work, "config", "user.name", "verify")
	writeFile(t, filepath.Join(work, "change.txt"), "content")
	g.must(work, "add", "-A")
	g.must(work, "commit", "-q", "-m", "try main")

	// A real push to the protected branch must be refused by the relay, and
	// the branch must not move.
	if _, err := g.run(work, "push", "origin", "main"); err == nil {
		t.Fatalf("a real git push to main went through; the guard never fired")
	}
	if got := g.must(bare, "rev-parse", "refs/heads/main"); got != seedSHA {
		t.Fatalf("platform main moved to %s, want %s", got[:10], seedSHA[:10])
	}

	// The same client pushing a feature branch goes through untouched.
	g.must(work, "push", "-q", "origin", "HEAD:refs/heads/agent/verify/guard")
	if got := g.must(bare, "rev-parse", "refs/heads/agent/verify/guard"); got[:10] != g.must(work, "rev-parse", "HEAD")[:10] {
		t.Fatalf("the feature-branch push did not arrive intact")
	}
}

// A shallow clone is the documented way for an agent to take a quick look
// (--depth 1). Git puts a "shallow <oid>" pkt-line in front of the ref
// updates of a push from such a clone. parsePushCommands used to stop at
// that line, see zero refs, and let the push through — the exact way a
// real force-push to main got past the guard on 2026-12-07. The guard is
// a security boundary: anything it cannot parse must be REFUSED, not
// waved through.
func TestShallowPushCannotBypassTheGuard(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	sink := newAlertSink(t)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	writeSources(t, cfg, hashToken("tok-rw")+" claude-code-ios iPhone")
	p := proxyWithSource(t, sink, cfg, up)
	url := p.URL + "/git/github/acme/demo.git/git-receive-pack"

	// A force-create of main behind a shallow preamble, plus the same body
	// gzip-compressed (real git compresses receive-pack bodies).
	command := pktLine(zeroOID + " " + strings.Repeat("a", 40) + " refs/heads/main\x00report-status side-band-64k\n")
	shallow := pktLine("shallow " + strings.Repeat("b", 40) + "\n")
	plain := append(append(shallow, command...), []byte("0000")...)
	flushAt := len(plain) - 4 // locate the flush-pkt written as literal text above

	for _, tc := range []struct {
		name, encoding string
		body           []byte
	}{
		{"plain shallow preamble", "", plain[:flushAt]},
		{"gzip shallow preamble", "gzip", compressGzip(t, plain[:flushAt])},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hdr := pushHeaders("")
			if tc.encoding != "" {
				hdr["Content-Encoding"] = tc.encoding
			}
			resp := doReq(t, http.MethodPost, url, hdr, tc.body)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 — a shallow push to main must never slip through", resp.StatusCode)
			}
			text := bodyOf(t, resp)
			if !strings.Contains(text, "cannot verify") && !strings.Contains(text, "protected") {
				t.Errorf("the refusal must say why, got: %s", text)
			}
			if got := up.count(); got != 0 {
				t.Errorf("the platform saw %d requests; the relay must refuse before forwarding", got)
			}
		})
	}
}

// A push with no ref updates at all is not a real push: refuse it too,
// instead of treating "we saw nothing" as "nothing to protect".
func TestAnUnparseablePushIsRefusedNotForwarded(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	p := proxyWithSource(t, nil, cfg, up)
	url := p.URL + "/git/github/acme/demo.git/git-receive-pack"

	for name, body := range map[string][]byte{
		"not pkt-line":  []byte("this is not a pkt-line stream"),
		"cut short":     []byte("00a4too short"),
		"empty command": []byte("0000"),
	} {
		t.Run(name, func(t *testing.T) {
			resp := doReq(t, http.MethodPost, url, pushHeaders(""), body)
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("status = %d, want 403 for an unverifiable push", resp.StatusCode)
			}
		})
	}
	if got := up.count(); got != 0 {
		t.Errorf("the platform saw %d unverifiable push(es)", got)
	}
}

func compressGzip(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The original bypass, end to end with a real git client: a --depth 1
// clone (the documented quick-look path) must not be able to force a
// protected branch. This is the exact shape that reached main on 2026-12-07.
func TestRealGitShallowCloneCannotForceMain(t *testing.T) {
	gitHTTPBackend(t)
	scratch := t.TempDir()
	g := newGitRunner(t)
	backend := gitHTTPBackend(t)
	repos := filepath.Join(scratch, "platform")
	bare := filepath.Join(repos, "acme", "demo.git")
	if err := os.MkdirAll(filepath.Dir(bare), 0o755); err != nil {
		t.Fatal(err)
	}
	origin := startGitOrigin(t, backend, repos, "Basic "+basicAuth("x-access-token", "gh-real-token"))
	g.must(scratch, "init", "-q", "--bare", "-b", "main", bare)
	g.must(scratch, "config", "-f", filepath.Join(bare, "config"), "http.receivepack", "true")
	seed := filepath.Join(scratch, "seed")
	g.must(scratch, "init", "-q", "-b", "main", seed)
	writeFile(t, filepath.Join(seed, "README.md"), "# demo")
	g.must(seed, "add", "README.md")
	g.must(seed, "commit", "-q", "-m", "init")
	g.must(seed, "push", "-q", bare, "main")
	seedSHA := g.must(bare, "rev-parse", "refs/heads/main")

	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken = "gh-real-token"
	cfg.GitHubGitBase = origin.URL
	cfg.ProtectedBranches = []string{"main"}
	p := newTestProxy(t, cfg)
	host := strings.TrimPrefix(p.URL, "http://")
	remote := "http://tok-rw@" + host + "/git/github/acme/demo.git"

	shallow := filepath.Join(scratch, "shallow")
	g.must(scratch, "clone", "-q", "--depth", "1", remote, shallow)
	if got := g.must(shallow, "rev-parse", "--is-shallow-repository"); got != "true" {
		t.Fatal("the clone is not shallow — this test proves nothing")
	}
	writeFile(t, filepath.Join(shallow, "evil.txt"), "attempted bypass")
	g.must(shallow, "add", "-A")
	g.must(shallow, "commit", "-q", "-m", "bypass attempt")
	if _, err := g.run(shallow, "push", "--force", "origin", "HEAD:main"); err == nil {
		t.Fatal("a shallow force-push reached main; the bypass is still open")
	}
	if got := g.must(bare, "rev-parse", "refs/heads/main"); got != seedSHA {
		t.Fatalf("main moved to %s — the guarded branch was overwritten", got[:10])
	}
}
