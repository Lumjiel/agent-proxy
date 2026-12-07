package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// smartHTTPRef is a minimal smart-HTTP advertisement: one pkt-line naming the
// service, then a flush-pkt.
const smartHTTPRef = `001e# service=git-upload-pack
0000`

// ---------- scaffolding ----------

// testConfig builds a config by hand: no environment variables, no files on
// disk except a throwaway audit log.
func testConfig(t *testing.T, tokens map[string]string) *config {
	t.Helper()
	audit, err := os.CreateTemp(t.TempDir(), "audit-*.log")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	cache := make(map[string]tokenScope, len(tokens))
	for tok, scope := range tokens {
		cache[hashToken(tok)] = tokenScope(scope)
	}
	c := &config{
		GitHubBase:    "https://api.github.com",
		GiteeBase:     "https://gitee.com/api/v5",
		GitHubGitBase: defaultGitHubGitBase,
		GiteeGitBase:  defaultGiteeGitBase,
		MaxBody:       10 << 20,
		TokenCache:    cache,
		SHA:           newSHACache(100, time.Minute),
		BatchTime:     15 * time.Second,
		BatchCnc:      8,
		HTTPClient:    &http.Client{Transport: tr, Timeout: 15 * time.Second},
		AuditFile:     audit,
		AuditLog:      audit.Name(),
		sources:       newSourcesLookup(),
		// Tests opt out of branch protection explicitly when they need to
		// push a protected ref; the production default (main) stays on.
		ProtectedBranches: []string{"main"},
	}
	// Same redirect policy as production: the relay hands redirects back.
	c.GitClient = &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

// newTestProxy serves the production handler stack for one config.
func newTestProxy(t *testing.T, c *config) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(newHandler(&server{cfg: c}))
	t.Cleanup(srv.Close)
	return srv
}

type gitCall struct {
	method, path, query, auth, proto, cenc, ctype string
	body                                          []byte
}

// fakeGitHost stands in for github.com / gitee.com: it records what the relay
// forwarded and answers like a git smart-HTTP endpoint.
type fakeGitHost struct {
	srv    *httptest.Server
	status int // 401 = a platform rejecting the relayed credential
	mu     sync.Mutex
	calls  []gitCall
	reply  func(body []byte) []byte // custom receive-pack reply; nil = "everything accepted"
}

func newFakeGitHost(t *testing.T, status int) *fakeGitHost {
	f := &fakeGitHost{status: status}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.calls = append(f.calls, gitCall{
			method: r.Method, path: r.URL.Path, query: r.URL.RawQuery,
			auth: r.Header.Get("Authorization"), proto: r.Header.Get("Git-Protocol"),
			cenc: r.Header.Get("Content-Encoding"), ctype: r.Header.Get("Content-Type"),
			body: body,
		})
		st := f.status
		f.mu.Unlock()
		if st == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="platform"`)
			http.Error(w, "Bad credentials", st)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/git-receive-pack") {
			// HTTP 200 whatever the platform decided: the verdict is in the body.
			w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
			w.WriteHeader(http.StatusOK)
			if f.reply != nil {
				_, _ = w.Write(f.reply(body))
				return
			}
			lines := []string{"unpack ok"}
			for _, ref := range requestedRefs(body) {
				lines = append(lines, "ok "+ref)
			}
			_, _ = w.Write(pushStatusReport(false, lines...))
			return
		}
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(smartHTTPRef))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGitHost) setStatus(st int) {
	f.mu.Lock()
	f.status = st
	f.mu.Unlock()
}

func (f *fakeGitHost) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeGitHost) last() gitCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[len(f.calls)-1]
}

func doReq(t *testing.T, method, url string, headers map[string]string, body []byte) *http.Response {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func bodyOf(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// rwHeader presents the proxy token the way git does.
var rwHeader = map[string]string{"Authorization": "Basic " + basicAuth("git", "tok-rw")}

// ---------- unit tests: no git client needed ----------

func TestGitRelayForwardsSmartHTTP(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken = "gh-real-token"
	cfg.GitHubGitBase = up.srv.URL
	p := newTestProxy(t, cfg)

	hdr := map[string]string{"Authorization": "Basic " + basicAuth("git", "tok-rw"), "Git-Protocol": "version=2"}
	resp := doReq(t, http.MethodGet, p.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", hdr, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, bodyOf(t, resp))
	}
	if got := bodyOf(t, resp); got != smartHTTPRef {
		t.Errorf("body relayed = %q, want %q", got, smartHTTPRef)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/x-git-upload-pack-advertisement" {
		t.Errorf("Content-Type relayed = %q", got)
	}
	got := up.last()
	if got.method != http.MethodGet || got.path != "/acme/demo.git/info/refs" || got.query != "service=git-upload-pack" {
		t.Errorf("upstream request = %s %s?%s", got.method, got.path, got.query)
	}
	if want := "Basic " + basicAuth("x-access-token", "gh-real-token"); got.auth != want {
		t.Errorf("upstream Authorization = %q, want the platform token (never the proxy token)", got.auth)
	}
	if got.proto != "version=2" {
		t.Errorf("Git-Protocol not relayed: %q", got.proto)
	}
}

func TestGitRelayStreamsRequestBody(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken = "gh-real-token"
	cfg.GitHubGitBase = up.srv.URL
	p := newTestProxy(t, cfg)

	payload := bytes.Repeat([]byte("PACK"), 300000) // 1.2 MB: larger than any relay buffer
	hdr := map[string]string{
		"Authorization":    "Basic " + basicAuth("git", "tok-rw"),
		"Content-Type":     "application/x-git-upload-pack-request",
		"Content-Encoding": "gzip", // git compresses large negotiation requests
		"Git-Protocol":     "version=2",
	}
	resp := doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/git-upload-pack", hdr, payload)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, bodyOf(t, resp))
	}
	got := up.last()
	if !bytes.Equal(got.body, payload) {
		t.Errorf("request body altered: %d bytes relayed of %d", len(got.body), len(payload))
	}
	if got.cenc != "gzip" || got.ctype != "application/x-git-upload-pack-request" {
		t.Errorf("Content-Encoding / Content-Type not relayed: %q / %q", got.cenc, got.ctype)
	}
}

func TestGitRelayAcceptsEveryCredentialFormGitCanSend(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken = "gh-real-token"
	cfg.GitHubGitBase = up.srv.URL
	p := newTestProxy(t, cfg)
	url := p.URL + "/git/github/acme/demo.git/info/refs?service=git-upload-pack"

	cases := []struct {
		name, header string
		want         int
	}{
		{"password form (git sends user:token)", "Basic " + basicAuth("git", "tok-rw"), http.StatusOK},
		{"username-only form (https://<token>@host)", "Basic " + basicAuth("tok-rw", ""), http.StatusOK},
		{"bearer", "Bearer tok-rw", http.StatusOK},
		{"no credential", "", http.StatusUnauthorized},
		{"unknown token", "Bearer nope", http.StatusUnauthorized},
		{"malformed basic", "Basic !!!", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		hdr := map[string]string{}
		if tc.header != "" {
			hdr["Authorization"] = tc.header
		}
		before := up.count()
		resp := doReq(t, http.MethodGet, url, hdr, nil)
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status = %d, want %d (%s)", tc.name, resp.StatusCode, tc.want, bodyOf(t, resp))
		}
		if tc.want == http.StatusOK {
			continue
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != `Basic realm="agent-proxy"` {
			t.Errorf("%s: WWW-Authenticate = %q; git only sends credentials after a Basic challenge", tc.name, got)
		}
		if up.count() != before {
			t.Errorf("%s: an unauthenticated request reached the platform", tc.name)
		}
	}
}

func TestGitRelayRefusesTokenInQueryString(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken = "gh-real-token"
	cfg.GitHubGitBase = up.srv.URL
	p := newTestProxy(t, cfg)

	resp := doReq(t, http.MethodGet, p.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack&token=tok-rw", nil, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400: %s", resp.StatusCode, bodyOf(t, resp))
	}
	if up.count() != 0 {
		t.Errorf("a query-string token reached the platform %d time(s)", up.count())
	}
}

func TestGitRelayReadOnlyTokenFetchesButCannotPush(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw", "tok-ro": "ro"})
	cfg.GitHubToken = "gh-real-token"
	cfg.GitHubGitBase = up.srv.URL
	p := newTestProxy(t, cfg)
	base := p.URL + "/git/github/acme/demo.git/"
	ro := map[string]string{"Authorization": "Basic " + basicAuth("git", "tok-ro")}

	if resp := doReq(t, http.MethodGet, base+"info/refs?service=git-upload-pack", ro, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("ro fetch: status = %d, want 200: %s", resp.StatusCode, bodyOf(t, resp))
	}
	before := up.count()
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, base + "info/refs?service=git-receive-pack"},
		{http.MethodPost, base + "git-receive-pack"},
	} {
		resp := doReq(t, c.method, c.path, ro, []byte("0000"))
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("ro %s %s: status = %d, want 403", c.method, c.path, resp.StatusCode)
		}
		if body := bodyOf(t, resp); !strings.Contains(body, `"scope":"ro"`) {
			t.Errorf("ro push refusal should name the scope, got: %s", body)
		}
	}
	if up.count() != before {
		t.Errorf("a read-only push reached the platform")
	}
	// An rw token is not second-guessed: push discovery and the push go through.
	if resp := doReq(t, http.MethodGet, base+"info/refs?service=git-receive-pack", rwHeader, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("rw push discovery: status = %d, want 200", resp.StatusCode)
	}
	rwPush := pushBody(zeroOID + " " + strings.Repeat("a", 40) + " refs/heads/topic")
	if resp := doReq(t, http.MethodPost, base+"git-receive-pack", rwHeader, rwPush); resp.StatusCode != http.StatusOK {
		t.Errorf("rw push: status = %d, want 200", resp.StatusCode)
	}
}

func TestGitRelayUpstreamCredentialRejectionIsNotTheAgentsFault(t *testing.T) {
	up := newFakeGitHost(t, http.StatusUnauthorized) // the platform rejects the server's token
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken = "expired-token"
	cfg.GitHubGitBase = up.srv.URL
	p := newTestProxy(t, cfg)

	resp := doReq(t, http.MethodGet, p.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", rwHeader, nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502: %s", resp.StatusCode, bodyOf(t, resp))
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "" {
		t.Errorf("a Basic challenge would make git prompt for a password the agent does not have; got %q", got)
	}
	if body := bodyOf(t, resp); !strings.Contains(body, "GITHUB_TOKEN") {
		t.Errorf("the agent should be told this is a server-side credential problem, got: %s", body)
	}
}

func TestGitRelayGiteeAccountLookup(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	var lookups int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&lookups, 1)
		if r.URL.Path != "/api/v5/user" || r.URL.Query().Get("access_token") != "gitee-token" {
			http.Error(w, "unexpected request: "+r.URL.String(), http.StatusBadRequest)
			return
		}
		if n == 1 {
			http.Error(w, "transient failure", http.StatusInternalServerError) // the first lookup fails
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"login":"alice","name":"Alice"}`)
	}))
	t.Cleanup(api.Close)

	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GiteeToken = "gitee-token"
	cfg.GiteeBase = api.URL + "/api/v5"
	cfg.GiteeGitBase = up.srv.URL
	p := newTestProxy(t, cfg)
	url := p.URL + "/git/gitee/acme/demo.git/info/refs?service=git-upload-pack"
	want := "Basic " + basicAuth("alice", "gitee-token")

	// A failed lookup fails that request only; the next one must retry.
	if resp := doReq(t, http.MethodGet, url, rwHeader, nil); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("first request: status = %d, want 502 while the lookup fails: %s", resp.StatusCode, bodyOf(t, resp))
	}
	for i := 0; i < 3; i++ {
		if resp := doReq(t, http.MethodGet, url, rwHeader, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status = %d, want 200: %s", i+2, resp.StatusCode, bodyOf(t, resp))
		}
		if got := up.last().auth; got != want {
			t.Fatalf("upstream Authorization = %q, want %q", got, want)
		}
	}
	if n := atomic.LoadInt32(&lookups); n != 2 {
		t.Errorf("lookups = %d, want 2 (one failure, one success that is then cached)", n)
	}

	// GITEE_USERNAME skips the lookup entirely.
	cfg.GiteeUsername = "bob"
	p2 := newTestProxy(t, cfg)
	if resp := doReq(t, http.MethodGet, p2.URL+"/git/gitee/acme/demo.git/info/refs?service=git-upload-pack", rwHeader, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("override: status = %d: %s", resp.StatusCode, bodyOf(t, resp))
	}
	if got, want := up.last().auth, "Basic "+basicAuth("bob", "gitee-token"); got != want {
		t.Errorf("override: upstream Authorization = %q, want %q", got, want)
	}
	if n := atomic.LoadInt32(&lookups); n != 2 {
		t.Errorf("override: lookups = %d, want 2", n)
	}
}

func TestGitRelayRejectsNonSmartHTTPPaths(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken = "gh-real-token"
	cfg.GitHubGitBase = up.srv.URL
	p := newTestProxy(t, cfg)

	for _, path := range []string{
		"/git/github/acme/info/refs",             // no repo segment
		"/git/bitbucket/acme/demo.git/info/refs", // not a supported platform
		"/git/github/acme/demo.git/HEAD",         // a dumb-HTTP file, not smart HTTP
		"/git/github/acme/demo.git/objects/pack", // the pack store is not exposed
	} {
		if resp := doReq(t, http.MethodGet, p.URL+path, rwHeader, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, resp.StatusCode)
		}
	}
	// Each endpoint is pinned to its protocol method.
	if resp := doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", rwHeader, []byte("0000")); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST info/refs: status = %d, want 405", resp.StatusCode)
	}
	if resp := doReq(t, http.MethodGet, p.URL+"/git/github/acme/demo.git/git-upload-pack", rwHeader, nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET git-upload-pack: status = %d, want 405", resp.StatusCode)
	}
	if up.count() != 0 {
		t.Errorf("invalid requests reached the platform %d time(s)", up.count())
	}
}

// ---------- end-to-end with a real git client ----------

// gitHTTPBackend locates git-http-backend, the smart-HTTP server that ships
// with every git installation.
func gitHTTPBackend(t *testing.T) string {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	out, err := exec.Command(git, "--exec-path").Output()
	if err != nil {
		t.Skip("git --exec-path failed:", err)
	}
	for _, name := range []string{"git-http-backend", "git-http-backend.exe"} {
		p := filepath.Join(strings.TrimSpace(string(out)), name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("git-http-backend not found")
	return ""
}

// gitRunner drives git with the developer's global and system config ignored,
// so the test does not depend on local proxies, credential helpers or autocrlf.
type gitRunner struct {
	t       *testing.T
	global  string
	scratch string
}

func newGitRunner(t *testing.T) gitRunner {
	global := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(global, []byte("# isolated test config"), 0o600); err != nil {
		t.Fatal(err)
	}
	return gitRunner{t: t, global: global, scratch: t.TempDir()}
}

func (g gitRunner) run(dir string, args ...string) (string, error) {
	full := append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid",
		"-c", "credential.helper=", "-c", "http.proxy="}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+g.global)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// forTest binds the runner to a subtest so a failure is attributed to it.
func (g gitRunner) forTest(t *testing.T) gitRunner {
	g.t = t
	return g
}

func (g gitRunner) must(dir string, args ...string) string {
	g.t.Helper()
	out, err := g.run(dir, args...)
	if err != nil {
		g.t.Fatalf("git %s: %v -- %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(out)
}

func (g gitRunner) fails(dir string, args ...string) {
	g.t.Helper()
	out, err := g.run(dir, args...)
	if err == nil {
		g.t.Fatalf("git %s unexpectedly succeeded -- %s", strings.Join(args, " "), out)
	}
}

// startGitOrigin runs a real git smart-HTTP server that only answers to the
// exact Authorization header the relay is supposed to inject.
func startGitOrigin(t *testing.T, backend, repos, wantAuth string) *httptest.Server {
	cgiHandler := &cgi.Handler{Path: backend,
		Env: []string{"GIT_PROJECT_ROOT=" + repos, "GIT_HTTP_EXPORT_ALL=1"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			w.Header().Set("WWW-Authenticate", `Basic realm="origin"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		// net/http/cgi rejects chunked bodies, and git switches to chunked for
		// pushes above http.postBuffer: assemble those first.
		if r.ContentLength < 0 && r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			r.TransferEncoding = nil // net/http/cgi refuses anything still marked chunked
		}
		cgiHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGitRelayEndToEnd(t *testing.T) {
	g := newGitRunner(t)
	backend := gitHTTPBackend(t)
	scratch := g.scratch

	// The "platform": a bare repo served over smart HTTP by git-http-backend,
	// answering only to the credential the relay has to inject.
	repos := filepath.Join(scratch, "platform")
	bare := filepath.Join(repos, "acme", "demo.git") // the relay asks the platform for /acme/demo.git/...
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

	cfg := testConfig(t, map[string]string{"tok-rw": "rw", "tok-ro": "ro"})
	cfg.GitHubToken = "gh-real-token"
	cfg.GitHubGitBase = origin.URL
	// The end-to-end suite exercises plain relay behaviour — clone, push,
	// force-push, deletion — against a disposable origin. Branch protection
	// deliberately stays off here; collab_test.go covers it end to end.
	cfg.ProtectedBranches = nil
	p := newTestProxy(t, cfg)
	host := strings.TrimPrefix(p.URL, "http://")
	remote := func(tok string) string {
		return "http://git:" + tok + "@" + host + "/git/github/acme/demo.git"
	}
	tip := seedSHA // what the platform's main points at

	t.Run("anonymous clone is refused with a Basic challenge", func(t *testing.T) {
		g := g.forTest(t)
		resp := doReq(t, http.MethodGet, p.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", nil, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", resp.StatusCode)
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != `Basic realm="agent-proxy"` {
			t.Errorf("WWW-Authenticate = %q", got)
		}
		g.fails(scratch, "clone", "-q", "http://"+host+"/git/github/acme/demo.git", filepath.Join(scratch, "anon"))
	})

	t.Run("clone and pull with the proxy token; several files, one commit, one push", func(t *testing.T) {
		g := g.forTest(t)
		a, c := filepath.Join(scratch, "a"), filepath.Join(scratch, "c")
		g.must(scratch, "clone", "-q", remote("tok-rw"), a)
		g.must(scratch, "clone", "-q", "http://tok-rw@"+host+"/git/github/acme/demo.git", c) // username-only form
		for _, d := range []string{a, c} {
			if got := g.must(d, "rev-parse", "HEAD"); got != seedSHA {
				t.Fatalf("HEAD = %s, want %s", got, seedSHA)
			}
		}
		// A 3 MB blob checks byte-exact streaming in both directions. With an
		// isolated git config the push exceeds http.postBuffer, so the body
		// arrives chunked.
		blob := make([]byte, 3<<20)
		if _, err := rand.Read(blob); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(a, "data.bin"), string(blob))
		writeFile(t, filepath.Join(a, "src", "main.go"), "package main")
		writeFile(t, filepath.Join(a, "README.md"), "# demo changed")
		g.must(a, "add", "-f", ".")
		g.must(a, "commit", "-q", "-m", "three files, one commit")
		g.must(a, "push", "-q", "origin", "main")
		tip = g.must(a, "rev-parse", "HEAD")

		g.must(c, "pull", "-q")
		if got := g.must(c, "rev-parse", "HEAD"); got != tip {
			t.Fatalf("pull: HEAD = %s, want %s", got, tip)
		}
		back, err := os.ReadFile(filepath.Join(c, "data.bin"))
		if err != nil || !bytes.Equal(back, blob) {
			t.Fatalf("3 MB blob is not byte-identical after push + pull (err = %v, %d bytes)", err, len(back))
		}
	})

	t.Run("a read-only token fetches but cannot push", func(t *testing.T) {
		g := g.forTest(t)
		b := filepath.Join(scratch, "b")
		g.must(scratch, "clone", "-q", remote("tok-ro"), b)
		writeFile(t, filepath.Join(b, "ro.txt"), "written by a read-only token")
		g.must(b, "add", "-A")
		g.must(b, "commit", "-q", "-m", "from ro")
		g.fails(b, "push", "-q", "origin", "main")
	})

	t.Run("branches, non-fast-forward, force push and branch deletion", func(t *testing.T) {
		g := g.forTest(t)
		a, c := filepath.Join(scratch, "a"), filepath.Join(scratch, "c")
		g.must(a, "checkout", "-q", "-b", "topic")
		writeFile(t, filepath.Join(a, "topic.txt"), "topic")
		g.must(a, "add", "-A")
		g.must(a, "commit", "-q", "-m", "topic")
		g.must(a, "push", "-q", "origin", "topic")
		g.must(c, "fetch", "-q", "origin")
		if got, want := g.must(c, "rev-parse", "origin/topic"), g.must(a, "rev-parse", "topic"); got != want {
			t.Fatalf("origin/topic = %s, want %s", got, want)
		}

		g.must(a, "checkout", "-q", "main")
		g.must(a, "commit", "-q", "--amend", "-m", "history rewritten")
		g.fails(a, "push", "-q", "origin", "main")           // the platform still enforces fast-forward
		g.must(a, "push", "-q", "--force", "origin", "main") // and the relay does not second-guess a force push
		tip = g.must(a, "rev-parse", "HEAD")

		d := filepath.Join(scratch, "d")
		g.must(scratch, "clone", "-q", remote("tok-rw"), d)
		if got := g.must(d, "rev-parse", "HEAD"); got != tip {
			t.Fatalf("fresh clone: HEAD = %s, want %s", got, tip)
		}
		g.must(a, "push", "-q", "origin", "--delete", "topic")
		if out := g.must(scratch, "ls-remote", remote("tok-rw")); strings.Contains(out, "refs/heads/topic") {
			t.Errorf("topic still exists on the platform: %s", out)
		}
	})

	t.Run("every protocol version, shallow clones and unshallow", func(t *testing.T) {
		g := g.forTest(t)
		var last string
		for _, v := range []string{"0", "1", "2"} {
			dir := filepath.Join(scratch, "pv"+v)
			g.must(scratch, "-c", "protocol.version="+v, "clone", "-q", "--depth", "1", remote("tok-rw"), dir)
			if got := g.must(dir, "rev-parse", "HEAD"); got != tip {
				t.Errorf("protocol.version=%s: HEAD = %s, want %s", v, got, tip)
			}
			if got := g.must(dir, "rev-parse", "--is-shallow-repository"); got != "true" {
				t.Errorf("protocol.version=%s: --depth 1 did not produce a shallow clone", v)
			}
			last = dir
		}
		g.must(last, "fetch", "-q", "--unshallow")
		if got := g.must(last, "rev-parse", "--is-shallow-repository"); got != "false" {
			t.Errorf("--unshallow did not complete the history (shallow = %s)", got)
		}
	})

	t.Run("the token does not travel in the query string", func(t *testing.T) {
		g := g.forTest(t)
		g.fails(scratch, "clone", "-q", "http://"+host+"/git/github/acme/demo.git?token=tok-rw", filepath.Join(scratch, "q"))
	})

	t.Run("a platform rejecting the server's credential is reported as such", func(t *testing.T) {
		bad := testConfig(t, map[string]string{"tok-rw": "rw"})
		bad.GitHubToken = "expired-token"
		bad.GitHubGitBase = origin.URL
		bp := newTestProxy(t, bad)
		resp := doReq(t, http.MethodGet, bp.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", rwHeader, nil)
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status = %d, want 502: %s", resp.StatusCode, bodyOf(t, resp))
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != "" {
			t.Errorf("WWW-Authenticate = %q, want none (git would prompt for a password)", got)
		}
		if body := bodyOf(t, resp); !strings.Contains(body, "GITHUB_TOKEN") {
			t.Errorf("the agent should be told this is a server-side credential problem, got: %s", body)
		}
	})

	t.Run("gitee clones with the looked-up account name", func(t *testing.T) {
		g := g.forTest(t)
		origin2 := startGitOrigin(t, backend, repos, "Basic "+basicAuth("alice", "gitee-token"))
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"login":"alice"}`)
		}))
		t.Cleanup(api.Close)
		gc := testConfig(t, map[string]string{"tok-rw": "rw"})
		gc.GiteeToken = "gitee-token"
		gc.GiteeBase = api.URL + "/api/v5"
		gc.GiteeGitBase = origin2.URL
		gp := newTestProxy(t, gc)
		dir := filepath.Join(scratch, "gitee")
		g.must(scratch, "clone", "-q", "http://git:tok-rw@"+strings.TrimPrefix(gp.URL, "http://")+"/git/gitee/acme/demo.git", dir)
		if got := g.must(dir, "rev-parse", "HEAD"); got != tip {
			t.Fatalf("HEAD = %s, want %s", got, tip)
		}
	})
}
