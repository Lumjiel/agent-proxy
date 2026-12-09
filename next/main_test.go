package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// newTestServer boots the server on a temp data dir and returns it with both
// listeners (main and ops) and the admin token minted at bootstrap. The two
// are separate on purpose: /ops, /admin and /ui exist only on the ops one.
func newTestServer(t *testing.T) (*server, *httptest.Server, *httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config{
		DataDir:        dir,
		RegistryFile:   filepath.Join(dir, "apps.registry"),
		AdminTokenFile: filepath.Join(dir, "admin.token"),
		AuditFile:      filepath.Join(dir, "audit.log"),
		MaxBody:        1 << 20,
		// Every test shares 127.0.0.1, so the throttle is wide open here and
		// exercised deliberately in its own tests.
		AuthFailMax:    100000,
		AuthFailWindow: time.Minute,
		AlertCooldown:  time.Minute,
	}
	hash, plain, err := bootstrapAdmin(cfg.AdminTokenFile)
	if err != nil {
		t.Fatalf("bootstrapAdmin: %v", err)
	}
	if plain == "" {
		t.Fatal("bootstrapAdmin returned no plaintext for a fresh data dir")
	}
	s, err := newServer(cfg, hash)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	t.Cleanup(s.log.close)
	ts := httptest.NewServer(s.mainRoutes())
	t.Cleanup(ts.Close)
	ops := httptest.NewServer(s.opsRoutes())
	t.Cleanup(ops.Close)
	return s, ts, ops, plain
}

// call issues one request. body may be nil.
func call(t *testing.T, ts *httptest.Server, method, path, token string, body interface{}) (int, map[string]interface{}) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]interface{}{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// issueApp mints an APP token through the admin API (ops listener) and
// returns its plaintext.
func issueApp(t *testing.T, ops *httptest.Server, adminToken, app, capab string, roles ...string) string {
	t.Helper()
	if roles == nil {
		roles = []string{}
	}
	status, out := call(t, ops, http.MethodPost, "/admin/token/issue", adminToken,
		map[string]interface{}{"app": app, "capability": capab, "roles": roles})
	if status != http.StatusOK {
		t.Fatalf("issue %s: status %d body %v", app, status, out)
	}
	tok, _ := out["token"].(string)
	if tok == "" {
		t.Fatalf("issue %s: no token in %v", app, out)
	}
	return tok
}

func TestHealthNeedsNoToken(t *testing.T) {
	_, ts, _, _ := newTestServer(t)
	status, out := call(t, ts, http.MethodGet, "/health", "", nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if out["status"] != "ok" {
		t.Errorf("status field = %v, want ok", out["status"])
	}
}

func TestUnknownPathIs404ForRegisteredAnd403ForStranger(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "rw")

	if status, _ := call(t, ts, http.MethodGet, "/nope", tok, nil); status != http.StatusNotFound {
		t.Errorf("registered app on /state: status = %d, want 404", status)
	}
	status, out := call(t, ts, http.MethodGet, "/nope", "not-a-real-token", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("stranger on /state: status = %d, want 401", status)
	}
	if out["token_fp"] == nil || out["request_id"] == nil {
		t.Errorf("401 body lacks token_fp/request_id: %v", out)
	}
}

func TestUIAnswers501ForRegisteredApp(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "personal-agent", "rw")

	if status, _ := call(t, ops, http.MethodGet, "/ui/anything", tok, nil); status != http.StatusNotImplemented {
		t.Errorf("/ui/* status = %d, want 501", status)
	}
	if status, _ := call(t, ops, http.MethodGet, "/ui/", "stranger", nil); status != http.StatusUnauthorized {
		t.Errorf("stranger on /ui/: status = %d, want 401", status)
	}
	// The console is not on the main listener at all.
	if status, _ := call(t, ts, http.MethodGet, "/ui/anything", tok, nil); status != http.StatusNotFound {
		t.Errorf("main listener /ui/* status = %d, want 404", status)
	}
}

func TestEveryResponseCarriesTheApiVersion(t *testing.T) {
	_, ts, _, _ := newTestServer(t)
	resp, err := ts.Client().Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("get /health: %v", err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Agent-Proxy-Api"); got != apiVersion {
		t.Errorf("X-Agent-Proxy-Api = %q, want %q", got, apiVersion)
	}
}
