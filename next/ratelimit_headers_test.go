package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rateServer boots the relay against a fake GitHub that answers with the
// headers a real platform sends, including one header that must NOT reach the
// agent. Gitee points at the same fake; only GitHub is exercised here.
func rateServer(t *testing.T, limit bool) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Present on both answers: the relay must copy these (issue #103).
		w.Header().Set("X-RateLimit-Limit", "5000")
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", "1767225600")
		w.Header().Set("X-RateLimit-Resource", "contents")
		// Not on the whitelist: an agent has no business reading upstream
		// headers wholesale.
		w.Header().Set("X-Secret-Thing", "should-not-leak")
		if limit {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
			return
		}
		_, _ = w.Write([]byte(`{"content":"` +
			base64.StdEncoding.EncodeToString([]byte("hello\n")) +
			`","sha":"deadbeef","size":6,"encoding":"base64"}`))
	}))
	t.Cleanup(up.Close)

	dir := t.TempDir()
	cfg := &config{
		DataDir:        dir,
		RegistryFile:   filepath.Join(dir, "apps.registry"),
		AdminTokenFile: filepath.Join(dir, "admin.token"),
		AuditFile:      filepath.Join(dir, "audit.log"),
		MaxBody:        1 << 20,
		AuthFailMax:    100000,
		AuthFailWindow: time.Minute,
		AlertCooldown:  time.Minute,
		GitHubToken:    "gh-token",
		GiteeToken:     "gt-token",
		GitHubBase:     up.URL,
		GiteeBase:      up.URL,
		GitHubGitBase:  up.URL,
		GiteeGitBase:   up.URL,
		HTTPClient:     up.Client(),
		GitClient:      up.Client(),
		BatchCnc:       4,
		BatchTime:      10 * time.Second,
		SHA:            newSHACache(16, time.Minute),
		Timeout:        10 * time.Second,
	}
	hash, _, err := bootstrapAdmin(cfg.AdminTokenFile)
	if err != nil {
		t.Fatalf("bootstrapAdmin: %v", err)
	}
	s, err := newServer(cfg, hash)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	t.Cleanup(s.log.close)
	if err := s.reg.add(wireApp, capRW, []string{"proxy"}, nil, hashToken(wireToken)); err != nil {
		t.Fatalf("register app: %v", err)
	}
	ts := httptest.NewServer(s.mainRoutes())
	t.Cleanup(ts.Close)
	return ts
}

// do sends one request and hands back the response with its headers intact.
func do(t *testing.T, ts *httptest.Server, method, path string, body interface{}) (*http.Response, map[string]interface{}) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		rdr = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+wireToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	out := map[string]interface{}{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

// 1. A read hands the rate-limit headers back, and nothing else.
func TestReadPassesRateLimitHeaders(t *testing.T) {
	ts := rateServer(t, false)
	resp, _ := do(t, ts, "GET", "/read?owner=o&repo=r&path=hello.md", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("X-RateLimit-Remaining must be passed through, got %q", got)
	}
	if got := resp.Header.Get("X-RateLimit-Reset"); got != "1767225600" {
		t.Fatalf("X-RateLimit-Reset must be passed through, got %q", got)
	}
	if got := resp.Header.Get("X-RateLimit-Limit"); got != "5000" {
		t.Fatalf("X-RateLimit-Limit must be passed through, got %q", got)
	}
	if got := resp.Header.Get("X-Secret-Thing"); got != "" {
		t.Fatalf("non-whitelisted upstream header leaked to the caller: %q", got)
	}
}

// 2. A rate-limited read is not a naked 403 any more: the wait is in the
// headers and in the sentence, because a bare 403 reads like a permissions
// problem and sends the agent off to ask for a bigger token.
func TestReadRateLimitedExplainsItself(t *testing.T) {
	ts := rateServer(t, true)
	resp, body := do(t, ts, "GET", "/read?owner=o&repo=r&path=hello.md", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
	if got := resp.Header.Get("Retry-After"); got != "60" {
		t.Fatalf("Retry-After must be passed through, got %q", got)
	}
	msg, _ := body["error"].(string)
	if !strings.Contains(msg, "rate limit") || !strings.Contains(msg, "retry after 60") {
		t.Fatalf("error must say what happened and when to retry, got %q", msg)
	}
}

// 3. batch-read answers for the batch: one header set, copied to the response.
func TestBatchReadPassesRateLimitHeaders(t *testing.T) {
	ts := rateServer(t, false)
	resp, body := do(t, ts, "POST", "/batch-read", map[string]interface{}{
		"owner": "o", "repo": "r", "paths": []string{"hello.md"}, "include_content": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %v", resp.StatusCode, body)
	}
	if got := resp.Header.Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("batch must carry the rate headers too, got %q", got)
	}
	if got := resp.Header.Get("X-Secret-Thing"); got != "" {
		t.Fatalf("non-whitelisted header leaked: %q", got)
	}
}
