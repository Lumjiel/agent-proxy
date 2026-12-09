package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// platformServer boots the relay with GitHub and Gitee pointed at two DIFFERENT
// fake upstreams, so a test can tell which service a call actually reached.
// The old defaults differed per endpoint; without two distinguishable bases the
// bug would be invisible (both sides would answer the same fake).
func platformServer(t *testing.T) (ts *httptest.Server, ghHits, gtHits *[]string) {
	t.Helper()
	var mu sync.Mutex
	gh, gt := []string{}, []string{}
	record := func(into *[]string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			*into = append(*into, r.URL.Path)
			mu.Unlock()
			if strings.Contains(r.URL.Path, "/contents/missing.md") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"Not Found"}`))
				return
			}
			// GitHub asks for raw bytes; Gitee has no raw media type and
			// always answers the JSON envelope.
			if r.Header.Get("Accept") == "application/vnd.github.raw" {
				_, _ = w.Write([]byte("hello\n"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"content":"` +
				base64.StdEncoding.EncodeToString([]byte("hello\n")) +
				`","sha":"deadbeef","size":6,"encoding":"base64"}`))
		}
	}
	ghUp := httptest.NewServer(record(&gh))
	t.Cleanup(ghUp.Close)
	gtUp := httptest.NewServer(record(&gt))
	t.Cleanup(gtUp.Close)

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
		GitHubBase:     ghUp.URL,
		GiteeBase:      gtUp.URL,
		GitHubGitBase:  ghUp.URL,
		GiteeGitBase:   gtUp.URL,
		HTTPClient:     ghUp.Client(),
		GitClient:      ghUp.Client(),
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
	ts = httptest.NewServer(s.mainRoutes())
	t.Cleanup(ts.Close)
	return ts, &gh, &gt
}

// 1. A read that omits platform goes to exactly one place, and the answer says
// which one — the whole point of #99.
func TestReadDefaultsToGitHubAndSaysSo(t *testing.T) {
	ts, gh, gt := platformServer(t)
	st, body := call(t, ts, "GET", "/read?owner=o&repo=r&path=hello.md", wireToken, nil)
	if st != http.StatusOK {
		t.Fatalf("status %d: %v", st, body)
	}
	if len(*gh) != 1 || len(*gt) != 0 {
		t.Fatalf("expected the read to hit github only, got github=%v gitee=%v", *gh, *gt)
	}
	if body["platform"] != "github" {
		t.Fatalf("response must name the platform used, got %v", body["platform"])
	}
}

// 2. The 404 that started this: it used to say only "file not found". It must
// now name the platform it looked on and how to aim at the other one.
func TestReadNotFoundNamesPlatformAndWayOut(t *testing.T) {
	ts, _, _ := platformServer(t)
	st, body := call(t, ts, "GET", "/read?owner=o&repo=r&path=missing.md", wireToken, nil)
	if st != http.StatusNotFound {
		t.Fatalf("status %d: %v", st, body)
	}
	if body["platform"] != "github" {
		t.Fatalf("404 must name the platform, got %v", body["platform"])
	}
	hint, _ := body["hint"].(string)
	if !strings.Contains(hint, "gitee") {
		t.Fatalf("404 must say how to reach the other platform, got hint %q", hint)
	}
}

// 3. An explicit platform is still honoured — the default is only a default.
func TestReadExplicitGiteeStaysOnGitee(t *testing.T) {
	ts, gh, gt := platformServer(t)
	st, body := call(t, ts, "GET", "/read?platform=gitee&owner=o&repo=r&path=hello.md", wireToken, nil)
	if st != http.StatusOK {
		t.Fatalf("status %d: %v", st, body)
	}
	if len(*gt) != 1 || len(*gh) != 0 {
		t.Fatalf("expected gitee only, got github=%v gitee=%v", *gh, *gt)
	}
	if body["platform"] != "gitee" {
		t.Fatalf("response must name gitee, got %v", body["platform"])
	}
}

// 4. Writes are never guessed: the same repository name can exist on both
// platforms, so an omitted platform must be refused before anything is sent.
func TestWritesRefuseMissingPlatform(t *testing.T) {
	ts, gh, gt := platformServer(t)
	cases := []struct {
		name string
		path string
		body map[string]interface{}
	}{
		{"commit", "/commit", map[string]interface{}{
			"owner": "o", "repo": "r", "path": "a.md", "content": "x", "message": "m",
		}},
		{"append", "/append", map[string]interface{}{
			"owner": "o", "repo": "r", "path": "a.md", "text": "x",
		}},
	}
	for _, c := range cases {
		st, body := call(t, ts, "POST", c.path, wireToken, c.body)
		if st != http.StatusBadRequest {
			t.Fatalf("%s: status %d, want 400: %v", c.name, st, body)
		}
		msg, _ := body["error"].(string)
		if !strings.Contains(msg, "platform is required") {
			t.Fatalf("%s: error must ask for platform, got %q", c.name, msg)
		}
	}
	if len(*gh) != 0 || len(*gt) != 0 {
		t.Fatalf("a refused write must not reach any upstream: github=%v gitee=%v", *gh, *gt)
	}
}

// 5. batch-read follows the same default as /read now, and says so.
func TestBatchReadUsesSameDefault(t *testing.T) {
	ts, gh, gt := platformServer(t)
	st, body := call(t, ts, "POST", "/batch-read", wireToken, map[string]interface{}{
		"owner": "o", "repo": "r", "paths": []string{"hello.md"}, "include_content": true,
	})
	if st != http.StatusOK {
		t.Fatalf("status %d: %v", st, body)
	}
	if len(*gh) != 1 || len(*gt) != 0 {
		t.Fatalf("expected github only, got github=%v gitee=%v", *gh, *gt)
	}
	if body["platform"] != "github" {
		t.Fatalf("batch answer must name the platform, got %v", body["platform"])
	}
}

// 6. batch-read can now hand back the real sha (issue #101). The raw media
// type GitHub serves for a plain read carries the bytes but no sha, so the
// only honest way to answer is to ask for the JSON envelope — and only when
// the caller asked for a sha, because it costs about a third more bytes.
func TestBatchReadIncludeSHA(t *testing.T) {
	ts, _, _ := platformServer(t)
	st, body := call(t, ts, "POST", "/batch-read", wireToken, map[string]interface{}{
		"owner": "o", "repo": "r", "paths": []string{"hello.md"}, "include_sha": true,
	})
	if st != http.StatusOK {
		t.Fatalf("status %d: %v", st, body)
	}
	results, _ := body["results"].([]interface{})
	if len(results) != 1 {
		t.Fatalf("want one result, got %v", body["results"])
	}
	item, _ := results[0].(map[string]interface{})
	if item["sha"] != "deadbeef" {
		t.Fatalf("include_sha must return the real sha, got %v", item["sha"])
	}
}

// 7. Without the flag the behaviour stays as before: content only, no sha.
// This is the contract the old callers rely on, and it must not grow a field
// that changes the byte cost of every batch read.
func TestBatchReadWithoutSHAStaysRaw(t *testing.T) {
	ts, _, _ := platformServer(t)
	st, body := call(t, ts, "POST", "/batch-read", wireToken, map[string]interface{}{
		"owner": "o", "repo": "r", "paths": []string{"hello.md"}, "include_content": true,
	})
	if st != http.StatusOK {
		t.Fatalf("status %d: %v", st, body)
	}
	results, _ := body["results"].([]interface{})
	item, _ := results[0].(map[string]interface{})
	if _, has := item["sha"]; has {
		t.Fatalf("sha must stay absent unless asked for, got %v", item["sha"])
	}
	if item["content"] != "hello\n" {
		t.Fatalf("content must still arrive in raw mode, got %q", item["content"])
	}
}
