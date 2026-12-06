package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Iteration tests (2026-12-06): oversized bodies, empty content, the shape of
// a write conflict, and idempotent retries of /append and /commit.

type writeAPI struct {
	srv   *httptest.Server
	mu    sync.Mutex
	files map[string]string
	puts  int
	fail  bool // answer every write with 500
}

func newWriteAPI(t *testing.T) *writeAPI {
	a := &writeAPI{files: map[string]string{}}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.SplitN(r.URL.Path, "/contents/", 2)[1]
		a.mu.Lock()
		defer a.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			content, ok := a.files[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"Not Found"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"sha": "blob-" + name, "size": len(content), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString([]byte(content)),
			})
		case http.MethodPut:
			a.puts++
			if a.fail {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom"}`))
				return
			}
			var payload struct {
				Content string `json:"content"`
				SHA     string `json:"sha"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			if payload.SHA != "" && payload.SHA != "blob-"+name {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"message":"sha wasn't supplied or is stale"}`))
				return
			}
			raw, _ := base64.StdEncoding.DecodeString(payload.Content)
			a.files[name] = string(raw)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"content": map[string]interface{}{"path": name, "sha": "blob-" + name, "size": len(raw)},
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *writeAPI) content(name string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.files[name]
}

func (a *writeAPI) putCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.puts
}

func writeProxy(t *testing.T, api *writeAPI, maxBody int64) *httptest.Server {
	t.Helper()
	cfg := testConfig(t, map[string]string{"rw-tok": "rw", "ro-tok": "ro", "other-tok": "rw"})
	cfg.GitHubToken, cfg.GitHubBase = "gh-token", api.srv.URL
	if maxBody > 0 {
		cfg.MaxBody = maxBody
	}
	return newTestProxy(t, cfg)
}

func postJSON(t *testing.T, p *httptest.Server, path, token string, headers map[string]string, body string) *http.Response {
	t.Helper()
	h := map[string]string{"Content-Type": "application/json"}
	if token != "" {
		h["Authorization"] = "Bearer " + token
	}
	for k, v := range headers {
		h[k] = v
	}
	return doReq(t, http.MethodPost, p.URL+path, h, []byte(body))
}

// An oversized body must be refused as 413, not as a truncated-JSON 400.
func TestOversizedBodiesAreRefusedWith413(t *testing.T) {
	api := newWriteAPI(t)
	p := writeProxy(t, api, 1024)
	big := strings.Repeat("x", 4096)
	for _, tc := range []struct{ path, body string }{
		{"/commit", `{"platform":"github","owner":"o","repo":"r","path":"a.md","content":"` + big + `"}`},
		{"/append", `{"platform":"github","owner":"o","repo":"r","path":"a.md","text":"` + big + `"}`},
		{"/proxy", `{"platform":"github","method":"POST","path":"/x","body":{"a":"` + big + `"}}`},
		{"/batch-read", `{"platform":"github","owner":"o","repo":"r","paths":["` + big + `"]}`},
	} {
		resp := postJSON(t, p, tc.path, "rw-tok", nil, tc.body)
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: status = %d, want 413", tc.path, resp.StatusCode)
		}
		if resp.Header.Get("X-Request-Id") == "" {
			t.Errorf("%s: 413 without X-Request-Id", tc.path)
		}
	}
}

// An empty file must be writable; "content is required" used to mean
// "content must be non-empty", which no caller could guess.
func TestCommitAcceptsEmptyContentButStillRequiresTheField(t *testing.T) {
	api := newWriteAPI(t)
	p := writeProxy(t, api, 0)

	resp := postJSON(t, p, "/commit", "rw-tok", nil,
		`{"platform":"github","owner":"o","repo":"r","path":"empty.md","content":"","message":"empty"}`)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("empty content: status = %d, want 2xx", resp.StatusCode)
	}
	if got := api.content("empty.md"); got != "" {
		t.Fatalf("upstream content = %q, want empty", got)
	}

	missing := postJSON(t, p, "/commit", "rw-tok", nil,
		`{"platform":"github","owner":"o","repo":"r","path":"none.md","message":"no content"}`)
	if missing.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing content: status = %d, want 400", missing.StatusCode)
	}
}

// A write conflict must carry request_id, the upstream reason and a next step.
func TestWriteConflictIsStructured(t *testing.T) {
	api := newWriteAPI(t)
	p := writeProxy(t, api, 0)

	resp := postJSON(t, p, "/commit", "rw-tok", nil,
		`{"platform":"github","owner":"o","repo":"r","path":"a.md","content":"x","expected_sha":"stale"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
	if resp.Header.Get("X-Request-Id") == "" {
		t.Error("409 without X-Request-Id header")
	}
	var body map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	for _, k := range []string{"request_id", "reason", "hint", "upstream_status"} {
		if body[k] == nil {
			t.Errorf("409 body lacks %q: %v", k, body)
		}
	}
	if !strings.Contains(body["hint"].(string), "re-read") {
		t.Errorf("hint does not tell the caller what to do: %v", body["hint"])
	}
}

// A retried /append must not write twice.
func TestAppendRetryWithIdempotencyKeyWritesOnce(t *testing.T) {
	api := newWriteAPI(t)
	p := writeProxy(t, api, 0)
	body := `{"platform":"github","owner":"o","repo":"r","path":"journal.md","text":"one line"}`

	first := postJSON(t, p, "/append", "rw-tok", map[string]string{"Idempotency-Key": "k1"}, body)
	if first.StatusCode/100 != 2 {
		t.Fatalf("first append: status = %d", first.StatusCode)
	}
	second := postJSON(t, p, "/append", "rw-tok", map[string]string{"Idempotency-Key": "k1"}, body)
	if second.StatusCode/100 != 2 {
		t.Fatalf("retry: status = %d", second.StatusCode)
	}
	if second.Header.Get("X-Idempotent-Replay") != "1" {
		t.Error("retry was not marked as a replay")
	}
	if got := api.content("journal.md"); got != "one line" {
		t.Fatalf("journal = %q, want one line (no duplicate)", got)
	}
	if api.putCount() != 1 {
		t.Fatalf("upstream writes = %d, want 1", api.putCount())
	}
}

// The same key from another token must not replay someone else's response.
func TestIdempotencyKeyIsScopedToTheToken(t *testing.T) {
	api := newWriteAPI(t)
	p := writeProxy(t, api, 0)
	body := `{"platform":"github","owner":"o","repo":"r","path":"journal.md","text":"line"}`

	postJSON(t, p, "/append", "rw-tok", map[string]string{"Idempotency-Key": "shared"}, body)
	other := postJSON(t, p, "/append", "other-tok", map[string]string{"Idempotency-Key": "shared"}, body)
	if other.Header.Get("X-Idempotent-Replay") == "1" {
		t.Fatal("another token replayed the first token's response")
	}
	if got := api.content("journal.md"); got != "line\nline" {
		t.Fatalf("journal = %q, want two lines (each token writes its own)", got)
	}
}

// A failed write must stay retryable: caching the failure would make the
// retry replay the error for the whole TTL.
func TestFailedWriteIsNotCached(t *testing.T) {
	api := newWriteAPI(t)
	p := writeProxy(t, api, 0)
	api.mu.Lock()
	api.fail = true
	api.mu.Unlock()
	body := `{"platform":"github","owner":"o","repo":"r","path":"journal.md","text":"line"}`

	failed := postJSON(t, p, "/append", "rw-tok", map[string]string{"Idempotency-Key": "k2"}, body)
	if failed.StatusCode/100 == 2 {
		t.Fatalf("expected the injected failure, got %d", failed.StatusCode)
	}
	api.mu.Lock()
	api.fail = false
	api.mu.Unlock()
	retry := postJSON(t, p, "/append", "rw-tok", map[string]string{"Idempotency-Key": "k2"}, body)
	if retry.StatusCode/100 != 2 {
		t.Fatalf("retry after a failure: status = %d, want 2xx", retry.StatusCode)
	}
	if retry.Header.Get("X-Idempotent-Replay") == "1" {
		t.Error("the failure was replayed instead of retried")
	}
	if got := api.content("journal.md"); got != "line" {
		t.Fatalf("journal = %q, want one line", got)
	}
}

// A read-only token must still be refused before anything is written.
func TestReadOnlyTokenCannotAppendEvenWithAKey(t *testing.T) {
	api := newWriteAPI(t)
	p := writeProxy(t, api, 0)
	resp := postJSON(t, p, "/append", "ro-tok", map[string]string{"Idempotency-Key": "k3"},
		`{"platform":"github","owner":"o","repo":"r","path":"journal.md","text":"line"}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if api.putCount() != 0 {
		t.Fatalf("upstream writes = %d, want 0", api.putCount())
	}
}
