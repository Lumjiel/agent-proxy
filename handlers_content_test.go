package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// Regression tests for the read path. Three behaviours were wrong before:
// a GitHub file starting with '[' answered 404, surrounding whitespace was
// stripped from the content, and a file above the body limit was handed on
// truncated without any error.

// contentsAPI stands in for the GitHub / Gitee Contents API.
type contentsAPI struct {
	srv   *httptest.Server
	files map[string]string
	gitee bool
	raw   int32 // requests answered with the raw media type
}

func newContentsAPI(t *testing.T, gitee bool, files map[string]string) *contentsAPI {
	a := &contentsAPI{files: files, gitee: gitee}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.gitee && r.URL.Query().Get("access_token") != "gitee-token" {
			http.Error(w, "Gitee needs the token in the query", http.StatusUnauthorized)
			return
		}
		if !a.gitee && r.Header.Get("Authorization") != "Bearer gh-token" {
			http.Error(w, "GitHub needs the token in a header", http.StatusUnauthorized)
			return
		}
		name := strings.SplitN(r.URL.Path, "/contents/", 2)[1]
		content, ok := a.files[name]
		if !ok {
			if a.gitee {
				// Gitee quirk: a missing path comes back as a directory
				// listing with HTTP 200.
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte("[]"))
				return
			}
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		if !a.gitee && r.Header.Get("Accept") == "application/vnd.github.raw" {
			atomic.AddInt32(&a.raw, 1)
			w.Header().Set("Content-Type", "application/vnd.github.raw")
			_, _ = w.Write([]byte(content))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"sha": "blob-" + name, "size": len(content), "encoding": "base64",
			"content": base64.StdEncoding.EncodeToString([]byte(content)),
		})
	}))
	t.Cleanup(a.srv.Close)
	return a
}

type readReply struct {
	Content string `json:"content"`
	Size    int    `json:"size"`
	SHA     string `json:"sha"`
	Error   string `json:"error"`
}

func readOne(t *testing.T, p *httptest.Server, query string) (int, readReply) {
	t.Helper()
	resp := doReq(t, http.MethodGet, p.URL+"/read?"+query, nil, nil)
	var rr readReply
	_ = json.NewDecoder(resp.Body).Decode(&rr)
	return resp.StatusCode, rr
}

func readProxy(t *testing.T, api *contentsAPI, tweak func(*config)) *httptest.Server {
	t.Helper()
	cfg := testConfig(t, map[string]string{"tok": "rw"})
	if api.gitee {
		cfg.GiteeToken, cfg.GiteeBase = "gitee-token", api.srv.URL
	} else {
		cfg.GitHubToken, cfg.GitHubBase = "gh-token", api.srv.URL
	}
	if tweak != nil {
		tweak(cfg)
	}
	return newTestProxy(t, cfg)
}

// todoFile starts with indentation and '[', and ends with a blank line.
const todoFile = "  [x] done\nbody\n\n"

func TestReadGitHubRawFileComesBackByteForByte(t *testing.T) {
	api := newContentsAPI(t, false, map[string]string{"todo.md": todoFile, "[odd] name.md": "[1,2,3]\n"})
	p := readProxy(t, api, nil)

	for _, path := range []string{"todo.md", "[odd] name.md"} {
		status, rr := readOne(t, p, "platform=github&owner=o&repo=r&path="+url.QueryEscape(path)+"&token=tok")
		if status != http.StatusOK {
			t.Errorf("%s: status = %d, want 200 (%s)", path, status, rr.Error)
			continue
		}
		want := api.files[path]
		if rr.Content != want || rr.Size != len(want) {
			t.Errorf("%s: got %q (%d bytes), want the file exactly: %q (%d bytes)",
				path, rr.Content, rr.Size, want, len(want))
		}
	}
	if n := atomic.LoadInt32(&api.raw); n != 2 {
		t.Errorf("raw media type used %d time(s), want 2 (it is what saves a third of the bytes)", n)
	}
}

func TestReadKeepsGiteeMissingPathQuirkWithoutPunishingFilesThatStartWithBracket(t *testing.T) {
	api := newContentsAPI(t, true, map[string]string{"arr.json": "[1,2,3]\n"})
	p := readProxy(t, api, nil)
	q := "owner=o&repo=r&path=" // /read defaults to platform=gitee

	if status, rr := readOne(t, p, q+"missing.json&token=tok"); status != http.StatusNotFound {
		t.Errorf("missing file: status = %d, want 404 (%+v)", status, rr)
	}
	status, rr := readOne(t, p, q+"arr.json&token=tok")
	if status != http.StatusOK || rr.Content != "[1,2,3]\n" {
		t.Errorf("existing file starting with '[': status = %d, content %q; want 200 and the real content", status, rr.Content)
	}
	if rr.SHA != "blob-arr.json" {
		t.Errorf("JSON mode should return the real sha, got %q", rr.SHA)
	}
}

func TestReadRefusesToHandOnATruncatedFile(t *testing.T) {
	exact := strings.Repeat("x", 64)
	api := newContentsAPI(t, false, map[string]string{"edge.txt": exact, "big.txt": exact + "y"})
	p := readProxy(t, api, func(cfg *config) { cfg.MaxBody = int64(len(exact)) })
	q := "platform=github&owner=o&repo=r&token=tok&path="

	if status, rr := readOne(t, p, q+"edge.txt"); status != http.StatusOK || rr.Content != exact {
		t.Errorf("a file exactly at the limit: status = %d, %d bytes; want 200 with all %d bytes", status, len(rr.Content), len(exact))
	}
	status, rr := readOne(t, p, q+"big.txt")
	if status != http.StatusRequestEntityTooLarge {
		t.Errorf("a file over the limit: status = %d, want 413", status)
	}
	if !strings.Contains(rr.Error, "git") {
		t.Errorf("the agent should be pointed at git, got: %q", rr.Error)
	}
}

func TestBatchReadReturnsRawContentUnchanged(t *testing.T) {
	api := newContentsAPI(t, false, map[string]string{"a.md": "  [x] a\n\n", "b.md": "[b]\n"})
	p := readProxy(t, api, nil)
	body := `{"platform":"github","owner":"o","repo":"r","include_content":true,"paths":["a.md","b.md"]}`
	resp := doReq(t, http.MethodPost, p.URL+"/batch-read?token=tok",
		map[string]string{"Content-Type": "application/json"}, []byte(body))
	var out struct {
		Failed  int `json:"failed"`
		Results []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
			Error   string `json:"error"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("status %d: %v", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || out.Failed != 0 || len(out.Results) != 2 {
		t.Fatalf("status = %d, failed = %d, results = %d", resp.StatusCode, out.Failed, len(out.Results))
	}
	for _, res := range out.Results {
		if want := api.files[res.Path]; res.Content != want || res.Error != "" {
			t.Errorf("%s: got %q (error %q), want %q", res.Path, res.Content, res.Error, want)
		}
	}
}

// The webhook receiver used to clear cached shas when a push landed. Pushes
// now arrive through the git relay instead, so the relay has to do it.
func TestPushThroughTheRelayDropsCachedShasOfThatRepo(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw", "tok-ro": "ro"})
	cfg.GitHubToken, cfg.GitHubGitBase = "gh-real-token", up.srv.URL
	p := newTestProxy(t, cfg)
	pushed := shaKey("github", "acme", "demo", "main", "notes.md")
	oddCase := shaKey("GitHub", "Acme", "Demo", "main", "notes.md") // /git and /commit may spell the repo differently
	other := shaKey("github", "acme", "other", "main", "notes.md")
	cfg.SHA.put(pushed, "stale")
	cfg.SHA.put(oddCase, "stale")
	cfg.SHA.put(other, "kept")
	url := p.URL + "/git/github/acme/demo.git/git-receive-pack"

	// A refused push changes nothing on the platform, so it changes no cache.
	ro := map[string]string{"Authorization": "Basic " + basicAuth("git", "tok-ro")}
	push := pushBody(zeroOID + " " + strings.Repeat("a", 40) + " refs/heads/topic")
	doReq(t, http.MethodPost, url, ro, push)
	if _, ok := cfg.SHA.get(pushed); !ok {
		t.Fatalf("a refused push must not touch the cache")
	}

	doReq(t, http.MethodPost, url, rwHeader, pushBody(zeroOID+" "+strings.Repeat("b", 40)+" refs/heads/topic"))
	if _, ok := cfg.SHA.get(pushed); ok {
		t.Errorf("a successful push should drop the cached shas of that repo")
	}
	if _, ok := cfg.SHA.get(oddCase); ok {
		t.Errorf("the same repo spelled with different case must be dropped too")
	}
	if _, ok := cfg.SHA.get(other); !ok {
		t.Errorf("other repositories must keep their cached shas")
	}
}
