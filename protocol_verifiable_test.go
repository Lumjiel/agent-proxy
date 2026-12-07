package main

// Coverage for issue #37 (protocol verifiability): the /commit and /append
// trailer written by the server, the PR body/label stamp, and the guards that
// keep a caller from claiming someone else's identity. Each case maps to an
// acceptance item of the issue.

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// protoAPI stands in for the platform on three paths: contents writes,
// PR creation, and the follow-up label call.
type protoAPI struct {
	srv      *httptest.Server
	mu       sync.Mutex
	files    map[string]string
	messages []string   // commit messages as they reached the platform
	prBodies []string   // PR bodies as they reached the platform
	prLabels [][]string // label calls, in order
	prStatus int        // override for PR creation (0 = 201)
}

func newProtoAPI(t *testing.T) *protoAPI {
	t.Helper()
	a := &protoAPI{files: map[string]string{}}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		p := r.URL.Path
		switch {
		case strings.Contains(p, "/contents/"):
			name := strings.SplitN(p, "/contents/", 2)[1]
			a.mu.Lock()
			defer a.mu.Unlock()
			if r.Method == http.MethodGet {
				content, ok := a.files[name]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"sha": "blob-" + name, "size": len(content), "encoding": "base64",
					"content": base64.StdEncoding.EncodeToString([]byte(content)),
				})
				return
			}
			var payload struct {
				Message string `json:"message"`
				Content string `json:"content"`
			}
			_ = json.Unmarshal(body, &payload)
			raw, _ := base64.StdEncoding.DecodeString(payload.Content)
			a.files[name] = string(raw)
			a.messages = append(a.messages, payload.Message)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"content": map[string]interface{}{"path": name, "sha": "blob-new"},
			})
		case strings.HasSuffix(p, "/pulls"):
			var payload map[string]interface{}
			_ = json.Unmarshal(body, &payload)
			a.mu.Lock()
			a.prBodies = append(a.prBodies, toString(payload["body"]))
			status := a.prStatus
			a.mu.Unlock()
			if status == 0 {
				status = http.StatusCreated
			}
			w.WriteHeader(status)
			if status/100 == 2 {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"number": 42})
			} else {
				_, _ = w.Write([]byte(`{"message":"Validation Failed"}`))
			}
		case strings.HasSuffix(p, "/labels"):
			var payload struct {
				Labels []string `json:"labels"`
			}
			_ = json.Unmarshal(body, &payload)
			a.mu.Lock()
			a.prLabels = append(a.prLabels, payload.Labels)
			a.mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func toString(v interface{}) string {
	s, _ := v.(string)
	return s
}

func (a *protoAPI) lastMessage() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.messages) == 0 {
		return ""
	}
	return a.messages[len(a.messages)-1]
}

func (a *protoAPI) lastPRBody() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.prBodies) == 0 {
		return ""
	}
	return a.prBodies[len(a.prBodies)-1]
}

func (a *protoAPI) labelCalls() [][]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([][]string(nil), a.prLabels...)
}

// protoProxy builds a proxy over api with one registered token ("rw-tok" →
// claude-code-ios) and one unregistered token.
func protoProxy(t *testing.T, api *protoAPI) *httptest.Server {
	t.Helper()
	cfg := testConfig(t, map[string]string{"rw-tok": "rw", "anon-tok": "rw"})
	cfg.GitHubToken, cfg.GitHubBase = "gh-token", api.srv.URL
	writeSources(t, cfg, hashToken("rw-tok")+" claude-code-ios iPhone 17 Pro")
	return newTestProxy(t, cfg)
}

func TestCommitGetsServerWrittenTrailer(t *testing.T) {
	api := newProtoAPI(t)
	p := protoProxy(t, api)

	resp := postJSON(t, p, "/commit", "rw-tok", nil,
		`{"platform":"github","owner":"o","repo":"r","path":"a.md","content":"x","message":"fix: 改一处","issue":"37"}`)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("status = %d, want 2xx", resp.StatusCode)
	}
	msg := api.lastMessage()
	for _, want := range []string{"fix: 改一处", "Source-App: claude-code-ios",
		"Source-Device: iPhone 17 Pro", "Issue: #37"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	// The trailer must be a real git trailer: last block, one blank line
	// before it, no trailing junk.
	if !strings.HasSuffix(msg, "Issue: #37") {
		t.Errorf("trailer is not the last block:\n%q", msg)
	}
	if !strings.Contains(msg, "fix: 改一处\n\nSource-App:") {
		t.Errorf("no blank line between body and trailer:\n%q", msg)
	}
}

func TestForgedTrailerIsReplacedNotStacked(t *testing.T) {
	api := newProtoAPI(t)
	p := protoProxy(t, api)

	resp := postJSON(t, p, "/commit", "rw-tok", nil,
		`{"platform":"github","owner":"o","repo":"r","path":"a.md","content":"x",
		  "message":"fix: 冒充\n\n正文一行。\n\nSource-App: evil-app\nSource-Device: attacker\nIssue: #1"}`)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	msg := api.lastMessage()
	if strings.Contains(msg, "evil-app") || strings.Contains(msg, "attacker") {
		t.Errorf("forged trailer survived:\n%s", msg)
	}
	if strings.Count(msg, "Source-App:") != 1 {
		t.Errorf("want exactly one Source-App line:\n%s", msg)
	}
	if !strings.Contains(msg, "正文一行。") {
		t.Errorf("body text was lost:\n%s", msg)
	}
}

func TestUnregisteredTokenMessageIsUntouched(t *testing.T) {
	api := newProtoAPI(t)
	p := protoProxy(t, api)

	const want = "chore: 手工提交"
	resp := postJSON(t, p, "/commit", "anon-tok", nil,
		`{"platform":"github","owner":"o","repo":"r","path":"a.md","content":"x","message":"chore: 手工提交"}`)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := api.lastMessage(); got != want {
		t.Errorf("unregistered token message = %q, want %q (no trailer)", got, want)
	}
}

func TestAppendGetsTrailerToo(t *testing.T) {
	api := newProtoAPI(t)
	p := protoProxy(t, api)

	resp := postJSON(t, p, "/append", "rw-tok", nil,
		`{"platform":"github","owner":"o","repo":"r","path":"journal.md","text":"一行","message":"journal: 记一行","issue":"#37"}`)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	msg := api.lastMessage()
	if !strings.Contains(msg, "Source-App: claude-code-ios") || !strings.Contains(msg, "Issue: #37") {
		t.Errorf("append message lacks the trailer:\n%s", msg)
	}
	if got := api.files["journal.md"]; got != "一行" {
		t.Errorf("appended content = %q, want the text itself (trailer belongs to the message)", got)
	}
}

func TestBadIssueFieldIsRejected(t *testing.T) {
	api := newProtoAPI(t)
	p := protoProxy(t, api)

	resp := postJSON(t, p, "/commit", "rw-tok", nil,
		`{"platform":"github","owner":"o","repo":"r","path":"a.md","content":"x","message":"m","issue":"abc"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if body := bodyOf(t, resp); !strings.Contains(body, "issue") {
		t.Errorf("400 does not name the bad field: %s", body)
	}
	if len(api.messages) != 0 {
		t.Error("a rejected request still wrote upstream")
	}
}

func TestPRCreationStampsSourceAndLabels(t *testing.T) {
	api := newProtoAPI(t)
	p := protoProxy(t, api)

	resp := postJSON(t, p, "/proxy", "rw-tok", nil,
		`{"platform":"github","method":"POST","path":"/repos/o/r/pulls",
		  "body":{"title":"t","head":"agent/muse/37-x","base":"main",
		          "body":"> source: evil-app · device: attacker\n\n改了什么","labels":["source:evil-app"]}}`)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("status = %d, want 2xx", resp.StatusCode)
	}
	got := api.lastPRBody()
	if !strings.HasPrefix(got, "> source: claude-code-ios · device: iPhone 17 Pro") {
		t.Errorf("PR body does not start with the server line:\n%s", got)
	}
	if strings.Contains(got, "evil-app") {
		t.Errorf("client-claimed source survived in the PR body:\n%s", got)
	}
	calls := api.labelCalls()
	if len(calls) != 1 {
		t.Fatalf("label calls = %d, want 1", len(calls))
	}
	if len(calls[0]) != 1 || calls[0][0] != "source:claude-code-ios" {
		t.Errorf("labels = %v, want [source:claude-code-ios]", calls[0])
	}
}

func TestUnregisteredTokenCannotCreatePR(t *testing.T) {
	api := newProtoAPI(t)
	p := protoProxy(t, api)

	resp := postJSON(t, p, "/proxy", "anon-tok", nil,
		`{"platform":"github","method":"POST","path":"/repos/o/r/pulls","body":{"title":"t","head":"b","base":"main"}}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if body := bodyOf(t, resp); !strings.Contains(body, "source-registered") {
		t.Errorf("403 does not say what to do: %s", body)
	}
	if len(api.prBodies) != 0 {
		t.Error("unregistered create reached the platform")
	}
}

func TestFailedPRCreationAddsNoLabel(t *testing.T) {
	api := newProtoAPI(t)
	api.prStatus = http.StatusUnprocessableEntity
	p := protoProxy(t, api)

	resp := postJSON(t, p, "/proxy", "rw-tok", nil,
		`{"platform":"github","method":"POST","path":"/repos/o/r/pulls","body":{"title":"t","head":"b","base":"main"}}`)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want the upstream 422 to pass through", resp.StatusCode)
	}
	if calls := api.labelCalls(); len(calls) != 0 {
		t.Errorf("label calls = %d, want 0 when the PR was not created", len(calls))
	}
}

func TestNormalizeIssueRef(t *testing.T) {
	for in, want := range map[string]string{"37": "#37", "#37": "#37", " #7 ": "#7"} {
		if got, ok := normalizeIssueRef(in); !ok || got != want {
			t.Errorf("normalizeIssueRef(%q) = %q,%v want %q,true", in, got, ok, want)
		}
	}
	for _, bad := range []string{"abc", "#", "#0", "0", "#3x", "37 38"} {
		if got, ok := normalizeIssueRef(bad); ok {
			t.Errorf("normalizeIssueRef(%q) accepted as %q", bad, got)
		}
	}
	if got, ok := normalizeIssueRef(""); !ok || got != "" {
		t.Errorf("empty issue must be allowed and empty, got %q,%v", got, ok)
	}
}

func TestStripCommitTrailersOnlyTouchesTheTail(t *testing.T) {
	msg := "fix: 边界\n\n正文里提到 Issue: #5 不算 trailer。\n\nSource-App: evil\nIssue: #9"
	got := stripCommitTrailers(msg)
	if strings.Contains(got, "Source-App") || strings.Contains(got, "Issue: #9") {
		t.Errorf("tail trailer survived:\n%s", got)
	}
	if !strings.Contains(got, "正文里提到 Issue: #5") {
		t.Errorf("mid-body mention was removed:\n%s", got)
	}
}
