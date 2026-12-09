// events_wiring_test.go — issue #67: the objective-event observer is reached
// from the real /proxy and git-receive-pack paths, not only from its own unit
// tests. A fake upstream stands in for GitHub/Gitee.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	wireApp   = "wire-app"
	wireToken = "wire-tok"
)

// pktLine frames one git pkt-line.
func pktLine(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

const zeroOID = "0000000000000000000000000000000000000000"
const oneOID = "1111111111111111111111111111111111111111"

// fakePlatform answers both the REST API and the git smart-HTTP endpoints.
// Every response is fixed, so a test asserts on what the server recorded.
func fakePlatform(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/repos/o/r/pulls/5/merge":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"merged":true}`))
	case p == "/repos/o/r/pulls/6/merge": // refused by the platform
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"not mergeable"}`))
	case p == "/repos/o/r/issues", p == "/repos/o/r2/issues":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if p == "/repos/o/r/issues" {
			_, _ = w.Write([]byte(`{"number":42}`))
		} else {
			_, _ = w.Write([]byte(`{}`)) // no number: the event carries no ref
		}
	case p == "/repos/o/issues": // Gitee's owner-level issue path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"number":"IL0PC0"}`))
	case p == "/repos/o/r/issues/42":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"number":42}`))
	case p == "/repos/o/r/issues/42/comments":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":1}`))
	case p == "/user": // belongs to no repository
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"login":"someone"}`))
	case p == "/o/r.git/git-receive-pack":
		w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
		_, _ = w.Write([]byte(pktLine("unpack ok\n") + pktLine("ok refs/heads/agent/wire/1-x\n") + "0000"))
	case p == "/o/r2.git/git-receive-pack": // the platform refused the ref
		w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
		_, _ = w.Write([]byte(pktLine("unpack ok\n") + pktLine("ng refs/heads/agent/wire/1-x hook declined\n") + "0000"))
	case p == "/o/r3.git/git-receive-pack": // upstream failure
		w.WriteHeader(http.StatusInternalServerError)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// wiringServer boots the server against the fake platform and registers one
// rw APP, exactly as an operator would.
func wiringServer(t *testing.T) (*server, *httptest.Server) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(fakePlatform))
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
		GitHubBase:     up.URL,
		GitHubGitBase:  up.URL,
		GiteeToken:     "gitee-token",
		GiteeBase:      up.URL,
		HTTPClient:     up.Client(),
		GitClient:      up.Client(),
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
	if err := s.reg.add(wireApp, capRW, []string{"proxy", "deploy", "sandbox"}, nil, hashToken(wireToken)); err != nil {
		t.Fatalf("register app: %v", err)
	}
	ts := httptest.NewServer(s.mainRoutes())
	t.Cleanup(ts.Close)
	return s, ts
}

func proxy(t *testing.T, ts *httptest.Server, platform, method, path string, body interface{}) int {
	t.Helper()
	req := map[string]interface{}{"platform": platform, "method": method, "path": path}
	if body != nil {
		req["body"] = body
	}
	status, _ := call(t, ts, http.MethodPost, "/proxy", wireToken, req)
	return status
}

func push(t *testing.T, ts *httptest.Server, repo string) int {
	t.Helper()
	cmd := zeroOID + " " + oneOID + " refs/heads/agent/wire/1-x\x00 report-status\n"
	body := strings.NewReader(pktLine(cmd) + "0000")
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/git/github/o/"+repo+".git/git-receive-pack", body)
	if err != nil {
		t.Fatalf("new push request: %v", err)
	}
	req.SetBasicAuth("git", wireToken)
	req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestProxyRecordsMergedPR(t *testing.T) {
	s, ts := wiringServer(t)
	if status := proxy(t, ts, "github", http.MethodPut, "/repos/o/r/pulls/5/merge", nil); status != http.StatusOK {
		t.Fatalf("merge status = %d, want 200", status)
	}
	evs := readLog(t, s, logKey("o", "r"))
	if len(evs) != 1 {
		t.Fatalf("log = %+v, want one entry", evs)
	}
	if evs[0].Kind != evPRMerged || evs[0].Ref != "#5" || evs[0].App != wireApp {
		t.Errorf("entry = %+v, want pr_merged #5 by %s", evs[0], wireApp)
	}
}

func TestProxyRecordsIssueOpenedWithAndWithoutNumber(t *testing.T) {
	s, ts := wiringServer(t)
	if status := proxy(t, ts, "github", http.MethodPost, "/repos/o/r/issues", map[string]interface{}{"title": "x"}); status != http.StatusCreated {
		t.Fatalf("create status = %d, want 201", status)
	}
	if status := proxy(t, ts, "github", http.MethodPost, "/repos/o/r2/issues", map[string]interface{}{"title": "x"}); status != http.StatusCreated {
		t.Fatalf("create status = %d, want 201", status)
	}
	if got := readLog(t, s, logKey("o", "r")); len(got) != 1 || got[0].Kind != evIssueOpened || got[0].Ref != "#42" {
		t.Errorf("o/r log = %+v, want issue_opened #42", got)
	}
	got := readLog(t, s, logKey("o", "r2"))
	if len(got) != 1 || got[0].Kind != evIssueOpened || got[0].Ref != "" {
		t.Errorf("o/r2 log = %+v, want one issue_opened with no ref", got)
	}
}

func TestProxyRecordsIssueClosedAndReopened(t *testing.T) {
	s, ts := wiringServer(t)
	proxy(t, ts, "github", http.MethodPatch, "/repos/o/r/issues/42", map[string]interface{}{"state": "closed"})
	proxy(t, ts, "github", http.MethodPatch, "/repos/o/r/issues/42", map[string]interface{}{"state": "open"})
	evs := readLog(t, s, logKey("o", "r"))
	if len(evs) != 2 {
		t.Fatalf("log = %+v, want two entries", evs)
	}
	if evs[0].Kind != evIssueClosed || evs[0].Ref != "#42" {
		t.Errorf("entry 0 = %+v, want issue_closed #42", evs[0])
	}
	if evs[1].Kind != evIssueOpened || !strings.Contains(evs[1].Summary, "reopened") {
		t.Errorf("entry 1 = %+v, want a reopen", evs[1])
	}
}

func TestProxyRecordsNothingForFailedOrNonRepositoryCalls(t *testing.T) {
	s, ts := wiringServer(t)
	if status := proxy(t, ts, "github", http.MethodPut, "/repos/o/r/pulls/6/merge", nil); status != http.StatusInternalServerError {
		t.Fatalf("refused merge status = %d, want 500", status)
	}
	proxy(t, ts, "github", http.MethodGet, "/user", nil)
	proxy(t, ts, "github", http.MethodPost, "/repos/o/r/issues/42/comments", map[string]interface{}{"body": "hi"})
	if evs := readLog(t, s, logKey("o", "r")); len(evs) != 0 {
		t.Errorf("log = %+v, want no entry", evs)
	}
}

func TestGiteeIssueEventUsesTheRepositoryFromParams(t *testing.T) {
	s, ts := wiringServer(t)
	if status := proxy(t, ts, "gitee", http.MethodPost, "/repos/o/r/issues", map[string]interface{}{"title": "x"}); status != http.StatusCreated {
		t.Fatalf("gitee create status = %d, want 201", status)
	}
	evs := readLog(t, s, logKey("o", "r"))
	if len(evs) != 1 || evs[0].Kind != evIssueOpened || evs[0].Ref != "#IL0PC0" {
		t.Errorf("log = %+v, want issue_opened #IL0PC0 on o/r", evs)
	}
}

// waitLog polls a monthly log until it holds n entries. A push event is
// written after the reply has streamed out to the client, so the client can
// be done before the entry exists.
func waitLog(t *testing.T, s *server, key string, n int) []event {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		evs := readLog(t, s, key)
		if len(evs) >= n || time.Now().After(deadline) {
			return evs
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAcceptedPushIsRecordedWithItsFullRef(t *testing.T) {
	s, ts := wiringServer(t)
	if status := push(t, ts, "r"); status != http.StatusOK {
		t.Fatalf("push status = %d, want 200", status)
	}
	evs := waitLog(t, s, logKey("o", "r"), 1)
	if len(evs) != 1 {
		t.Fatalf("log = %+v, want one entry", evs)
	}
	if evs[0].Kind != evBranchPushed || evs[0].Ref != "refs/heads/agent/wire/1-x" || evs[0].App != wireApp {
		t.Errorf("entry = %+v, want branch_pushed refs/heads/agent/wire/1-x by %s", evs[0], wireApp)
	}
}

func TestRefusedOrFailedPushIsNotRecorded(t *testing.T) {
	s, ts := wiringServer(t)
	if status := push(t, ts, "r2"); status != http.StatusOK {
		t.Fatalf("refused push status = %d, want 200 (HTTP says nothing)", status)
	}
	if status := push(t, ts, "r3"); status != http.StatusInternalServerError {
		t.Fatalf("failed push status = %d, want 500", status)
	}
	// The accepted-push case proves the event lands within the wait window, so
	// waiting the same window here shows these two really wrote nothing.
	waitLog(t, s, logKey("o", "r2"), 1)
	if evs := readLog(t, s, logKey("o", "r2")); len(evs) != 0 {
		t.Errorf("refused ref recorded: %+v", evs)
	}
	if evs := readLog(t, s, logKey("o", "r3")); len(evs) != 0 {
		t.Errorf("failed push recorded: %+v", evs)
	}
}

func TestAFullLogNeverBreaksTheCallItDescribes(t *testing.T) {
	s, ts := wiringServer(t)
	key := logKey("o", "r")
	// Something that is not an event array already lives at the log key: the
	// server refuses to overwrite it, and the forwarded call must not care.
	if _, err := s.state.put(stateRecord{
		Scope: stateSharedScope, Key: key,
		Value:     json.RawMessage(`{"not":"an array"}`),
		Rev:       1,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		UpdatedBy: stateActor{App: "someone"},
	}); err != nil {
		t.Fatalf("seed the log key: %v", err)
	}
	if status := proxy(t, ts, "github", http.MethodPut, "/repos/o/r/pulls/5/merge", nil); status != http.StatusOK {
		t.Fatalf("merge status = %d, want 200 even though the event could not be written", status)
	}
	rec, found, err := s.state.read(stateSharedScope, key)
	if err != nil || !found {
		t.Fatalf("read %s: found=%v err=%v", key, found, err)
	}
	if string(rec.Value) != `{"not":"an array"}` {
		t.Errorf("value = %s, want the foreign value untouched", rec.Value)
	}
}

func TestAboutDescribesThisBuildHonestly(t *testing.T) {
	_, ts := wiringServer(t)
	status, out := call(t, ts, http.MethodGet, "/about", wireToken, nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	layer, _ := out["layer"].(string)
	if !strings.Contains(layer, "1 code space (#64)") {
		t.Errorf("layer = %q, want it to name layer 1", layer)
	}
	if strings.Contains(layer, "later build") {
		t.Errorf("layer = %q, still claims layer 1 is missing", layer)
	}
}
