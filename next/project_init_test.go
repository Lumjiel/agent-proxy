package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeGitHub is the smallest GitHub the project-init endpoint needs: label
// reads and creates, issue reads and creates.
type fakeGitHub struct {
	mu     sync.Mutex
	labels map[string]bool
	issues map[int]bool
	nextNo int
	// failLabel makes the next label read answer 500, to test the half-done
	// path.
	failLabel bool
	created   []string
}

func newFakeGitHub() *fakeGitHub {
	return &fakeGitHub{labels: map[string]bool{}, issues: map[int]bool{}, nextNo: 100}
}

func (f *fakeGitHub) start(t *testing.T, s *server) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p := r.URL.Path
		switch {
		case strings.Contains(p, "/labels/"):
			if f.failLabel {
				f.failLabel = false
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			name := p[strings.LastIndex(p, "/")+1:]
			if f.labels[name] {
				writeJSON(w, http.StatusOK, map[string]interface{}{"name": name})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case strings.HasSuffix(p, "/labels"):
			var lb projectLabel
			_ = json.NewDecoder(r.Body).Decode(&lb)
			f.labels[lb.Name] = true
			f.created = append(f.created, lb.Name)
			writeJSON(w, http.StatusCreated, map[string]interface{}{"name": lb.Name})
		case strings.HasSuffix(p, "/issues"):
			var body struct {
				Title  string   `json:"title"`
				Body   string   `json:"body"`
				Labels []string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.nextNo++
			f.issues[f.nextNo] = true
			writeJSON(w, http.StatusCreated, map[string]interface{}{
				"number": f.nextNo, "html_url": "https://example.invalid/i/" + body.Title,
			})
		case strings.Contains(p, "/issues/"):
			n, _ := strconv.Atoi(p[strings.LastIndex(p, "/")+1:])
			if f.issues[n] {
				writeJSON(w, http.StatusOK, map[string]interface{}{"number": n, "html_url": "https://example.invalid/i/" + strconv.Itoa(n)})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	s.cfg.GitHubBase = ts.URL
	s.cfg.GitHubToken = "fake"
	s.cfg.HTTPClient = ts.Client()
	return ts
}

func initProject(t *testing.T, ops *httptest.Server, admin, owner, repo, goal string) (int, map[string]interface{}) {
	t.Helper()
	return call(t, ops, http.MethodPost, "/admin/project/init", admin,
		map[string]interface{}{"owner": owner, "repo": repo, "goal": goal})
}

func TestProjectInitCreatesEverythingOnce(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	f := newFakeGitHub()
	f.start(t, s)

	status, out := initProject(t, ops, admin, "Lumjiel", "demo", "a demo project")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}
	labels, _ := out["labels"].(map[string]interface{})
	created, _ := labels["created"].([]interface{})
	existing, _ := labels["existing"].([]interface{})
	if len(created) != len(projectInitLabels) || len(existing) != 0 {
		t.Fatalf("labels created/existing = %d/%d, want %d/0", len(created), len(existing), len(projectInitLabels))
	}
	roadmap, _ := out["roadmap_issue"].(map[string]interface{})
	if roadmap["created"] != true || roadmap["number"] != float64(101) {
		t.Errorf("roadmap = %v, want a newly created issue #101", roadmap)
	}
	file, _ := out["project_file"].(map[string]interface{})
	if file["created"] != true || file["key"] != "project/Lumjiel/demo" {
		t.Errorf("project_file = %v, want a created file at project/Lumjiel/demo", file)
	}
	rec, found, err := s.state.read(stateSharedScope, "project/Lumjiel/demo")
	if err != nil || !found {
		t.Fatalf("project file: found=%v err=%v", found, err)
	}
	var v map[string]interface{}
	if json.Unmarshal(rec.Value, &v) != nil {
		t.Fatalf("project file is not an object: %s", rec.Value)
	}
	if v["goal"] != "a demo project" || v["roadmap_issue"] != float64(101) || v["status"] != "active" {
		t.Errorf("project file = %v", v)
	}
}

func TestProjectInitIsIdempotent(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	f := newFakeGitHub()
	f.start(t, s)

	if status, out := initProject(t, ops, admin, "o", "r", "goal"); status != http.StatusOK {
		t.Fatalf("first call: status = %d body %v", status, out)
	}
	first, _, _ := s.state.read(stateSharedScope, "project/o/r")

	status, out := initProject(t, ops, admin, "o", "r", "goal")
	if status != http.StatusOK {
		t.Fatalf("second call: status = %d body %v", status, out)
	}
	labels, _ := out["labels"].(map[string]interface{})
	if created, _ := labels["created"].([]interface{}); len(created) != 0 {
		t.Errorf("second call created labels: %v", created)
	}
	if existing, _ := labels["existing"].([]interface{}); len(existing) != len(projectInitLabels) {
		t.Errorf("second call existing = %v", existing)
	}
	roadmap, _ := out["roadmap_issue"].(map[string]interface{})
	if roadmap["created"] != false || roadmap["number"] != float64(101) {
		t.Errorf("second call roadmap = %v, want the same issue, not a new one", roadmap)
	}
	file, _ := out["project_file"].(map[string]interface{})
	if file["created"] != false {
		t.Errorf("second call said it created the project file: %v", file)
	}
	second, _, _ := s.state.read(stateSharedScope, "project/o/r")
	if second.Rev != first.Rev || string(second.Value) != string(first.Value) {
		t.Errorf("the project file changed on the second call: rev %d→%d", first.Rev, second.Rev)
	}
	if len(f.created) != len(projectInitLabels) {
		t.Errorf("upstream label creates = %d, want %d", len(f.created), len(projectInitLabels))
	}
}

func TestProjectInitNeverRewritesAnExistingProjectFile(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	f := newFakeGitHub()
	f.start(t, s)

	if _, err := s.state.put(stateRecord{
		Scope: stateSharedScope, Key: "project/o/r",
		Value:     json.RawMessage(`{"goal":"mine","secret_note":"keep me","roadmap_issue":7}`),
		Rev:       1,
		UpdatedAt: "2026-12-09T00:00:00Z", UpdatedBy: stateActor{App: "someone"},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	f.issues[7] = true

	status, out := initProject(t, ops, admin, "o", "r", "a different goal")
	if status != http.StatusOK {
		t.Fatalf("status = %d body %v", status, out)
	}
	rec, _, _ := s.state.read(stateSharedScope, "project/o/r")
	if rec.Rev != 1 || !strings.Contains(string(rec.Value), "keep me") {
		t.Errorf("the existing project file was rewritten: rev=%d value=%s", rec.Rev, rec.Value)
	}
	roadmap, _ := out["roadmap_issue"].(map[string]interface{})
	if roadmap["number"] != float64(7) || roadmap["created"] != false {
		t.Errorf("roadmap = %v, want the recorded issue #7 reused", roadmap)
	}
}

func TestProjectInitReopensTheRoadmapWhenItIsGone(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	f := newFakeGitHub()
	f.start(t, s)

	if _, err := s.state.put(stateRecord{
		Scope: stateSharedScope, Key: "project/o/r",
		Value:     json.RawMessage(`{"goal":"mine","roadmap_issue":7}`),
		Rev:       1,
		UpdatedAt: "2026-12-09T00:00:00Z", UpdatedBy: stateActor{App: "someone"},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// issue 7 is not in the fake: it was deleted.

	status, out := initProject(t, ops, admin, "o", "r", "")
	if status != http.StatusOK {
		t.Fatalf("status = %d body %v", status, out)
	}
	roadmap, _ := out["roadmap_issue"].(map[string]interface{})
	if roadmap["created"] != true || roadmap["number"] != float64(101) {
		t.Errorf("roadmap = %v, want a fresh issue #101", roadmap)
	}
	rec, _, _ := s.state.read(stateSharedScope, "project/o/r")
	var v map[string]interface{}
	_ = json.Unmarshal(rec.Value, &v)
	if v["roadmap_issue"] != float64(101) || v["goal"] != "mine" {
		t.Errorf("project file = %v, want only the pointer updated", v)
	}
	if rec.Rev != 2 {
		t.Errorf("rev = %d, want 2", rec.Rev)
	}
}

func TestProjectInitValidatesAndRefuses(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	f := newFakeGitHub()
	f.start(t, s)

	// Not admin: a plain rw APP may not onboard a repository.
	tok := issueApp(t, ops, admin, "app-a", "rw")
	if status, _ := call(t, ops, http.MethodPost, "/admin/project/init", tok,
		map[string]interface{}{"owner": "o", "repo": "r"}); status != http.StatusForbidden {
		t.Errorf("rw app: status = %d, want 403", status)
	}
	if status, _ := call(t, ops, http.MethodGet, "/admin/project/init", admin, nil); status != http.StatusMethodNotAllowed {
		t.Errorf("GET: status = %d, want 405", status)
	}
	cases := []struct {
		name string
		body map[string]interface{}
	}{
		{"no owner", map[string]interface{}{"repo": "r"}},
		{"no repo", map[string]interface{}{"owner": "o"}},
		{"owner with a slash", map[string]interface{}{"owner": "o/x", "repo": "r"}},
		{"repo climbing out", map[string]interface{}{"owner": "o", "repo": ".."}},
		{"goal too long", map[string]interface{}{"owner": "o", "repo": "r", "goal": strings.Repeat("x", 501)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if status, out := call(t, ops, http.MethodPost, "/admin/project/init", admin, tc.body); status != http.StatusBadRequest {
				t.Errorf("status = %d, want 400 (body %v)", status, out)
			}
		})
	}
}

func TestProjectInitSaysWhatWasDoneWhenUpstreamFails(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	f := newFakeGitHub()
	f.start(t, s)
	f.failLabel = true

	status, out := initProject(t, ops, admin, "o", "r", "goal")
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (body %v)", status, out)
	}
	if _, ok := out["done"]; !ok {
		t.Errorf("answer = %v, want a done block saying what already happened", out)
	}
	if _, ok := out["retry"]; !ok {
		t.Errorf("answer = %v, want a retry hint", out)
	}
	// Nothing was written to the project file: the run stopped before it.
	if _, found, _ := s.state.read(stateSharedScope, "project/o/r"); found {
		t.Error("a project file was written even though the run failed early")
	}
}

func TestIssueNumberOfReadsEveryShape(t *testing.T) {
	cases := []struct {
		in   interface{}
		want int
		ok   bool
	}{
		{float64(12), 12, true},
		{"12", 12, true},
		{"#12", 12, true},
		{"abc", 0, false},
		{"", 0, false},
		{float64(0), 0, false},
		{nil, 0, false},
	}
	for _, tc := range cases {
		got, ok := issueNumberOf(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("issueNumberOf(%#v) = %d,%v want %d,%v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
