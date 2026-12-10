// handlers_project_init.go — POST /admin/project/init: bring a repository
// under the collaboration rules in one call (issue #81).
//
// Onboarding a project used to be a handful of manual steps that nobody could
// remember: twelve labels, a roadmap issue, a shared project file. This
// endpoint does the three of them, and it is idempotent — everything is
// "create only if missing", so calling it again changes nothing, and calling
// it after a half-finished run finishes the job.
//
// Nothing that already exists is rewritten: a label keeps its colour, an
// existing project file keeps every field it has, and the roadmap issue is
// reused whenever the project file still points at one that can be read.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type projectInitReq struct {
	Owner string `json:"owner"`
	Repo  string `json:"repo"`
	Goal  string `json:"goal"`
}

// projectLabel is one label of the standard set. Colours are only a default:
// a label that already exists is left exactly as it is.
type projectLabel struct {
	Name        string `json:"name"`
	Color       string `json:"color"`
	Description string `json:"description"`
}

var projectInitLabels = []projectLabel{
	{"layer-0", "5319e7", "第 0 层：身份"},
	{"layer-1", "5319e7", "第 1 层：代码空间"},
	{"layer-2", "5319e7", "第 2 层：服务器空间"},
	{"layer-3", "5319e7", "第 3 层：协作"},
	{"layer-4", "5319e7", "第 4 层：记忆"},
	{"layer-5", "5319e7", "第 5 层"},
	{"layer-6", "5319e7", "第 6 层"},
	{"type:feature", "0e8a16", "做新东西"},
	{"type:fix", "d93f0b", "修坏掉的东西"},
	{"type:spike", "fbca04", "先试，不一定合"},
	{"type:chore", "cfd3d7", "杂活"},
	{"hold", "b60205", "操作者刹车：带这个标签的 issue 一切 PR 都被门禁拒绝"},
}

// roadmapBody is the template from agents_guide.md §7. The roadmap issue
// spans every layer on purpose, so it carries no layer label — and it must
// never be referenced by a commit, or the gate would ask it for one.
func roadmapBody(app, repo string) string {
	var b strings.Builder
	b.WriteString("> source: " + app + "\n\n")
	fmt.Fprintf(&b, "本仓库 `%s` 唯一的「接下来做什么」清单。长期开着，不关。\n\n", repo)
	b.WriteString("规则：每条一行带状态；做完一件就更新一次；想加新条目先在这里加一行，再开具体 issue；认领中的写上 app 名。\n\n")
	b.WriteString("**不要让任何提交引用这条 issue**：它跨所有层，所以没有层标签，而门禁要求被引用的 issue 恰好一个层 + 一个类型。\n")
	for i := 0; i <= 6; i++ {
		fmt.Fprintf(&b, "\n## 第%d层\n\n- [ ] 还没人做的事\n", i)
	}
	return b.String()
}

// ghJSON performs one GitHub API call with the server's own credential.
// It returns the status and the (bounded) body; transport failures come back
// as an error with the URL details stripped.
func (s *server) ghJSON(ctx context.Context, method, path string, body interface{}) (int, []byte, error) {
	base, token, err := s.endpoint("github")
	if err != nil {
		return 0, nil, err
	}
	u := base + path
	var rdr io.Reader
	if body != nil {
		raw, merr := json.Marshal(body)
		if merr != nil {
			return 0, nil, merr
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s", sanitizeUpstreamErr(err))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

func (s *server) handleProjectInit(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusMethodNotAllowed, "project init is POST only")
		writeErrID(w, rid, http.StatusMethodNotAllowed, "project init is a POST: {\"owner\":…,\"repo\":…,\"goal\":…}")
		return
	}

	var req projectInitReq
	if status, err := s.readJSONBody(r, &req); err != nil {
		s.audit(rid, id.App, r.Method, r.URL.Path, status, "bad body")
		writeErrID(w, rid, status, err.Error())
		return
	}
	owner := strings.TrimSpace(req.Owner)
	repo := strings.TrimSpace(req.Repo)
	if owner == "" || repo == "" {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusBadRequest, "missing owner or repo")
		writeErrID(w, rid, http.StatusBadRequest, "owner and repo are required")
		return
	}
	if !eventsSegRe.MatchString(owner) || !eventsSegRe.MatchString(repo) {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusBadRequest, "bad owner or repo")
		writeErrID(w, rid, http.StatusBadRequest,
			"owner and repo may only contain letters, digits, dot, underscore and hyphen")
		return
	}
	goal := strings.TrimSpace(req.Goal)
	if len(goal) > 500 {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusBadRequest, "goal too long")
		writeErrID(w, rid, http.StatusBadRequest, "goal is one sentence: at most 500 bytes")
		return
	}
	if _, _, err := s.endpoint("github"); err != nil {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusBadRequest, "github not configured")
		writeErrID(w, rid, http.StatusBadRequest, "this endpoint only onboards GitHub repositories, and no GitHub token is configured")
		return
	}
	// The project file key is checked before anything is created upstream, so
	// a name that could climb out of the state directory never reaches GitHub.
	key := "project/" + owner + "/" + repo
	if err := validStateKey(key); err != nil {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusBadRequest, "bad project key")
		writeErrID(w, rid, http.StatusBadRequest, "owner and repo do not make a usable project key: "+err.Error())
		return
	}

	ctx := r.Context()
	apiRepo := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
	done := map[string]interface{}{}

	fail := func(status int, what string, err error) {
		msg := what
		if err != nil {
			msg = what + ": " + err.Error()
		}
		s.audit(rid, id.App, r.Method, r.URL.Path, status, msg)
		writeJSON(w, status, map[string]interface{}{
			"error":      msg,
			"done":       done,
			"retry":      "everything this endpoint does is create-if-missing, so calling it again is safe",
			"request_id": rid,
		})
	}

	// ---- 1. the standard labels ------------------------------------------
	created := []string{}
	existing := []string{}
	for _, lb := range projectInitLabels {
		status, _, err := s.ghJSON(ctx, http.MethodGet,
			apiRepo+"/labels/"+url.PathEscape(lb.Name), nil)
		if err != nil {
			fail(http.StatusBadGateway, "reading label "+lb.Name+" failed", err)
			return
		}
		switch {
		case status == http.StatusOK:
			existing = append(existing, lb.Name)
		case status == http.StatusNotFound:
			st, raw, err := s.ghJSON(ctx, http.MethodPost, apiRepo+"/labels", lb)
			if err != nil {
				fail(http.StatusBadGateway, "creating label "+lb.Name+" failed", err)
				return
			}
			if st/100 != 2 {
				fail(http.StatusBadGateway, fmt.Sprintf("creating label %s was refused (%d): %.200s", lb.Name, st, raw), nil)
				return
			}
			created = append(created, lb.Name)
		default:
			fail(http.StatusBadGateway, fmt.Sprintf("reading label %s was refused (%d)", lb.Name, status), nil)
			return
		}
	}
	done["labels"] = map[string]interface{}{"created": created, "existing": existing}

	// ---- 2. the project file, and the roadmap issue it points at ---------
	rec, found, err := s.state.read(stateSharedScope, key)
	if err != nil {
		fail(http.StatusInternalServerError, "reading the project file failed", err)
		return
	}
	var file map[string]interface{}
	if found {
		if json.Unmarshal(rec.Value, &file) != nil {
			fail(http.StatusConflict,
				"the project file exists but is not a JSON object; this endpoint never rewrites it — fix it by hand", nil)
			return
		}
	}

	roadmapNumber := 0
	roadmapURL := ""
	if n, ok := issueNumberOf(file["roadmap_issue"]); ok {
		st, raw, gerr := s.ghJSON(ctx, http.MethodGet, apiRepo+"/issues/"+fmt.Sprint(n), nil)
		if gerr != nil {
			fail(http.StatusBadGateway, "reading the recorded roadmap issue failed", gerr)
			return
		}
		if st == http.StatusOK {
			var issue struct {
				Number  int    `json:"number"`
				HTMLURL string `json:"html_url"`
			}
			if json.Unmarshal(raw, &issue) == nil && issue.Number > 0 {
				roadmapNumber, roadmapURL = issue.Number, issue.HTMLURL
			}
		}
	}

	roadmapCreated := false
	if roadmapNumber == 0 {
		st, raw, cerr := s.ghJSON(ctx, http.MethodPost, apiRepo+"/issues", map[string]interface{}{
			"title":  "路线图：" + repo,
			"body":   roadmapBody(id.App, repo),
			"labels": []string{"type:chore", "source:" + id.App},
		})
		if cerr != nil {
			fail(http.StatusBadGateway, "creating the roadmap issue failed", cerr)
			return
		}
		if st/100 != 2 {
			fail(http.StatusBadGateway, fmt.Sprintf("creating the roadmap issue was refused (%d): %.200s", st, raw), nil)
			return
		}
		var issue struct {
			Number  int    `json:"number"`
			HTMLURL string `json:"html_url"`
		}
		if json.Unmarshal(raw, &issue) != nil || issue.Number == 0 {
			fail(http.StatusBadGateway, "the roadmap issue was created but its number could not be read; read the repository's issues before retrying", nil)
			return
		}
		roadmapNumber, roadmapURL, roadmapCreated = issue.Number, issue.HTMLURL, true
		// Keep the event log honest about what the server just did.
		s.observeProxyCall(id.App, "github", http.MethodPost, apiRepo+"/issues", st, "#"+fmt.Sprint(issue.Number), "")
	}
	done["roadmap_issue"] = map[string]interface{}{
		"number": roadmapNumber, "url": roadmapURL, "created": roadmapCreated,
	}

	// ---- 3. the shared project file --------------------------------------
	fileCreated := false
	fileRev := 0
	if !found {
		value := map[string]interface{}{
			"goal":          goal,
			"status":        "active",
			"roadmap_issue": roadmapNumber,
			"decisions":     []string{},
			"in_flight":     []string{},
			"next":          []string{},
			"blockers":      []string{},
		}
		raw, merr := json.Marshal(value)
		if merr != nil {
			fail(http.StatusInternalServerError, "encoding the project file failed", merr)
			return
		}
		saved, ok, cerr := s.state.create(stateRecord{
			Scope:     stateSharedScope,
			Key:       key,
			Value:     raw,
			Rev:       1,
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			UpdatedBy: stateActor{App: id.App},
		})
		if cerr != nil {
			fail(http.StatusInternalServerError, "creating the project file failed", cerr)
			return
		}
		if !ok {
			// Someone created it between the read and the write: theirs wins.
			fileRev = 0
		} else {
			fileCreated, fileRev = true, saved.Rev
		}
	} else {
		fileRev = rec.Rev
		if roadmapCreated {
			// Only the pointer changes; every other field stays as it was.
			file["roadmap_issue"] = roadmapNumber
			raw, merr := json.Marshal(file)
			if merr != nil {
				fail(http.StatusInternalServerError, "encoding the project file failed", merr)
				return
			}
			saved, perr := s.state.put(stateRecord{
				Scope:     stateSharedScope,
				Key:       key,
				Value:     raw,
				Rev:       rec.Rev + 1,
				UpdatedAt: time.Now().UTC().Format(time.RFC3339),
				UpdatedBy: stateActor{App: id.App},
			})
			if perr != nil {
				fail(http.StatusInternalServerError, "recording the new roadmap issue failed", perr)
				return
			}
			fileRev = saved.Rev
		}
	}
	done["project_file"] = map[string]interface{}{
		"key": key, "created": fileCreated, "rev": fileRev,
	}

	s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusOK,
		fmt.Sprintf("init %s/%s labels+%d/%d roadmap=#%d(%t) file_created=%t",
			owner, repo, len(created), len(existing), roadmapNumber, roadmapCreated, fileCreated))

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"owner":         owner,
		"repo":          repo,
		"labels":        done["labels"],
		"roadmap_issue": done["roadmap_issue"],
		"project_file":  done["project_file"],
		"how":           "read GET /agents.md, then the roadmap issue; put the real goal and next steps into the project file with PUT /state (send expected_rev)",
		"request_id":    rid,
	})
}

// issueNumberOf reads an issue number out of whatever shape a project file
// used for it: 12, "12" or "#12".
func issueNumberOf(v interface{}) (int, bool) {
	switch t := v.(type) {
	case float64:
		if t > 0 {
			return int(t), true
		}
	case json.Number:
		if n, err := t.Int64(); err == nil && n > 0 {
			return int(n), true
		}
	case string:
		s := strings.TrimPrefix(strings.TrimSpace(t), "#")
		if s == "" {
			return 0, false
		}
		n := 0
		for _, c := range s {
			if c < '0' || c > '9' {
				return 0, false
			}
			n = n*10 + int(c-'0')
		}
		if n > 0 {
			return n, true
		}
	}
	return 0, false
}
