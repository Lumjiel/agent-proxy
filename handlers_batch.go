package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// handleBatchRead fetches many files in one round trip (issue #13): the
// client pays one proxy hop, the proxy fans out to the Contents API with
// bounded concurrency. Read-only endpoint — ro tokens may call it.
func (s *server) handleBatchRead(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		Platform       string   `json:"platform"`
		Owner          string   `json:"owner"`
		Repo           string   `json:"repo"`
		Ref            string   `json:"ref"`
		Paths          []string `json:"paths"`
		IncludeContent bool     `json:"include_content"`
		Strict         bool     `json:"strict"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody)).Decode(&req); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "github"
	}
	markPlatform(r.Context(), req.Platform)
	if req.Ref == "" {
		req.Ref = "main"
	}
	if req.Owner == "" || req.Repo == "" || len(req.Paths) == 0 {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and paths[] are required")
		return
	}
	if len(req.Paths) > 50 {
		writeErrID(w, rid, http.StatusBadRequest, "paths[] capped at 50 per batch")
		return
	}
	_, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}

	start := time.Now()
	sem := make(chan struct{}, s.cfg.BatchCnc)
	batchCtx, cancelBatch := context.WithTimeout(r.Context(), s.cfg.BatchTime)
	defer cancelBatch()
	type itemResult struct {
		Path    string `json:"path"`
		Status  int    `json:"status"`
		SHA     string `json:"sha,omitempty"`
		Size    int    `json:"size,omitempty"`
		Content string `json:"content,omitempty"`
		Error   string `json:"error,omitempty"`
	}
	results := make([]itemResult, len(req.Paths))
	var wg sync.WaitGroup
	for i, p := range req.Paths {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, p string) {
			defer wg.Done()
			defer func() { <-sem }()
			sha, size, plain, status, err := s.fetchFile(batchCtx, req.Platform, req.Owner, req.Repo, p, req.Ref, token, true)
			res := itemResult{Path: p, Status: status}
			if err != nil {
				res.Error = err.Error()
			} else {
				res.SHA, res.Size = sha, size
				if req.IncludeContent {
					res.Content = plain
				}
			}
			results[i] = res
		}(i, p)
	}
	wg.Wait()

	failed := 0
	for _, res := range results {
		if res.Error != "" {
			failed++
		}
	}
	elapsed := time.Since(start).Milliseconds()
	out := map[string]interface{}{
		"ref":        req.Ref,
		"count":      len(results),
		"failed":     failed,
		"partial":    failed > 0 && failed < len(results),
		"total_ms":   elapsed,
		"results":    results,
		"request_id": rid,
	}
	if batchCtx.Err() == context.DeadlineExceeded {
		out["timeout"] = true
		out["hint"] = "batch window elapsed: completed items above are real, failed items may be retried"
	}
	status := http.StatusOK
	if req.Strict && failed > 0 {
		status = http.StatusFailedDependency // 424: all-or-nothing contract violated
	}
	s.cfg.audit(rid, fp, req.Platform, "POST", "/batch-read", status, fmt.Sprintf("paths=%d failed=%d %dms", len(results), failed, elapsed))
	writeJSON(w, status, out)
}

// handleBatchCommit writes many files in one logical operation (issue #14).
// GitHub uses the Git Data API: one atomic commit — N concurrent blob
// creations, one tree, one commit, one ref update (force:false, so a racing
// writer makes the WHOLE batch conflict with 409, never overwrite).
// Gitee has no equivalent API; it degrades to concurrent per-file writes with
// atomic:false and committed/failed lists.
func (s *server) handleBatchCommit(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, scope, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if scope != scopeRW {
		s.cfg.audit(rid, fp, "-", "POST", r.URL.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: /batch-commit needs an rw token")
		return
	}
	var req batchCommitRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody)).Decode(&req); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "github"
	}
	if req.Branch == "" {
		req.Branch = "main"
	}
	if req.Message == "" {
		req.Message = "batch commit via agent-proxy"
	}
	if req.Owner == "" || req.Repo == "" || len(req.Files) == 0 {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and files[] are required")
		return
	}
	if len(req.Files) > 20 {
		writeErrID(w, rid, http.StatusBadRequest, "files[] capped at 20 per batch")
		return
	}
	_, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	markPlatform(r.Context(), req.Platform)

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.BatchTime)
	defer cancel()
	start := time.Now()

	var status int
	var out map[string]interface{}
	if req.Platform == "github" {
		status, out = s.batchCommitGitHub(ctx, rid, req, token)
	} else {
		status, out = s.batchCommitGitee(ctx, rid, req, token)
	}
	out["platform"] = req.Platform
	out["branch"] = req.Branch
	out["total_ms"] = time.Since(start).Milliseconds()
	out["request_id"] = rid
	if ctx.Err() == context.DeadlineExceeded {
		out["timeout"] = true
		out["hint"] = "batch window elapsed; completed items above are real, failed items may be retried"
	}
	s.cfg.audit(rid, fp, req.Platform, "POST", "/batch-commit", status, fmt.Sprintf("files=%d %dms", len(req.Files), time.Since(start).Milliseconds()))
	writeJSON(w, status, out)
}

func (s *server) batchCommitGitHub(ctx context.Context, rid string, req batchCommitRequest, token string) (int, map[string]interface{}) {
	fails := func(status int, msg string, detail string) (int, map[string]interface{}) {
		m := map[string]interface{}{"error": msg, "request_id": rid, "atomic": true}
		if detail != "" {
			m["reason"] = detail
		}
		return status, m
	}

	// 1. branch → head commit sha + base tree sha in ONE call
	st, data, err := s.apiJSON(ctx, "github", http.MethodGet,
		"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/branches/"+url.PathEscape(req.Branch),
		nil, nil, token)
	if err != nil {
		return fails(http.StatusBadGateway, "upstream error reading branch", err.Error())
	}
	if st != http.StatusOK {
		return fails(st, "branch not readable", string(data))
	}
	var ref struct {
		Commit struct {
			Sha    string `json:"sha"`
			Commit struct {
				Tree struct {
					Sha string `json:"sha"`
				} `json:"tree"`
			} `json:"commit"`
		} `json:"commit"`
	}
	json.Unmarshal(data, &ref)
	baseTreeSha := ref.Commit.Commit.Tree.Sha
	headSha := ref.Commit.Sha

	// 3. concurrent blob creation
	type blobOut struct {
		sha  string
		errS string
	}
	blobs := make([]blobOut, len(req.Files))
	sem := make(chan struct{}, s.cfg.BatchCnc)
	var wg sync.WaitGroup
	for i, f := range req.Files {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, path, content string) {
			defer wg.Done()
			defer func() { <-sem }()
			st, data, err := s.apiJSON(ctx, "github", http.MethodPost,
				"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/git/blobs",
				nil, map[string]string{"content": base64.StdEncoding.EncodeToString([]byte(content)), "encoding": "base64"}, token)
			var out struct {
				Sha  string `json:"sha"`
				ErrS string `json:"-"`
			}
			_ = json.Unmarshal(data, &out)
			if err != nil {
				blobs[i] = blobOut{errS: err.Error()}
			} else if st/100 != 2 {
				blobs[i] = blobOut{errS: fmt.Sprintf("blob %s -> %d %.120s", path, st, string(data))}
			} else {
				blobs[i] = blobOut{sha: out.Sha}
			}
		}(i, f.Path, f.Content)
	}
	wg.Wait()
	entries := make([]map[string]interface{}, 0, len(req.Files))
	for i, b := range blobs {
		if b.errS != "" {
			return fails(http.StatusBadGateway, "blob creation failed for "+req.Files[i].Path, b.errS)
		}
		s.cfg.SHA.put(shaKey("github", req.Owner, req.Repo, req.Branch, req.Files[i].Path), b.sha)
		entries = append(entries, map[string]interface{}{"path": req.Files[i].Path, "sha": b.sha, "status": 201})
	}

	// 4. tree
	treeArr := make([]map[string]string, 0, len(req.Files))
	for i, f := range req.Files {
		treeArr = append(treeArr, map[string]string{
			"path": f.Path, "mode": "100644", "type": "blob", "sha": blobs[i].sha,
		})
	}
	st, data, err = s.apiJSON(ctx, "github", http.MethodPost,
		"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/git/trees",
		nil, map[string]interface{}{"base_tree": baseTreeSha, "tree": treeArr}, token)
	if err != nil || st/100 != 2 {
		return fails(http.StatusBadGateway, "tree creation failed", string(data))
	}
	var treeOut struct {
		Sha string `json:"sha"`
	}
	json.Unmarshal(data, &treeOut)

	// 5. commit
	st, data, err = s.apiJSON(ctx, "github", http.MethodPost,
		"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/git/commits",
		nil, map[string]interface{}{"message": req.Message, "tree": treeOut.Sha, "parents": []string{headSha}}, token)
	if err != nil || st/100 != 2 {
		return fails(http.StatusBadGateway, "commit creation failed", string(data))
	}
	var commitOut struct {
		Sha string `json:"sha"`
	}
	json.Unmarshal(data, &commitOut)

	// 6. ref update (force:false — a racing writer makes the whole batch fail)
	st, data, err = s.apiJSON(ctx, "github", http.MethodPatch,
		"/repos/"+url.PathEscape(req.Owner)+"/"+url.PathEscape(req.Repo)+"/git/refs/heads/"+url.PathEscape(req.Branch),
		nil, map[string]interface{}{"sha": commitOut.Sha, "force": false}, token)
	if err != nil {
		return fails(http.StatusBadGateway, "ref update transport error (commit "+commitOut.Sha[:min(len(commitOut.Sha), 10)]+" exists but branch not moved)", err.Error())
	}
	if st == http.StatusConflict || st == http.StatusUnprocessableEntity {
		return http.StatusConflict, map[string]interface{}{
			"error":           "branch moved during batch: another writer advanced the ref; nothing was merged (atomic, never overwrite)",
			"upstream_status": st,
			"reason":          string(data),
			"commit_created":  commitOut.Sha,
			"request_id":      rid,
			"hint":            "re-run the batch on the current branch head",
		}
	}
	if st/100 != 2 {
		return fails(st, "ref update failed", string(data))
	}

	return http.StatusOK, map[string]interface{}{
		"atomic": true, "commit": commitOut.Sha, "parent": headSha,
		"files": entries, "count": len(entries),
	}
}

func (s *server) batchCommitGitee(ctx context.Context, rid string, req batchCommitRequest, token string) (int, map[string]interface{}) {

	// Prefetch current shas (cache-backed) so creates/updates take the right
	// branch; a per-file expected sha overrides.
	shas := make([]string, len(req.Files))
	preErrs := make([]string, len(req.Files))
	sem := make(chan struct{}, s.cfg.BatchCnc)
	var wg sync.WaitGroup
	for i, f := range req.Files {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, path string) {
			defer wg.Done()
			defer func() { <-sem }()
			sha, err := s.lookupSHA(ctx, "gitee", req.Owner, req.Repo, path, req.Branch, token, req.ExpectedShas[path])
			if err != nil {
				preErrs[i] = err.Error()
			}
			shas[i] = sha
		}(i, f.Path)
	}
	wg.Wait()

	committed := []map[string]interface{}{}
	failed := []map[string]interface{}{}
	for i, f := range req.Files {
		if preErrs[i] != "" {
			failed = append(failed, map[string]interface{}{"path": f.Path, "stage": "prefetch", "error": preErrs[i]})
			continue
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(f.Content))
		payload := map[string]interface{}{
			"access_token": token, "message": req.Message, "content": encoded, "branch": req.Branch,
		}
		method := http.MethodPost // create (gitee: path in URL)
		if shas[i] != "" {
			method = http.MethodPut
			payload["sha"] = shas[i]
		}
		apiPath := fmt.Sprintf("/repos/%s/%s/contents/%s",
			url.PathEscape(req.Owner), url.PathEscape(req.Repo), escapeAPIPath(f.Path))
		st, data, err := s.apiJSON(ctx, "gitee", method, apiPath, nil, payload, token)
		if err != nil {
			failed = append(failed, map[string]interface{}{"path": f.Path, "stage": "write", "error": err.Error()})
			s.cfg.SHA.invalidate(shaKey("gitee", req.Owner, req.Repo, req.Branch, f.Path))
			continue
		}
		if st/100 != 2 {
			failed = append(failed, map[string]interface{}{"path": f.Path, "stage": "write", "status": st, "error": string(data)})
			s.cfg.SHA.invalidate(shaKey("gitee", req.Owner, req.Repo, req.Branch, f.Path))
			continue
		}
		var out struct {
			Content struct {
				SHA string `json:"sha"`
			} `json:"content"`
		}
		json.Unmarshal(data, &out)
		if out.Content.SHA != "" {
			s.cfg.SHA.put(shaKey("gitee", req.Owner, req.Repo, req.Branch, f.Path), out.Content.SHA)
		}
		committed = append(committed, map[string]interface{}{"path": f.Path, "sha": out.Content.SHA, "status": st})
	}

	status := http.StatusOK
	if len(failed) > 0 && len(committed) == 0 {
		status = http.StatusBadGateway
	}
	return status, map[string]interface{}{
		"atomic": false, "committed": committed, "failed": failed,
		"count": len(req.Files), "committed_count": len(committed), "failed_count": len(failed),
	}
}

// batchCommitRequest is the shared payload shape for /batch-commit.
type batchCommitRequest struct {
	Platform string `json:"platform"`
	Owner    string `json:"owner"`
	Repo     string `json:"repo"`
	Branch   string `json:"branch"`
	Message  string `json:"message"`
	Files    []struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	} `json:"files"`
	ExpectedShas map[string]string `json:"expected_shas"`
}
