package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// handleRead fetches a single file from GitHub/Gitee and returns its content
// as plain text. LLMs are unreliable at decoding base64, so the proxy decodes
// the Contents API payload server-side. All parameters are query-string based
// so that clients limited to simple GET requests can use it.
//
//	GET /read?token=..&platform=gitee&owner=o&repo=r&path=p&branch=main
func (s *server) handleRead(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	q := r.URL.Query()
	platform := q.Get("platform")
	if platform == "" {
		platform = "gitee"
	}
	markPlatform(r.Context(), platform)
	owner := q.Get("owner")
	repo := q.Get("repo")
	filePath := q.Get("path")
	branch := q.Get("branch")
	if branch == "" {
		branch = "main"
	}
	if owner == "" || repo == "" || filePath == "" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and path are required")
		return
	}
	_, token, err := s.endpoint(platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}

	// Default raw on GitHub: the uplink is transfer-bound and base64 JSON
	// inflates every read ~33%. But raw has no JSON envelope → no real sha,
	// which breaks expected_sha optimistic locking (issue #25). ?sha=1 opts
	// into JSON mode for callers that need the lock credential, at the cost
	// of the extra bytes. Gitee has no raw media type, always JSON.
	wantSHA := strings.EqualFold(strings.TrimSpace(q.Get("sha")), "1")
	useRaw := !wantSHA
	sha, size, plain, status, ferr := s.fetchFile(r.Context(), platform, owner, repo, filePath, branch, token, useRaw)
	s.cfg.audit(rid, fp, platform, "GET", filePath, status, "read")
	if ferr != nil {
		if status == http.StatusNotFound {
			w.Header().Set("X-Request-Id", rid)
			writeJSON(w, http.StatusNotFound, map[string]string{
				"error": "file not found", "path": filePath, "request_id": rid,
			})
			return
		}
		writeErrID(w, rid, status, ferr.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"path":    filePath,
		"sha":     sha,
		"size":    size,
		"branch":  branch,
		"content": plain,
	})
}

func (s *server) handleCommit(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, scope, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req commitRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody))
	if err := dec.Decode(&req); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "gitee"
	}
	if req.Branch == "" {
		req.Branch = "main"
	}
	if req.Owner == "" || req.Repo == "" || req.Path == "" || req.Content == "" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo, path and content are required")
		return
	}
	if req.Message == "" {
		req.Message = "commit via agent-proxy"
	}
	if scope != scopeRW {
		s.cfg.audit(rid, fp, req.Platform, "POST", req.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: /commit needs an rw token")
		return
	}

	markPlatform(r.Context(), req.Platform)
	status, body := s.doCommit(r.Context(), rid, fp, req)
	s.cfg.audit(rid, fp, req.Platform, "COMMIT", req.Path, status, "")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *server) handleAppend(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, scope, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if scope != scopeRW {
		s.cfg.audit(rid, fp, "-", "POST", r.URL.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: /append needs an rw token")
		return
	}

	var req struct {
		commitRequest
		Text string `json:"text"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxBody)).Decode(&req); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "github"
	}
	markPlatform(r.Context(), req.Platform)
	if req.Branch == "" {
		req.Branch = "main"
	}
	if req.Owner == "" || req.Repo == "" || req.Path == "" || req.Text == "" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo, path and text are required")
		return
	}
	if req.Message == "" {
		req.Message = "append via agent-proxy"
	}

	_, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}

	unlock := lockPath(fmt.Sprintf("%s|%s|%s|%s|%s", req.Platform, req.Owner, req.Repo, req.Branch, req.Path))
	defer unlock()

	// Read current content in ONE upstream call (fetchFile returns sha +
	// decoded content; the old flow paid two GETs). Missing file = empty
	// string, then the commit inside doCommit creates it.
	content := ""
	sha := ""
	if fsha, _, plain, status, ferr := s.fetchFile(r.Context(), req.Platform, req.Owner, req.Repo, req.Path, req.Branch, token, false); ferr != nil {
		if status != http.StatusNotFound {
			writeErrID(w, rid, http.StatusBadGateway, ferr.Error())
			return
		}
	} else {
		content, sha = plain, fsha
		s.cfg.SHA.put(shaKey(req.Platform, req.Owner, req.Repo, req.Branch, req.Path), sha)
	}

	newContent := content
	if content != "" && !strings.HasSuffix(content, "\n") {
		// Ensure the previous last line is terminated so two appends can
		// never glue into one line (issue #10).
		newContent += "\n"
	}
	newContent += req.Text

	req2 := commitRequest{
		Platform: req.Platform, Owner: req.Owner, Repo: req.Repo,
		Path: req.Path, Content: newContent, Message: req.Message, Branch: req.Branch,
		ExpectedSha: sha,
	}
	code, body := s.doCommit(r.Context(), rid, fp, req2)
	s.cfg.audit(rid, fp, req.Platform, "APPEND", req.Path, code, "")
	if code/100 == 2 {
		// Structured response (issue #10): the caller gets the write position
		// so it can do safe read-then-append reasoning without refetching.
		var upstream interface{}
		_ = json.Unmarshal(body, &upstream)
		lineStart := 1
		if t := strings.TrimRight(content, "\n"); t != "" {
			lineStart = strings.Count(t, "\n") + 2
		}
		totalLines := strings.Count(strings.TrimRight(newContent, "\n"), "\n") + 1
		appendedLines := strings.Count(strings.TrimRight(req.Text, "\n"), "\n") + 1
		writeJSON(w, code, map[string]interface{}{
			"path":           req.Path,
			"appended_lines": appendedLines,
			"line_start":     lineStart,
			"total_lines":    totalLines,
			"commit":         upstream,
			"request_id":     rid,
		})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}
