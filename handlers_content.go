package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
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
	base, token, err := s.endpoint(platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}

	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(filePath))
	parsed, err := url.Parse(u)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "bad path")
		return
	}
	pq := parsed.Query()
	if platform == "gitee" {
		pq.Set("access_token", token)
	}
	pq.Set("ref", branch)
	parsed.RawQuery = pq.Encode()

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, parsed.String(), nil)
	if err != nil {
		writeErrID(w, rid, http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		s.cfg.audit(rid, fp, platform, "GET", filePath, 502, safe)
		writeErrID(w, rid, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(rid, fp, platform, "GET", filePath, resp.StatusCode, "read")

	if resp.StatusCode == http.StatusNotFound {
		w.Header().Set("X-Request-Id", rid)
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": "file not found", "path": filePath, "request_id": rid,
		})
		return
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		writeErrID(w, rid, resp.StatusCode, fmt.Sprintf("read failed (%d): %s", resp.StatusCode, string(b)))
		return
	}

	// Gitee may answer a missing path with a directory-listing array (HTTP 200)
	// instead of a 404 object. Treat any array response as "file not found".
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "read upstream body failed: "+err.Error())
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		s.cfg.audit(rid, fp, platform, "GET", filePath, http.StatusNotFound, "gitee-array-missing-path")
		w.Header().Set("X-Request-Id", rid)
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": "file not found", "path": filePath, "request_id": rid,
		})
		return
	}

	var info struct {
		SHA      string `json:"sha"`
		Size     int    `json:"size"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if err := json.Unmarshal(trimmed, &info); err != nil {
		writeErrID(w, rid, http.StatusBadGateway, "bad upstream response: "+err.Error())
		return
	}

	plain := ""
	if info.Content != "" && info.Encoding == "base64" {
		clean := strings.NewReplacer("\n", "", "\r", "").Replace(info.Content)
		decoded, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			writeErrID(w, rid, http.StatusBadGateway, "content decode failed: "+err.Error())
			return
		}
		plain = string(decoded)
	} else {
		plain = info.Content
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"path":    filePath,
		"sha":     info.SHA,
		"size":    info.Size,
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
	if fsha, _, plain, status, ferr := s.fetchFile(r.Context(), req.Platform, req.Owner, req.Repo, req.Path, req.Branch, token); ferr != nil {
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
