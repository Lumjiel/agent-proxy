package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// handleChanges returns commits pushed after a timestamp — cheap incremental
// sync instead of full comparisons. GitHub uses the API's since filter;
// Gitee lacks one, so we fetch the recent page and filter client-side.
func (s *server) handleChanges(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	q := r.URL.Query()
	platform := q.Get("platform")
	if platform == "" {
		platform = "github"
	}
	if platform != "github" && platform != "gitee" {
		writeErrID(w, rid, http.StatusBadRequest, "platform must be github or gitee")
		return
	}
	markPlatform(r.Context(), platform)
	owner, repo := q.Get("owner"), q.Get("repo")
	since := q.Get("since")
	branch := q.Get("branch")
	if branch == "" {
		branch = "main"
	}
	if owner == "" || repo == "" || since == "" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and since (RFC3339) are required")
		return
	}
	sinceTime, err := time.Parse(time.RFC3339, since)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "since must be RFC3339, e.g. 2026-12-05T13:00:00Z")
		return
	}
	base, token, err := s.endpoint(platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	target := fmt.Sprintf("%s/repos/%s/%s/commits", base, url.PathEscape(owner), url.PathEscape(repo))
	parsed, _ := url.Parse(target)
	pq := parsed.Query()
	pq.Set("sha", branch)
	pq.Set("per_page", "100")
	if platform == "gitee" {
		pq.Set("access_token", token)
	}
	parsed.RawQuery = pq.Encode()
	req2, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, parsed.String(), nil)
	req2.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req2.Header.Set("Authorization", "Bearer "+token)
		req2.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := s.cfg.HTTPClient.Do(req2)
	if err != nil {
		s.cfg.audit(rid, fp, platform, "GET", "/changes", 502, sanitizeUpstreamErr(err))
		writeErrID(w, rid, http.StatusBadGateway, sanitizeUpstreamErr(err))
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(rid, fp, platform, "GET", "/changes", resp.StatusCode, "")
	var commits []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message string `json:"message"`
			Author  struct {
				Name string    `json:"name"`
				Date time.Time `json:"date"`
			} `json:"author"`
		} `json:"commit"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody))
	if resp.StatusCode/100 != 2 {
		wrapUpstreamError(w, rid, resp.StatusCode, body)
		return
	}
	if err := json.Unmarshal(body, &commits); err != nil {
		writeErrID(w, rid, http.StatusBadGateway, "bad upstream response: "+err.Error())
		return
	}
	out := make([]map[string]interface{}, 0, len(commits))
	for _, c := range commits {
		if c.Commit.Author.Date.Before(sinceTime) {
			continue
		}
		msg := c.Commit.Message
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		out = append(out, map[string]interface{}{
			"sha": c.SHA[:min(len(c.SHA), 10)], "message": msg,
			"author": c.Commit.Author.Name, "date": c.Commit.Author.Date,
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"since": since, "branch": branch, "count": len(out), "commits": out,
	})
}

// handleSearch lists files matching a path substring / prefix, optionally
// grepping their contents. Cheap tree walk, no vector database.
func (s *server) handleSearch(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	qp := r.URL.Query()
	platform := qp.Get("platform")
	if platform == "" {
		platform = "github"
	}
	markPlatform(r.Context(), platform)
	owner, repo, query := qp.Get("owner"), qp.Get("repo"), qp.Get("q")
	prefix := qp.Get("path_prefix")
	branch := qp.Get("branch")
	if branch == "" {
		branch = "main"
	}
	wantContent := qp.Get("content") == "1"
	maxResults := 20
	if n, err := strconv.Atoi(qp.Get("max")); err == nil && n > 0 && n <= 200 {
		maxResults = n
	}
	if owner == "" || repo == "" || (query == "" && prefix == "") {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and q or path_prefix are required")
		return
	}
	base, token, err := s.endpoint(platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	// Issue #4: the tree request previously authenticated only on GitHub
	// (header); Gitee needs access_token in the query or it silently 401s
	// into an empty result.
	treeTarget := fmt.Sprintf("%s/repos/%s/%s/git/trees/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), url.QueryEscape(branch))
	parsedTree, perr := url.Parse(treeTarget)
	if perr != nil {
		writeErrID(w, rid, http.StatusBadRequest, "bad branch name")
		return
	}
	tq := parsedTree.Query()
	tq.Set("recursive", "1")
	if platform == "gitee" {
		tq.Set("access_token", token)
	}
	parsedTree.RawQuery = tq.Encode()
	req2, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, parsedTree.String(), nil)
	req2.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req2.Header.Set("Authorization", "Bearer "+token)
		req2.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := s.cfg.HTTPClient.Do(req2)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, sanitizeUpstreamErr(err))
		return
	}
	defer resp.Body.Close()
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			Size int    `json:"size"`
		} `json:"tree"`
		Truncated bool `json:"truncated"`
	}
	treeBody, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody))
	if resp.StatusCode/100 != 2 {
		wrapUpstreamError(w, rid, resp.StatusCode, treeBody)
		return
	}
	if err := json.Unmarshal(treeBody, &tree); err != nil {
		writeErrID(w, rid, http.StatusBadGateway, "bad upstream response: "+err.Error())
		return
	}
	s.cfg.audit(rid, fp, platform, "GET", "/search", resp.StatusCode, "")
	ql := strings.ToLower(query)
	paths := []map[string]interface{}{} // never null in JSON (issue #5)
	for _, e := range tree.Tree {
		if e.Type != "blob" {
			continue
		}
		if prefix != "" && !strings.HasPrefix(e.Path, prefix) {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(e.Path), ql) {
			continue
		}
		paths = append(paths, map[string]interface{}{"path": e.Path, "size": e.Size})
		if len(paths) >= maxResults {
			break
		}
	}
	pathMatchCount := len(paths)
	result := map[string]interface{}{
		"count": len(paths), "paths": paths, "truncated_tree": tree.Truncated,
	}
	if wantContent && query != "" {
		// If no path matched the keyword, fall back to grepping all small
		// blobs — path match and content match are independent signals.
		if len(paths) == 0 {
			for _, e := range tree.Tree {
				if e.Type == "blob" && e.Size <= 512*1024 {
					paths = append(paths, map[string]interface{}{"path": e.Path, "size": e.Size})
					if len(paths) >= maxResults {
						break
					}
				}
			}
		}
		type hit struct {
			Path  string   `json:"path"`
			Lines []string `json:"lines"`
		}
		hits := []hit{}
		fetched := 0
		for _, p := range paths {
			if fetched >= 10 {
				break
			}
			if p["size"].(int) > 512*1024 {
				continue
			}
			fetched++
			u := fmt.Sprintf("%s/repos/%s/%s/contents/%s", base,
				url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(p["path"].(string)))
			parsed, _ := url.Parse(u)
			pq := parsed.Query()
			if platform == "gitee" {
				pq.Set("access_token", token)
			}
			pq.Set("ref", branch)
			parsed.RawQuery = pq.Encode()
			cReq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, parsed.String(), nil)
			cReq.Header.Set("User-Agent", "agent-proxy/1.0")
			if platform == "github" {
				cReq.Header.Set("Authorization", "Bearer "+token)
				cReq.Header.Set("Accept", "application/vnd.github+json")
			}
			cResp, err := s.cfg.HTTPClient.Do(cReq)
			if err != nil {
				continue
			}
			var info struct {
				Content  string `json:"content"`
				Encoding string `json:"encoding"`
			}
			err = json.NewDecoder(cResp.Body).Decode(&info)
			cResp.Body.Close()
			if err != nil || info.Encoding != "base64" {
				continue
			}
			plain, derr := base64.StdEncoding.DecodeString(
				strings.NewReplacer("\n", "", "\r", "").Replace(info.Content))
			if derr != nil {
				continue
			}
			lines := []string{}
			for _, line := range strings.Split(string(plain), "\n") {
				if strings.Contains(strings.ToLower(line), ql) {
					lines = append(lines, strings.TrimSpace(line))
					if len(lines) >= 3 {
						break
					}
				}
			}
			if len(lines) > 0 {
				hits = append(hits, hit{Path: p["path"].(string), Lines: lines})
			}
		}
		// Issue #5: count must reflect the primary result set. In content mode
		// that's the content hits — a caller checking count==0 to skip would
		// otherwise miss real matches.
		result["content_hits"] = hits
		result["count"] = len(hits)
		result["path_match_count"] = pathMatchCount
	}
	writeJSON(w, http.StatusOK, result)
}

// ---------- sha cache for the write path (issue #15) ----------
