package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// defaultPlatform is the one platform the read endpoints fall back to when the
// caller omits `platform`. It used to differ per endpoint — /read and /commit
// said gitee, /batch-read said github — so the same call with the same missing
// field landed on different services depending on which door you walked
// through, and a wrong guess answered a bare "file not found" that named
// neither the platform nor the way out (issue #99).
//
// Reads may guess: a wrong guess costs one 404, and the answer now says which
// platform it tried. Writes may not: the same repository name can exist on
// both platforms, so guessing there writes to the wrong service. /commit and
// /append therefore refuse an empty platform outright.
const defaultPlatform = "github"

// otherPlatform names the one that was not used, for the hint on an error.
func otherPlatform(platform string) string {
	if platform == "github" {
		return "gitee"
	}
	return "github"
}

// handleRead fetches a single file from GitHub/Gitee and returns its content
// as plain text. LLMs are unreliable at decoding base64, so the proxy decodes
// the Contents API payload server-side. All parameters are query-string based
// so that clients limited to simple GET requests can use it.
//
//	GET /read?token=..&platform=gitee&owner=o&repo=r&path=p&branch=main
func (s *server) handleRead(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	id, fp, _, _, kind, ok := s.authenticateDetailed(r)
	if !ok {
		s.auditCompat(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.gateSelfAuth(w, r, id, kind) {
		return
	}
	q := r.URL.Query()
	platform := q.Get("platform")
	defaultedPlatform := platform == ""
	if platform == "" {
		platform = defaultPlatform
	}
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
		msg := err.Error()
		if defaultedPlatform {
			msg += fmt.Sprintf(" (platform defaults to %s — pass platform=%s for the other service)",
				platform, otherPlatform(platform))
		}
		writeErrID(w, rid, http.StatusBadRequest, msg)
		return
	}

	// Default raw on GitHub: the uplink is transfer-bound and base64 JSON
	// inflates every read ~33%. But raw has no JSON envelope → no real sha,
	// which breaks expected_sha optimistic locking (issue #25). ?sha=1 opts
	// into JSON mode for callers that need the lock credential, at the cost
	// of the extra bytes. Gitee has no raw media type, always JSON.
	wantSHA := strings.EqualFold(strings.TrimSpace(q.Get("sha")), "1")
	useRaw := !wantSHA
	sha, size, plain, status, upHdr, ferr := s.fetchFileWithHeaders(r.Context(), platform, owner, repo, filePath, branch, token, useRaw)
	// The platform's rate-limit headers are the answer to "when may I come
	// back"; dropping them left the caller with a bare 403 (issue #103).
	copyRateHeaders(w.Header(), upHdr)
	s.auditCompat(rid, fp, platform, "GET", filePath, status, "read")
	if ferr != nil {
		if status == http.StatusNotFound {
			w.Header().Set("X-Request-Id", rid)
			body := map[string]string{
				"error": "file not found", "path": filePath, "platform": platform,
				"request_id": rid,
			}
			if defaultedPlatform {
				body["hint"] = fmt.Sprintf("looked on %s because platform was omitted; pass platform=%s if this repository lives there",
					platform, otherPlatform(platform))
			}
			writeJSON(w, http.StatusNotFound, body)
			return
		}
		msg := ferr.Error()
		if hint := rateHint(upHdr); hint != "" && (status == http.StatusForbidden || status == http.StatusTooManyRequests) {
			msg = hint + " (" + msg + ")"
		}
		writeErrID(w, rid, status, msg)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"path":     filePath,
		"platform": platform,
		"sha":      sha,
		"size":     size,
		"branch":   branch,
		"content":  plain,
	})
}

func (s *server) handleCommit(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	id, fp, _, scope, kind, ok := s.authenticateDetailed(r)
	if !ok {
		s.auditCompat(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.gateSelfAuth(w, r, id, kind) {
		return
	}

	// content must be present, but it may be empty: refusing "" made it
	// impossible to create an empty file or to truncate one, and the message
	// ("content ... required") did not say that. The platform still has the
	// last word on what it accepts.
	var wire struct {
		commitRequest
		Content json.RawMessage `json:"content"`
	}
	if status, err := s.readJSONBody(r, &wire); err != nil {
		writeErrID(w, rid, status, err.Error())
		return
	}
	req := wire.commitRequest
	if len(wire.Content) == 0 || string(wire.Content) == "null" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo, path and content are required")
		return
	}
	if err := json.Unmarshal(wire.Content, &req.Content); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "content must be a string")
		return
	}
	if req.Platform == "" {
		writeErrID(w, rid, http.StatusBadRequest,
			"platform is required (github or gitee): a write is never guessed onto a platform, "+
				"because the same repository name can exist on both")
		return
	}
	if req.Branch == "" {
		req.Branch = "main"
	}
	if req.Owner == "" || req.Repo == "" || req.Path == "" {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo, path and content are required")
		return
	}
	if req.Message == "" {
		req.Message = "commit via agent-proxy"
	}
	issue, ok := normalizeIssueRef(req.Issue)
	if !ok {
		writeErrID(w, rid, http.StatusBadRequest, `issue must be a number or "#<number>" (e.g. 37 or #37)`)
		return
	}
	req.Issue = issue
	if scope != scopeRW {
		s.auditCompat(rid, fp, req.Platform, "POST", req.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: /commit needs an rw token")
		return
	}

	status, body := s.doCommit(r.Context(), rid, fp, req)
	s.auditCompat(rid, fp, req.Platform, "COMMIT", req.Path, status, "")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Request-Id", rid)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *server) handleAppend(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	id, fp, _, scope, kind, ok := s.authenticateDetailed(r)
	if !ok {
		s.auditCompat(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.gateSelfAuth(w, r, id, kind) {
		return
	}
	if scope != scopeRW {
		s.auditCompat(rid, fp, "-", "POST", r.URL.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: /append needs an rw token")
		return
	}

	var req struct {
		commitRequest
		Text string `json:"text"`
	}
	if status, err := s.readJSONBody(r, &req); err != nil {
		writeErrID(w, rid, status, err.Error())
		return
	}
	if req.Platform == "" {
		writeErrID(w, rid, http.StatusBadRequest,
			"platform is required (github or gitee): a write is never guessed onto a platform")
		return
	}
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
	issue, ok := normalizeIssueRef(req.Issue)
	if !ok {
		writeErrID(w, rid, http.StatusBadRequest, `issue must be a number or "#<number>" (e.g. 37 or #37)`)
		return
	}
	req.Issue = issue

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
			// The fetch status is the honest answer (403, 413, 502...), not
			// a blanket "bad gateway".
			writeErrID(w, rid, status, ferr.Error())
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
		ExpectedSha: sha, Issue: req.Issue,
	}
	code, body := s.doCommit(r.Context(), rid, fp, req2)
	s.auditCompat(rid, fp, req.Platform, "APPEND", req.Path, code, "")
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
	w.Header().Set("X-Request-Id", rid)
	w.WriteHeader(code)
	_, _ = w.Write(body)
}
