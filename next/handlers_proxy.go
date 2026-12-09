package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type proxyRequest struct {
	Platform string      `json:"platform"`
	Method   string      `json:"method"`
	Path     string      `json:"path"`
	Params   ParamMap    `json:"params"`
	Body     interface{} `json:"body"`
}

// validProxyPath rejects only real path traversal: a segment that EQUALS ".."
// after percent-decoding (issue #7). Git refs like "main...main",
// "release/1.0..1.2" are legitimate and must pass.
func validProxyPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "://") {
		return false
	}
	// Decode percent-escapes so "%2e%2e" cannot smuggle ".." past us.
	if decoded, err := url.PathUnescape(p); err == nil {
		p = decoded
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// giteeIssueRe matches repo-level single-issue paths. Gitee's single-issue
// GET/PATCH/comments AND issue creation live at the OWNER level with repo as
// a query param; GitHub-style paths 404 with "project or enterprise"
// (issue #8). NOTE: Gitee issue numbers are alphanumeric (e.g. IL0PC0),
// not numeric like GitHub's.
var giteeIssueRe = regexp.MustCompile(`^/repos/([^/]+)/([^/]+)/issues(/([^/]+))?(/comments)?$`)

// rewriteGiteeIssuePath maps /repos/{o}/{r}/issues[/{n}][/comments] to the
// owner-level path Gitee actually implements, injecting params.repo={r}.
func rewriteGiteeIssuePath(p string, params ParamMap) (string, ParamMap) {
	m := giteeIssueRe.FindStringSubmatch(p)
	if m == nil {
		return p, params
	}
	np := fmt.Sprintf("/repos/%s/issues", m[1])
	if m[4] != "" {
		np += "/" + m[4]
	}
	if m[5] != "" {
		np += m[5]
	}
	if params == nil {
		params = ParamMap{}
	}
	if _, exists := params["repo"]; !exists {
		params["repo"] = m[2]
	}
	return np, params
}

func (s *server) handleProxy(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	id, fp, hash, scope, kind, ok := s.authenticateDetailed(r)
	if !ok {
		s.auditCompat(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.gateSelfAuth(w, r, id, kind) {
		return
	}
	// Layer 3 objective events (issue #67) are recorded by the server from what
	// it forwarded. The app comes from the identity the wrapper resolved, never
	// from the request.
	obsApp := ""
	if id, found := identityFrom(r.Context()); found {
		obsApp = id.App
	}

	var req proxyRequest
	if status, err := s.readJSONBody(r, &req); err != nil {
		writeErrID(w, rid, status, err.Error())
		return
	}

	base, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	if req.Platform == "gitee" {
		req.Path, req.Params = rewriteGiteeIssuePath(req.Path, req.Params)
	}
	if !validProxyPath(req.Path) {
		writeErrID(w, rid, http.StatusBadRequest, "path must start with '/' and no segment may equal '..' (git refs like main...main are fine)")
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if scope == scopeRO && method != http.MethodGet {
		s.auditCompat(rid, fp, req.Platform, method, req.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: GET only on /proxy (use an rw token for writes)")
		return
	}
	// Collaboration protocol (issue #30): issue creation is the alignment
	// step, so it must carry a server-resolved source. Unregistered tokens
	// are turned away — the operator registers "<sha256> <app> [device]" and
	// reloads; the agent cannot claim an identity, only present a token.
	if method == http.MethodPost && isIssueCreatePath(req.Platform, req.Path) {
		src, registered := s.sourceForRequest(hash)
		if !registered {
			s.auditCompat(rid, fp, req.Platform, method, req.Path, 403, "source-unregistered")
			writeErrID(w, rid, http.StatusForbidden,
				"issue creation requires a source-registered token: the operator must add a line \"<sha256-hex> <app> [device]\" to the token sources file and reload")
			return
		}
		src.Session = sessionFrom(r.Context()).sessionOrEmpty()
		stampIssueSource(req.Body, src)
	}

	// PR creation carries the same obligation as issue creation (issue #37):
	// the body's first line must be the server's attribution, not the
	// caller's claim. The label is added after the PR exists, because
	// GitHub's create-PR payload has no labels field.
	var prSrc *sourceIdentity
	if method == http.MethodPost && isPRCreatePath(req.Platform, req.Path) {
		src, registered := s.sourceForRequest(hash)
		if !registered {
			s.auditCompat(rid, fp, req.Platform, method, req.Path, 403, "source-unregistered")
			writeErrID(w, rid, http.StatusForbidden,
				"pull-request creation requires a source-registered token: the operator must add a line \"<sha256-hex> <app> [device]\" to the token sources file and reload")
			return
		}
		src.Session = sessionFrom(r.Context()).sessionOrEmpty()
		stampPRSource(req.Body, src)
		prSrc = &src
	}

	// A comment is how an agent records an approval (issue #51), so it gets
	// the same server-resolved attribution an issue body gets. Unregistered
	// tokens are not refused here: their comments simply carry no source line,
	// and the protocol gate does not count them.
	if method == http.MethodPost && isIssueCommentCreatePath(req.Platform, req.Path) {
		if src, registered := s.sourceForRequest(hash); registered {
			src.Session = sessionFrom(r.Context()).sessionOrEmpty()
			stampCommentSource(req.Body, src)
		}
	}

	u, err := url.Parse(base + req.Path)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "bad path: "+err.Error())
		return
	}
	q := u.Query()
	for k, v := range req.Params {
		q.Set(k, v)
	}
	if req.Platform == "gitee" {
		q.Set("access_token", token)
	}
	u.RawQuery = q.Encode()

	var bodyReader io.Reader
	if req.Body != nil {
		b, err := json.Marshal(req.Body)
		if err != nil {
			writeErrID(w, rid, http.StatusBadRequest, "bad body: "+err.Error())
			return
		}
		bodyReader = bytes.NewReader(b)
	}

	out, err := http.NewRequestWithContext(r.Context(), method, u.String(), bodyReader)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	out.Header.Set("User-Agent", "agent-proxy/1.0")
	if req.Platform == "github" {
		out.Header.Set("Authorization", "Bearer "+token)
		out.Header.Set("Accept", "application/vnd.github+json")
		out.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	if req.Body != nil {
		out.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.cfg.HTTPClient.Do(out)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		s.auditCompat(rid, fp, req.Platform, method, req.Path, 502, safe)
		writeErrID(w, rid, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	s.auditCompat(rid, fp, req.Platform, method, req.Path, resp.StatusCode, "")

	// What the event observer needs, captured before the body is consumed.
	obsPath := observePath(req.Platform, req.Path, req.Params)
	obsState := stateFromBody(req.Body)
	obsRef := ""
	needRef := method == http.MethodPost && issueCreateRe.MatchString(obsPath)

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	for _, h := range []string{"Link", "X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	if resp.StatusCode >= 400 {
		// Issue #6: upstream errors keep their status code but always carry
		// request_id + sanitized reason, instead of a bare passthrough.
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		wrapUpstreamError(w, rid, resp.StatusCode, raw)
		// A refused call is not an event: observeProxyCall ignores non-2xx.
		return
	}
	if prSrc != nil {
		// Buffered so the PR number is readable for the label call. PR bodies
		// are small; the cap only guards against an upstream surprise.
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		s.observeProxyCall(obsApp, req.Platform, method, obsPath, resp.StatusCode, "", obsState)
		s.labelCreatedPR(r.Context(), req.Platform, req.Path, token, rid, fp, raw, prSrc)
		return
	}
	if needRef {
		// An issue was created: the number lives in the response, so it is
		// buffered (bodies are small) to record which issue was opened.
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		obsRef = issueRefFromResponse(raw)
	} else {
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}
	s.observeProxyCall(obsApp, req.Platform, method, obsPath, resp.StatusCode, obsRef, obsState)
}

// stateFromBody reads the "state" field of a forwarded body, if it has one.
// A PATCH on an issue closes or reopens it, and only the request body says
// which.
func stateFromBody(body interface{}) string {
	m, ok := body.(map[string]interface{})
	if !ok {
		return ""
	}
	v, _ := m["state"].(string)
	return v
}

// issueRefFromResponse returns "#<number>" when a create response carries an
// issue number. GitHub's numbers are integers and Gitee's are alphanumeric
// strings, so both shapes are accepted; anything else yields "" rather than a
// guess.
func issueRefFromResponse(raw []byte) string {
	var v struct {
		Number json.RawMessage `json:"number"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	n := strings.Trim(strings.TrimSpace(string(v.Number)), `"`)
	if n == "" || n == "null" {
		return ""
	}
	return "#" + n
}

// giteeOwnerIssueRe matches the owner-level issue paths the proxy rewrites
// Gitee calls to, where the repository travels in params instead of the path.
var giteeOwnerIssueRe = regexp.MustCompile(`^/repos/([^/]+)/(issues(?:/[^/]+)?(?:/comments)?)$`)

// observePath is the repository-shaped path the event observer matches on.
// Gitee issue calls are rewritten to the owner level with the repo in params,
// so without this the events for them would never be recognised. The rewrite
// is checked first: an owner-level path also looks like a repository path
// whose repository is named "issues".
func observePath(platform, path string, params ParamMap) string {
	if platform == "gitee" && params != nil {
		if repo := strings.TrimSpace(params["repo"]); repo != "" {
			if m := giteeOwnerIssueRe.FindStringSubmatch(path); m != nil {
				return "/repos/" + m[1] + "/" + repo + "/" + m[2]
			}
		}
	}
	return path
}

// labelCreatedPR adds "source:<app>" to a PR the caller just created. The
// create-PR payload cannot carry labels, so this is a second upstream call.
// Best-effort by design: the PR already exists, and failing the caller at
// this point would suggest the create did not happen. The outcome is audited
// so a missing label is visible rather than silent.
func (s *server) labelCreatedPR(ctx context.Context, platform, path, token, rid, fp string, created []byte, src *sourceIdentity) {
	var pr struct {
		Number int `json:"number"`
	}
	if json.Unmarshal(created, &pr) != nil || pr.Number <= 0 {
		s.auditCompat(rid, fp, platform, "PR-LABEL", path, 0, "skipped: no PR number in the create response")
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 3 {
		return
	}
	base, _, err := s.endpoint(platform)
	if err != nil {
		return
	}
	target := fmt.Sprintf("%s/repos/%s/%s/issues/%d/labels",
		base, url.PathEscape(parts[1]), url.PathEscape(parts[2]), pr.Number)
	body := bytes.NewReader(mustJSON(map[string]interface{}{
		"labels": []string{src.label()},
	}))
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(lctx, http.MethodPost, target, body)
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		s.auditCompat(rid, fp, platform, "PR-LABEL", path, 502, "label call failed: "+sanitizeUpstreamErr(err))
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	s.auditCompat(rid, fp, platform, "PR-LABEL", path, resp.StatusCode, "")
}
