package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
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
	fp, hash, scope, ok := s.authenticateHash(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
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
		s.cfg.audit(rid, fp, req.Platform, method, req.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: GET only on /proxy (use an rw token for writes)")
		return
	}
	// Collaboration protocol (issue #30): issue creation is the alignment
	// step, so it must carry a server-resolved source. Unregistered tokens
	// are turned away — the operator registers "<sha256> <app> [device]" and
	// reloads; the agent cannot claim an identity, only present a token.
	if method == http.MethodPost && isIssueCreatePath(req.Platform, req.Path) {
		src, registered := s.cfg.sourceForRequest(hash)
		if !registered {
			s.cfg.audit(rid, fp, req.Platform, method, req.Path, 403, "source-unregistered")
			writeErrID(w, rid, http.StatusForbidden,
				"issue creation requires a source-registered token: the operator must add a line \"<sha256-hex> <app> [device]\" to the token sources file and reload")
			return
		}
		stampIssueSource(req.Body, src)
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
		s.cfg.audit(rid, fp, req.Platform, method, req.Path, 502, safe)
		writeErrID(w, rid, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	s.cfg.audit(rid, fp, req.Platform, method, req.Path, resp.StatusCode, "")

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
		return
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
