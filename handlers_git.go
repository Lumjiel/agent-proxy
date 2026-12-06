package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// gitRoute matches the three endpoints of git's smart-HTTP protocol:
//
//	GET  /git/{platform}/{owner}/{repo}.git/info/refs?service=git-upload-pack|git-receive-pack
//	POST /git/{platform}/{owner}/{repo}.git/git-upload-pack   (clone / fetch / pull)
//	POST /git/{platform}/{owner}/{repo}.git/git-receive-pack  (push)
var gitRoute = regexp.MustCompile(`^/git/(github|gitee)/([^/]+)/([^/]+?)(?:\.git)?/(info/refs|git-upload-pack|git-receive-pack)$`)

// handleGit makes this server a git remote. The agent uses plain git; the
// proxy token travels as the HTTP password and the real platform credential is
// injected here. Nothing is parsed or rewritten: packfiles are streamed byte
// for byte, so clone, pull, branches and push behave exactly as they would
// against the platform itself.
//
//	https://<token>@<server>/git/github/<owner>/<repo>.git
//	https://<token>@<server>/git/gitee/<owner>/<repo>.git
//
// This is the whole point of the service (issue: agents must never hold the
// platform token), so there is deliberately no operation filter: an rw token
// may push anything the platform accepts, force-push and branch deletion
// included. Limits belong to the platform (branch protection, token scope).
func (s *server) handleGit(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	m := gitRoute.FindStringSubmatch(r.URL.Path)
	if m == nil {
		writeErrID(w, rid, http.StatusNotFound,
			"usage: git clone https://<token>@<server>/git/{github|gitee}/{owner>/<repo>.git")
		return
	}
	platform, owner, repo, tail := m[1], m[2], m[3], m[4]
	logPath := "/git/" + platform + "/" + owner + "/" + repo + ".git/" + tail
	want := http.MethodPost
	if tail == "info/refs" {
		want = http.MethodGet
	}
	if r.Method != want {
		w.Header().Set("Allow", want)
		writeErrID(w, rid, http.StatusMethodNotAllowed, tail+" expects "+want)
		return
	}
	// A token in the query string would end up in the agent's .git/config and
	// in proxy access logs. git can always send it as a credential instead.
	if r.URL.Query().Get("token") != "" {
		s.cfg.audit(rid, "-", platform, r.Method, logPath, http.StatusBadRequest, "token-in-query")
		writeErrID(w, rid, http.StatusBadRequest,
			"do not put the token in the query string for git; use https://<token>@<server>/git/...")
		return
	}
	fp, scope, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, platform, r.Method, logPath, http.StatusUnauthorized, "auth-denied")
		// git only sends credentials after a 401 that advertises Basic.
		w.Header().Set("WWW-Authenticate", `Basic realm="agent-proxy"`)
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized: the proxy token is the git password")
		return
	}
	// A push is the two receive-pack exchanges. ro tokens may clone and fetch.
	push := tail == "git-receive-pack" ||
		(tail == "info/refs" && r.URL.Query().Get("service") == "git-receive-pack")
	if push && scope != scopeRW {
		s.cfg.audit(rid, fp, platform, r.Method, logPath, http.StatusForbidden, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: push needs an rw token")
		return
	}

	// A push that reaches the platform may change files whose blob shas the
	// write path has cached. Drop the repo's entries when the platform
	// answers 2xx and before this server tells the client, so a write that
	// follows immediately never starts from a stale sha. 2xx does not mean
	// the push was taken (pushReport reads the real verdict); clearing too
	// much only costs one extra sha lookup.
	var hooks gitHooks
	if tail == "git-receive-pack" {
		// Read the ref updates while the request streams through; the body
		// reaches the platform untouched.
		refs := parsePushCommands(r)
		hooks.on2xx = func() { s.cfg.SHA.invalidateRepo(platform, owner, repo) }
		hooks.onPushReport = func(rep *pushReport, complete bool) {
			s.cfg.notify(pushAlert(r, fp, platform, owner, repo, refs, rep, complete))
		}
	}

	status, note, abort := s.relayGit(w, r, rid, platform, owner, repo, tail, hooks)
	s.cfg.audit(rid, fp, platform, r.Method, logPath, status, note)
	if abort {
		// The platform's reply broke half way: end the connection instead of
		// handing the client a response that merely looks complete.
		panic(http.ErrAbortHandler)
	}
}

// gitHooks lets handleGit react to a relayed exchange without relayGit
// knowing anything about caches or alerts.
type gitHooks struct {
	on2xx        func()                  // 2xx from the platform, before the client is told
	onPushReport func(*pushReport, bool) // the response went out: the report and whether it was complete
}

// relayGit forwards one smart-HTTP exchange. It returns the status that was
// sent to the client, a note for the audit log, and whether the connection
// must be cut because the platform's reply broke after the status line went
// out.
func (s *server) relayGit(w http.ResponseWriter, r *http.Request, rid, platform, owner, repo, tail string, hooks gitHooks) (status int, note string, abort bool) {
	base, auth, err := s.gitUpstream(r.Context(), platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, err.Error())
		return http.StatusBadGateway, "git-upstream-config", false
	}
	target := fmt.Sprintf("%s/%s/%s.git/%s", base, url.PathEscape(owner), url.PathEscape(repo), tail)
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, sanitizeUpstreamErr(err))
		return http.StatusBadGateway, "bad-upstream-url", false
	}
	// Keep the client's Content-Length: a sized body must stay sized (it may
	// be several hundred MB and must never be buffered here).
	out.ContentLength = r.ContentLength
	for _, h := range []string{"Content-Type", "Content-Encoding", "Accept", "Git-Protocol"} {
		if v := r.Header.Get(h); v != "" {
			out.Header.Set(h, v)
		}
	}
	if ua := r.Header.Get("User-Agent"); ua != "" {
		out.Header.Set("User-Agent", ua)
	} else {
		out.Header.Set("User-Agent", "agent-proxy/1.0")
	}
	out.Header.Set("Authorization", auth)

	resp, err := s.cfg.GitClient.Do(out)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		writeErrID(w, rid, http.StatusBadGateway, safe)
		return http.StatusBadGateway, safe, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		// The agent's token was accepted here; the platform rejected OUR
		// credential. Answering 401 would make git prompt for a password and
		// make the agent conclude its own token is bad.
		msg := fmt.Sprintf("upstream rejected the server's %s credential (operator: check %s_TOKEN)",
			platform, strings.ToUpper(platform))
		writeErrID(w, rid, http.StatusBadGateway, msg)
		s.cfg.notify(alert{
			Event: "upstream_credential",
			Text: fmt.Sprintf("%s rejected the server's credential for git access: clone and push keep failing until the token is renewed (%s_TOKEN)",
				platform, strings.ToUpper(platform)),
			Repo: owner + "/" + repo,
			key:  "upstream_credential|" + platform,
		})
		if platform == "gitee" {
			s.forgetGiteeUser()
		}
		return http.StatusBadGateway, "upstream-credential-rejected", false
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
		// Redirects go back to the client instead of being followed: the
		// client has no credential for any other host, and following a 301 on
		// a POST would turn it into a GET.
		if target := s.rewriteGitRedirect(platform, resp.Header.Get("Location")); target != "" {
			w.Header().Set("Location", target)
			w.WriteHeader(resp.StatusCode)
			return resp.StatusCode, "redirect-rewritten", false
		}
		writeErrID(w, rid, http.StatusBadGateway,
			"the platform redirected git traffic somewhere the relay cannot follow")
		return http.StatusBadGateway, "redirect-off-host", false
	}
	if resp.StatusCode/100 == 2 && hooks.on2xx != nil {
		hooks.on2xx()
	}
	for _, h := range []string{"Content-Type", "Cache-Control", "Expires", "Pragma"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	if resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(resp.StatusCode)
	body := io.Reader(resp.Body)
	var report *pushReport
	if hooks.onPushReport != nil {
		// HTTP says nothing about whether the platform took the push: that
		// verdict travels in the body and is read while it streams out.
		report = newPushReport(resp.Body)
		body = report
	}
	n, readErr, writeErr := flushCopy(w, body)
	if hooks.onPushReport != nil {
		hooks.onPushReport(report, readErr == nil && writeErr == nil)
	}
	switch {
	case writeErr != nil:
		return resp.StatusCode, fmt.Sprintf("client went away after %d bytes", n), false
	case readErr != nil:
		return http.StatusBadGateway,
			fmt.Sprintf("platform reply broke after %d bytes: %s", n, readErr), true
	}
	return resp.StatusCode, fmt.Sprintf("bytes=%d", n), false
}

// gitUpstream returns the git host and the Authorization header to present.
func (s *server) gitUpstream(ctx context.Context, platform string) (base, auth string, err error) {
	switch platform {
	case "github":
		if s.cfg.GitHubToken == "" {
			return "", "", errors.New("github token not configured")
		}
		return s.cfg.GitHubGitBase, "Basic " + basicAuth("x-access-token", s.cfg.GitHubToken), nil
	case "gitee":
		if s.cfg.GiteeToken == "" {
			return "", "", errors.New("gitee token not configured")
		}
		user, err := s.giteeGitUser(ctx)
		if err != nil {
			return "", "", err
		}
		return s.cfg.GiteeGitBase, "Basic " + basicAuth(user, s.cfg.GiteeToken), nil
	}
	return "", "", errors.New("platform must be 'github' or 'gitee'")
}

// giteeGitUser resolves the account name Gitee's git endpoint expects next to
// the token (clone as <user> + private token). GITEE_USERNAME skips the
// lookup. A success is kept for the life of the process (forgetGiteeUser
// drops it when the platform refuses the credential); a failure is held for
// GiteeUserRetry only, so a flaky API is retried soon without letting every
// concurrent request queue up behind its own slow attempt.
func (s *server) giteeGitUser(ctx context.Context) (string, error) {
	c := s.cfg
	c.giteeUserMu.Lock()
	defer c.giteeUserMu.Unlock()
	if c.GiteeUsername != "" {
		return c.GiteeUsername, nil
	}
	if c.giteeUser != "" {
		return c.giteeUser, nil
	}
	if c.giteeUserErr != nil && time.Since(c.giteeUserFailed) < c.GiteeUserRetry {
		return "", c.giteeUserErr
	}
	name, err := s.lookupGiteeUser(ctx)
	if err != nil {
		c.giteeUserErr, c.giteeUserFailed = err, time.Now()
		return "", err
	}
	c.giteeUser, c.giteeUserErr = name, nil
	return name, nil
}

// forgetGiteeUser drops the cached account name so the next request looks it
// up again.
func (s *server) forgetGiteeUser() {
	s.cfg.giteeUserMu.Lock()
	s.cfg.giteeUser = ""
	s.cfg.giteeUserMu.Unlock()
}

func (s *server) lookupGiteeUser(ctx context.Context) (string, error) {
	c := s.cfg
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(c.GiteeBase, "/")+"/user?access_token="+url.QueryEscape(c.GiteeToken), nil)
	if err != nil {
		return "", errors.New("gitee user lookup failed; set GITEE_USERNAME")
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", errors.New("gitee user lookup failed: " + sanitizeUpstreamErr(err) + "; set GITEE_USERNAME")
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("gitee user lookup failed (%d); set GITEE_USERNAME", resp.StatusCode)
	}
	var u struct{ Login, Username string }
	if json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&u) != nil {
		return "", errors.New("gitee user lookup returned invalid JSON; set GITEE_USERNAME")
	}
	name := u.Username
	if name == "" {
		name = u.Login
	}
	if name == "" {
		return "", errors.New("gitee user lookup returned no account name; set GITEE_USERNAME")
	}
	return name, nil
}

// gitBase is the git host a platform's smart-HTTP endpoints live on.
func (s *server) gitBase(platform string) string {
	if platform == "gitee" {
		return s.cfg.GiteeGitBase
	}
	return s.cfg.GitHubGitBase
}

var gitRedirectPath = regexp.MustCompile(`^/([^/]+)/([^/]+?)(?:\.git)?/(info/refs|git-upload-pack|git-receive-pack)$`)

// rewriteGitRedirect maps a platform redirect back through the relay so the
// client stays behind it, and returns "" when the redirect leaves the
// platform's own git host (the client has no credential anywhere else).
func (s *server) rewriteGitRedirect(platform, location string) string {
	if location == "" {
		return ""
	}
	base, err := url.Parse(s.gitBase(platform))
	if err != nil {
		return ""
	}
	u, err := url.Parse(location)
	if err != nil {
		return ""
	}
	u = base.ResolveReference(u)
	if !strings.EqualFold(u.Host, base.Host) {
		return ""
	}
	m := gitRedirectPath.FindStringSubmatch(u.Path)
	if m == nil {
		return ""
	}
	target := "/git/" + platform + "/" + url.PathEscape(m[1]) + "/" + url.PathEscape(m[2]) + ".git/" + m[3]
	if u.RawQuery != "" {
		target += "?" + u.RawQuery
	}
	return target
}

func basicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// flushCopy streams and flushes after every read, so progress packets and
// side-band data reach the git client as they arrive. readErr is what ended
// the upstream body before its end (nil for a clean end); writeErr is set
// when the client stopped reading.
func flushCopy(w http.ResponseWriter, r io.Reader) (n int64, readErr, writeErr error) {
	buf := make([]byte, 32*1024)
	fl, _ := w.(http.Flusher)
	for {
		k, err := r.Read(buf)
		if k > 0 {
			if _, werr := w.Write(buf[:k]); werr != nil {
				return n + int64(k), nil, werr
			}
			n += int64(k)
			if fl != nil {
				fl.Flush()
			}
		}
		if err != nil {
			if err == io.EOF {
				return n, nil, nil
			}
			return n, err, nil
		}
	}
}
