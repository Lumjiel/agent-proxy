package main

import (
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
//
// Owner and repo are limited to the characters the platforms allow in names,
// so nothing a client writes there reaches a log or an alert unvalidated.
var gitRoute = regexp.MustCompile(`^/git/(github|gitee)/([\w.-]+)/([\w.-]+?)(?i:\.git)?/(info/refs|git-upload-pack|git-receive-pack)$`)

// gitStall is how long a relay may go without progress. A big clone over a
// slow link is fine; a client that stops reading, or stops sending its push,
// must not hold a platform connection forever. Tests shorten it.
var gitStall = 60 * time.Second

// handleGit makes this server a git remote. The agent uses plain git; the
// proxy token travels as the HTTP password and the real platform credential is
// injected here. Nothing is parsed or rewritten: packfiles are streamed byte
// for byte, so clone, pull, branches and push behave exactly as they would
// against the platform itself.
//
//	https://<token>@<server>/git/github/<owner>/<repo>.git
//	https://<token>@<server>/git/gitee/<owner>/<repo>.git
//
// This is the whole point of the service (agents must never hold the platform
// token), so there is deliberately no operation filter: an rw token may push
// anything the platform accepts, force-push and branch deletion included.
// Limits belong to the platform (branch protection, token scope).
func (s *server) handleGit(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	m := gitRoute.FindStringSubmatch(r.URL.Path)
	if m == nil {
		writeErrID(w, rid, http.StatusNotFound,
			"usage: git clone https://<token>@<server>/git/{github|gitee}/{owner}/{repo}.git")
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
	// The query string is rebuilt from this one validated value and never
	// forwarded: a stray ?token= would otherwise reach the platform's logs.
	service := ""
	if tail == "info/refs" {
		service = r.URL.Query().Get("service")
		if service != "git-upload-pack" && service != "git-receive-pack" {
			s.auditCompat(rid, "-", platform, r.Method, logPath, http.StatusBadRequest, "bad-service")
			writeErrID(w, rid, http.StatusBadRequest, "service must be git-upload-pack or git-receive-pack")
			return
		}
	}
	// The token belongs in a credential. In the query string it would end up
	// in the agent's .git/config and in proxy access logs.
	if r.URL.Query().Has("token") {
		s.auditCompat(rid, "-", platform, r.Method, logPath, http.StatusBadRequest, "token-in-query")
		writeErrID(w, rid, http.StatusBadRequest,
			"do not put the token in the query string for git; use https://<token>@<server>/git/...")
		return
	}
	id, fp, _, scope, kind, ok := s.authenticateDetailed(r)
	if !ok {
		s.auditCompat(rid, fp, platform, r.Method, logPath, http.StatusUnauthorized, "auth-denied")
		// git only sends credentials after a 401 that advertises Basic.
		w.Header().Set("WWW-Authenticate", `Basic realm="agent-proxy"`)
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized: the proxy token is the git password")
		return
	}
	if s.gateSelfAuth(w, r, id, kind) {
		return
	}
	// A push is the two receive-pack exchanges. ro tokens may clone and fetch.
	if (tail == "git-receive-pack" || service == "git-receive-pack") && scope != scopeRW {
		s.auditCompat(rid, fp, platform, r.Method, logPath, http.StatusForbidden, "scope-denied")
		writeScopeErr(w, rid, scope, "token scope is read-only: push needs an rw token")
		return
	}
	// One token must not be able to park on every connection of the pool.
	if !s.cfg.gitRelayEnter(fp) {
		s.auditCompat(rid, fp, platform, r.Method, logPath, http.StatusTooManyRequests, "relay-limit")
		w.Header().Set("Retry-After", "1")
		writeErrID(w, rid, http.StatusTooManyRequests, "too many concurrent git requests for this token; retry shortly")
		return
	}
	defer s.cfg.gitRelayLeave(fp)

	rc := http.NewResponseController(w)
	defer rc.SetWriteDeadline(time.Time{})
	r.Body = &stallReader{rc: rc, body: r.Body}

	// A push that reaches the platform may change files whose blob shas the
	// write path has cached. Drop the repo's entries when the platform
	// answers 2xx and before this server tells the client, so a write that
	// follows immediately never starts from a stale sha. 2xx does not mean
	// the push was taken (pushReport reads the real verdict); clearing too
	// much only costs one extra sha lookup.
	var hooks gitHooks
	src := s.sourceByFP(fp)
	if tail == "git-receive-pack" {
		// Read the ref updates while the request streams through; the body
		// reaches the platform untouched.
		refs, complete := parsePushCommands(r)
		// Collaboration protocol (issue #30): a protected branch never sees a
		// direct push from an agent, whatever the platform would have said.
		if blocked := firstProtectedRef(refs, s.cfg.ProtectedBranches); blocked != "" {
			s.auditCompat(rid, fp, platform, r.Method, logPath, http.StatusForbidden, "protected-ref")
			s.notifyCompat(protectedRefAlert(r, s.cfg.TrustXFF, fp, src, platform, owner, repo, blocked, refs))
			writeErrID(w, rid, http.StatusForbidden,
				"push refused: "+blocked+" is protected at the relay; push a feature branch (agent/<app>/<issue>-<slug>) and open a pull request instead")
			return
		}
		// Fail closed only when there is something to protect: the guard is
		// a security boundary. If the command list could not be read cleanly,
		// or named no ref at all, refusing is the only safe answer — a
		// shallow-clone push used to slip through right here because a
		// "shallow <oid>" line ended parsing with zero refs. With protection
		// explicitly off there is no boundary to enforce, so parsing is
		// advisory only (alerts), never a reason to reject a push.
		if len(s.cfg.ProtectedBranches) > 0 && (!complete || len(refs) == 0) {
			s.auditCompat(rid, fp, platform, r.Method, logPath, http.StatusForbidden, "push-unverifiable")
			writeErrID(w, rid, http.StatusForbidden,
				"push refused: cannot verify which branch this push targets; refusing to protect "+strings.Join(s.cfg.ProtectedBranches, ", ")+" — use a normal (non-shallow) clone or retry")
			return
		}
		hooks.on2xx = func() { s.cfg.SHA.invalidateRepo(platform, owner, repo) }
		hooks.onPushReport = func(rep *pushReport, code int, complete bool) {
			if a, worthTelling := pushAlert(r, s.cfg.TrustXFF, fp, src, platform, owner, repo, code, refs, rep, complete); worthTelling {
				s.notifyCompat(a)
			}
			// Objective event (issue #67): only a ref the platform really took
			// is recorded, with its full name. A refused ref, an unreadable
			// report, or a broken exchange stays in the audit log alone. This
			// runs after the reply has streamed out to the client — the audit
			// log is the synchronous record, the event follows it.
			if code/100 != 2 || !complete {
				return
			}
			app := ""
			if src != nil {
				app = src.App
			}
			for _, ref := range refs {
				if verdict, _, known := rep.verdict(ref.Ref); !known || verdict != "ok" {
					continue
				}
				s.observePush(app, owner, repo, ref.Ref)
			}
		}
	}

	status, note, abort := s.relayGit(w, rc, r, rid, platform, owner, repo, tail, service, hooks)
	s.auditCompat(rid, fp, platform, r.Method, logPath, status, note)
	if abort {
		// The platform's reply broke half way: end the connection instead of
		// handing the client a response that merely looks complete.
		panic(http.ErrAbortHandler)
	}
}

// gitHooks lets handleGit react to a relayed exchange without relayGit
// knowing anything about caches or alerts.
type gitHooks struct {
	on2xx        func() // 2xx from the platform, before the client is told
	onPushReport func(rep *pushReport, httpStatus int, complete bool)
}

// relayGit forwards one smart-HTTP exchange. It returns the status that was
// sent to the client, a note for the audit log, and whether the connection
// must be cut because the platform's reply broke after the status line went
// out.
func (s *server) relayGit(w http.ResponseWriter, rc *http.ResponseController, r *http.Request, rid, platform, owner, repo, tail, service string, hooks gitHooks) (status int, note string, abort bool) {
	base, auth, err := s.gitUpstream(r.Context(), platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, err.Error())
		return http.StatusBadGateway, "git-upstream-config", false
	}
	target := fmt.Sprintf("%s/%s/%s.git/%s", base, url.PathEscape(owner), url.PathEscape(repo), tail)
	if service != "" {
		target += "?service=" + service
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, sanitizeUpstreamErr(err))
		return http.StatusBadGateway, "bad-upstream-url", false
	}
	// Keep the client's Content-Length: a sized body must stay sized (it may
	// be several hundred MB and must never be buffered here). An inflated
	// body is the exception — parsePushCommands deflated a gzip push — so it
	// goes out chunked and without the Content-Encoding header.
	_, inflated := r.Body.(inflatedBody)
	if !inflated {
		out.ContentLength = r.ContentLength
	}
	for _, h := range []string{"Content-Type", "Content-Encoding", "Accept", "Git-Protocol"} {
		if inflated && h == "Content-Encoding" {
			continue
		}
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
		s.notifyCompat(alert{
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
	n, readErr, writeErr := flushCopy(w, rc, body)
	if hooks.onPushReport != nil {
		hooks.onPushReport(report, resp.StatusCode, readErr == nil && writeErr == nil)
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

var gitRedirectPath = regexp.MustCompile(`^/([^/]+)/([^/]+?)(?i:\.git)?/(info/refs|git-upload-pack|git-receive-pack)$`)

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

// stallReader extends the connection's read deadline whenever the relay makes
// progress on the request body, so a client that stops sending mid-push
// cannot hold a platform connection forever.
type stallReader struct {
	rc   *http.ResponseController
	body io.ReadCloser
}

func (s *stallReader) Read(b []byte) (int, error) {
	_ = s.rc.SetReadDeadline(time.Now().Add(gitStall))
	return s.body.Read(b)
}

func (s *stallReader) Close() error { return s.body.Close() }

// flushCopy streams and flushes after every read, so progress packets and
// side-band data reach the git client as they arrive, and gives a client that
// stopped reading up to gitStall to catch up before the relay lets go.
// readErr is what ended the upstream body before its end (nil for a clean
// end); writeErr is set when the client stopped reading.
func flushCopy(w http.ResponseWriter, rc *http.ResponseController, r io.Reader) (n int64, readErr, writeErr error) {
	buf := make([]byte, 32*1024)
	fl, _ := w.(http.Flusher)
	for {
		k, err := r.Read(buf)
		if k > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(gitStall))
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
