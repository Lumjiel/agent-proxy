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

	// A push changes files whose blob shas the write path may have cached.
	// Drop the repo's entries as soon as the platform has accepted the push
	// and before this server answers the client, so a write that follows
	// immediately can never start from a stale sha.
	var onAccepted func()
	if tail == "git-receive-pack" {
		// Read the ref updates while the request streams through; the body
		// reaches the platform untouched.
		refs := parsePushCommands(r)
		repoPrefix := repoKeyPrefix(platform, owner, repo)
		onAccepted = func() {
			s.cfg.SHA.invalidatePrefix(repoPrefix)
			s.cfg.notify(pushAlert(r, fp, platform, owner, repo, refs))
		}
	}

	status, note := s.relayGit(w, r, rid, platform, owner, repo, tail, onAccepted)
	s.cfg.audit(rid, fp, platform, r.Method, logPath, status, note)
}

// relayGit forwards one smart-HTTP exchange and returns the status that was
// sent to the client plus a note for the audit log. onAccepted, when set, runs
// after the platform has answered 2xx and before the client is told.
func (s *server) relayGit(w http.ResponseWriter, r *http.Request, rid, platform, owner, repo, tail string, onAccepted func()) (int, string) {
	base, auth, err := s.gitUpstream(r.Context(), platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, err.Error())
		return http.StatusBadGateway, "git-upstream-config"
	}
	target := fmt.Sprintf("%s/%s/%s.git/%s", base, url.PathEscape(owner), url.PathEscape(repo), tail)
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, sanitizeUpstreamErr(err))
		return http.StatusBadGateway, "bad-upstream-url"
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
		return http.StatusBadGateway, safe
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
		return http.StatusBadGateway, "upstream-credential-rejected"
	}
	if resp.StatusCode/100 == 2 && onAccepted != nil {
		onAccepted()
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
	n := flushCopy(w, resp.Body)
	return resp.StatusCode, fmt.Sprintf("bytes=%d", n)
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
// lookup. Only successful lookups are cached: a failed one must be retried on
// the next request, not frozen for the lifetime of the process.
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
	c.giteeUser = name
	return name, nil
}

func basicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// flushCopy streams and flushes after every read, so progress packets and
// side-band data reach the git client as they arrive.
func flushCopy(w http.ResponseWriter, r io.Reader) int64 {
	buf := make([]byte, 32*1024)
	var n int64
	fl, _ := w.(http.Flusher)
	for {
		k, err := r.Read(buf)
		if k > 0 {
			if _, werr := w.Write(buf[:k]); werr != nil {
				return n
			}
			n += int64(k)
			if fl != nil {
				fl.Flush()
			}
		}
		if err != nil {
			return n
		}
	}
}
