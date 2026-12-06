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
	"strings"
	"time"
)

// gitBase is the git host a platform's smart-HTTP endpoints live on.
func (s *server) gitBase(platform string) string {
	if platform == "gitee" {
		return s.cfg.GiteeGitBase
	}
	return s.cfg.GitHubGitBase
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

func basicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}
