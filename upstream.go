package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func (s *server) endpoint(platform string) (string, string, error) {
	switch platform {
	case "github":
		if s.cfg.GitHubToken == "" {
			return "", "", errors.New("github token not configured")
		}
		return s.cfg.GitHubBase, s.cfg.GitHubToken, nil
	case "gitee":
		if s.cfg.GiteeToken == "" {
			return "", "", errors.New("gitee token not configured")
		}
		return s.cfg.GiteeBase, s.cfg.GiteeToken, nil
	default:
		return "", "", errors.New("platform must be 'github' or 'gitee'")
	}
}

func escapeAPIPath(p string) string {
	segments := strings.Split(strings.Trim(p, "/"), "/")
	for i, seg := range segments {
		segments[i] = url.PathEscape(seg)
	}
	return strings.Join(segments, "/")
}

// sanitizeUpstreamErr strips URL details from transport errors. For Gitee the
// access_token lives in the query string, so leaking err.Error() verbatim
// could hand the real credential to the agent.
func sanitizeUpstreamErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Sprintf("upstream %s failed: %v", strings.ToLower(ue.Op), ue.Err)
	}
	return "upstream request failed"
}

// fetchFile retrieves one file's plain content + metadata from the Contents
// API of either platform. Shared by /read-style flows and /batch-read.
// status is the per-item status to report (200/404/502/...); err is nil on
// success. Gitee quirk handled: missing path may come back as a 200 array.
//
// raw=true (GitHub only) requests the file via the raw media type instead of
// base64 JSON: ~33% fewer bytes on the wire. Measured 2026-12-05: the server
// uplink to GitHub is transfer-bound (~16KB/s international at peak), so
// byte reduction is the only lever. In raw mode the blob sha is NOT in the
// response — it is best-effort from the write-path cache ("" when unknown).
func (s *server) fetchFile(ctx context.Context, platform, owner, repo, filePath, branch, token string, raw bool) (sha string, size int, plain string, status int, err error) {
	base, _, _ := s.endpoint(platform)
	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(filePath))
	parsed, perr := url.Parse(u)
	if perr != nil {
		return "", 0, "", http.StatusBadRequest, perr
	}
	q := parsed.Query()
	if platform == "gitee" {
		q.Set("access_token", token)
	}
	if branch != "" {
		q.Set("ref", branch)
	}
	parsed.RawQuery = q.Encode()
	req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if rerr != nil {
		return "", 0, "", http.StatusBadRequest, rerr
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req.Header.Set("Authorization", "Bearer "+token)
		accept := "application/vnd.github+json"
		if raw {
			accept = "application/vnd.github.raw"
		}
		req.Header.Set("Accept", accept)
	}
	resp, derr := s.cfg.HTTPClient.Do(req)
	if derr != nil {
		return "", 0, "", http.StatusBadGateway, errors.New(sanitizeUpstreamErr(derr))
	}
	defer resp.Body.Close()
	// In raw mode the body IS the file, so a file that merely starts with '['
	// must not be mistaken for Gitee's "missing path answered with a
	// directory listing (an array) and HTTP 200".
	isRaw := raw && platform == "github"
	// One byte past the limit tells "exactly at the limit" apart from
	// "truncated": a silently shortened file would be handed on as truth.
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody+1))
	if rerr != nil {
		return "", 0, "", http.StatusBadGateway, errors.New(sanitizeUpstreamErr(rerr))
	}
	if int64(len(body)) > s.cfg.MaxBody {
		return "", 0, "", http.StatusRequestEntityTooLarge, fmt.Errorf(
			"file is larger than the proxy limit of %d MB; fetch it with git instead (git clone through /git)",
			s.cfg.MaxBody/(1024*1024))
	}
	trimmed := bytes.TrimSpace(body)
	if resp.StatusCode == http.StatusNotFound || (!isRaw && len(trimmed) > 0 && trimmed[0] == '[') {
		return "", 0, "", http.StatusNotFound, errors.New("file not found")
	}
	if resp.StatusCode/100 != 2 {
		return "", 0, "", resp.StatusCode, fmt.Errorf("read failed (%d): %.200s", resp.StatusCode, string(trimmed))
	}

	if isRaw {
		// No trimming: a trailing newline or leading indentation is part of
		// the file. No JSON envelope → no sha; the write-path cache supplies
		// one when it has seen this file.
		sha, _ = s.cfg.SHA.get(shaKey(platform, owner, repo, branch, filePath))
		return sha, len(body), string(body), http.StatusOK, nil
	}

	var info struct {
		SHA      string `json:"sha"`
		Size     int    `json:"size"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if json.Unmarshal(trimmed, &info) != nil {
		return "", 0, "", http.StatusBadGateway, errors.New("bad upstream response")
	}
	plain = info.Content
	if info.Content != "" && info.Encoding == "base64" {
		decoded, derr := base64.StdEncoding.DecodeString(
			strings.NewReplacer("\n", "", "\r", "").Replace(info.Content))
		if derr != nil {
			return info.SHA, info.Size, "", http.StatusBadGateway, derr
		}
		plain = string(decoded)
	}
	return info.SHA, info.Size, plain, http.StatusOK, nil
}

// apiJSON is the shared upstream JSON call for composite endpoints
// (/batch-commit's multi-step flows): auth header/query handled per platform.
func (s *server) apiJSON(ctx context.Context, platform, method, apiPath string, q url.Values, payload interface{}, token string) (int, []byte, error) {
	base, _, _ := s.endpoint(platform)
	parsed, err := url.Parse(base + apiPath)
	if err != nil {
		return 0, nil, err
	}
	if q == nil {
		q = url.Values{}
	}
	if platform == "gitee" {
		q.Set("access_token", token)
	}
	parsed.RawQuery = q.Encode()
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, parsed.String(), bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if platform == "github" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, errors.New(sanitizeUpstreamErr(err))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody))
	return resp.StatusCode, data, nil
}
