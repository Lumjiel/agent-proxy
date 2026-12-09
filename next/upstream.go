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
	"time"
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

// readRateHeaders is the whitelist of upstream headers the read path hands
// back to the caller (issue #103). A rate-limited agent that only ever sees
// "403" has to guess when to come back; the platform already told us the number
// (remaining, reset, retry-after) and the relay was throwing it away. A
// whitelist rather than "copy everything": upstream headers can carry things an
// agent has no business reading.
var readRateHeaders = []string{
	"X-RateLimit-Limit",
	"X-RateLimit-Remaining",
	"X-RateLimit-Reset",
	"X-RateLimit-Used",
	"X-RateLimit-Resource",
	"Retry-After",
}

// copyRateHeaders copies the whitelisted upstream headers onto a response.
func copyRateHeaders(dst, src http.Header) {
	if src == nil {
		return
	}
	for _, h := range readRateHeaders {
		if v := src.Get(h); v != "" {
			dst.Set(h, v)
		}
	}
}

// rateFromBody turns "rate limited" into a sentence when the headers say so,
// because a bare 403 reads like a permissions problem and sends the agent off
// to ask for a bigger token.
func rateHint(hdr http.Header) string {
	if hdr == nil {
		return ""
	}
	rem := hdr.Get("X-RateLimit-Remaining")
	if rem != "" && rem != "0" {
		return ""
	}
	retry := hdr.Get("Retry-After")
	reset := hdr.Get("X-RateLimit-Reset")
	if rem == "" && retry == "" && reset == "" {
		return ""
	}
	if retry != "" {
		return "platform rate limit reached; retry after " + retry + "s (X-RateLimit headers are on this response)"
	}
	if reset != "" {
		var unix int64
		if _, e := fmt.Sscan(reset, &unix); e == nil {
			return "platform rate limit reached; the window resets at " +
				time.Unix(unix, 0).UTC().Format(time.RFC3339) + " (X-RateLimit headers are on this response)"
		}
	}
	return "platform rate limit reached (X-RateLimit headers are on this response)"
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
	sha, size, plain, status, _, err = s.fetchFileWithHeaders(ctx, platform, owner, repo, filePath, branch, token, raw)
	return sha, size, plain, status, err
}

// fetchFileWithHeaders is fetchFile plus the upstream response headers, so the
// read path can hand the rate-limit ones back instead of swallowing them.
func (s *server) fetchFileWithHeaders(ctx context.Context, platform, owner, repo, filePath, branch, token string, raw bool) (sha string, size int, plain string, status int, hdr http.Header, err error) {
	base, _, _ := s.endpoint(platform)
	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(filePath))
	parsed, perr := url.Parse(u)
	if perr != nil {
		return "", 0, "", http.StatusBadRequest, nil, perr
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
		return "", 0, "", http.StatusBadRequest, nil, rerr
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
		return "", 0, "", http.StatusBadGateway, nil, errors.New(sanitizeUpstreamErr(derr))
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
		return "", 0, "", http.StatusBadGateway, resp.Header, errors.New(sanitizeUpstreamErr(rerr))
	}
	if int64(len(body)) > s.cfg.MaxBody {
		return "", 0, "", http.StatusRequestEntityTooLarge, resp.Header, fmt.Errorf(
			"file is larger than the proxy limit of %d MB; fetch it with git instead (git clone through /git)",
			s.cfg.MaxBody/(1024*1024))
	}
	trimmed := bytes.TrimSpace(body)
	if resp.StatusCode == http.StatusNotFound || (!isRaw && len(trimmed) > 0 && trimmed[0] == '[') {
		return "", 0, "", http.StatusNotFound, resp.Header, errors.New("file not found")
	}
	if resp.StatusCode/100 != 2 {
		return "", 0, "", resp.StatusCode, resp.Header, fmt.Errorf("read failed (%d): %.200s", resp.StatusCode, string(trimmed))
	}

	if isRaw {
		// No trimming: a trailing newline or leading indentation is part of
		// the file. No JSON envelope → no sha; the write-path cache supplies
		// one when it has seen this file.
		sha, _ = s.cfg.SHA.get(shaKey(platform, owner, repo, branch, filePath))
		return sha, len(body), string(body), http.StatusOK, resp.Header, nil
	}

	var info struct {
		SHA      string `json:"sha"`
		Size     int    `json:"size"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if json.Unmarshal(trimmed, &info) != nil {
		return "", 0, "", http.StatusBadGateway, resp.Header, errors.New("bad upstream response")
	}
	plain = info.Content
	if info.Content != "" && info.Encoding == "base64" {
		decoded, derr := base64.StdEncoding.DecodeString(
			strings.NewReplacer("\n", "", "\r", "").Replace(info.Content))
		if derr != nil {
			return info.SHA, info.Size, "", http.StatusBadGateway, resp.Header, derr
		}
		plain = string(decoded)
	}
	return info.SHA, info.Size, plain, http.StatusOK, resp.Header, nil
}
