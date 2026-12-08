package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

type commitRequest struct {
	Platform    string `json:"platform"`
	Owner       string `json:"owner"`
	Repo        string `json:"repo"`
	Path        string `json:"path"`
	Content     string `json:"content"`
	Message     string `json:"message"`
	Branch      string `json:"branch"`
	ExpectedSha string `json:"expected_sha"` // optional optimistic lock
	Issue       string `json:"issue"`        // optional "#<n>"; becomes the Issue trailer
}

func mustJSON(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

func (s *server) getFileSHA(ctx context.Context, platform, owner, repo, filePath, branch, token string) (string, int, error) {
	base, _, _ := s.endpoint(platform)
	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), escapeAPIPath(filePath))
	parsed, err := url.Parse(u)
	if err != nil {
		return "", 0, err
	}
	q := parsed.Query()
	if platform == "gitee" {
		q.Set("access_token", token)
	}
	if branch != "" {
		q.Set("ref", branch)
	}
	parsed.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	if platform == "github" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", 404, nil
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", resp.StatusCode, fmt.Errorf("get sha failed (%d): %s", resp.StatusCode, string(b))
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", resp.StatusCode, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		// Gitee quirk: missing path can come back as a directory array with
		// HTTP 200. Treat it the same as a 404 so /commit creates the file.
		return "", 404, nil
	}
	var info struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(trimmed, &info); err != nil {
		return "", resp.StatusCode, err
	}
	return info.SHA, resp.StatusCode, nil
}

// lookupSHA resolves a file's sha for write operations using the cache
// (issue #15). A cached "" means file-not-exists (create path). Use
// expectedSHA to bypass the cache entirely and let upstream arbitrate.
func (s *server) lookupSHA(ctx context.Context, platform, owner, repo, filePath, branch, token, expectedSHA string) (string, error) {
	if expectedSHA != "" {
		return expectedSHA, nil
	}
	key := shaKey(platform, owner, repo, branch, filePath)
	if sha, ok := s.cfg.SHA.get(key); ok {
		return sha, nil
	}
	sha, _, err := s.getFileSHA(ctx, platform, owner, repo, filePath, branch, token)
	if err != nil {
		return "", err
	}
	s.cfg.SHA.put(key, sha)
	return sha, nil
}

// cacheNewSHA stores the post-commit blob sha from a Contents API response so
// the next write to this file skips the GET. Best-effort: unparsable bodies
// just leave the cache empty (next write does one GET).
func (s *server) cacheNewSHA(platform, owner, repo, branch, path string, upstreamBody []byte) {
	var info struct {
		Content struct {
			SHA string `json:"sha"`
		} `json:"content"`
	}
	if json.Unmarshal(upstreamBody, &info) == nil && info.Content.SHA != "" {
		s.cfg.SHA.put(shaKey(platform, owner, repo, branch, path), info.Content.SHA)
	}
}

// doCommit runs the create/update flow and returns (httpStatus, responseBody).
// With req.ExpectedSha set it becomes an optimistic lock: if the file's
// current sha differs, it returns 409 with the current sha so the caller can
// re-read and merge instead of blindly overwriting.
func (s *server) doCommit(ctx context.Context, rid, fp string, req commitRequest) (int, []byte) {
	base, token, err := s.endpoint(req.Platform)
	if err != nil {
		return http.StatusBadRequest, mustJSON(map[string]string{"error": err.Error(), "request_id": rid})
	}

	// Attribution (issue #37): a registered token gets its trailer written by
	// the server, so the commit can be traced back even if the agent never
	// read AGENTS.md. Unregistered tokens keep the old behaviour — their
	// messages pass through untouched, which is why this cannot break callers
	// that predate the protocol.
	if src := s.sourceByFP(fp); src != nil {
		src.Session = sessionFrom(ctx).sessionOrEmpty()
		req.Message = stampCommitMessage(req.Message, identity{App: src.App}, req.Issue)
	}

	sha, err := s.lookupSHA(ctx, req.Platform, req.Owner, req.Repo, req.Path, req.Branch, token, req.ExpectedSha)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		return http.StatusBadGateway, mustJSON(map[string]string{
			"error": safe, "request_id": rid,
			"hint": "upstream unreachable while reading current sha; retry later",
		})
	}
	cacheKey := shaKey(req.Platform, req.Owner, req.Repo, req.Branch, req.Path)

	encoded := base64.StdEncoding.EncodeToString([]byte(req.Content))
	var method, target string
	payload := map[string]interface{}{}

	switch req.Platform {
	case "github":
		method = http.MethodPut
		target = fmt.Sprintf("%s/repos/%s/%s/contents/%s",
			base, url.PathEscape(req.Owner), url.PathEscape(req.Repo), escapeAPIPath(req.Path))
		payload["message"] = req.Message
		payload["content"] = encoded
		payload["branch"] = req.Branch
		if sha != "" {
			payload["sha"] = sha
		}
	case "gitee":
		payload["access_token"] = token
		payload["message"] = req.Message
		payload["content"] = encoded
		payload["branch"] = req.Branch
		if sha == "" {
			// Gitee creates files via POST .../contents/{path} (path in URL),
			// unlike GitHub's POST .../contents with path in the body.
			method = http.MethodPost
			target = fmt.Sprintf("%s/repos/%s/%s/contents/%s",
				base, url.PathEscape(req.Owner), url.PathEscape(req.Repo), escapeAPIPath(req.Path))
		} else {
			method = http.MethodPut
			target = fmt.Sprintf("%s/repos/%s/%s/contents/%s",
				base, url.PathEscape(req.Owner), url.PathEscape(req.Repo), escapeAPIPath(req.Path))
			payload["sha"] = sha
		}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return http.StatusInternalServerError, mustJSON(map[string]string{"error": err.Error(), "request_id": rid})
	}
	out, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(bodyBytes))
	if err != nil {
		return http.StatusInternalServerError, mustJSON(map[string]string{"error": err.Error(), "request_id": rid})
	}
	out.Header.Set("Content-Type", "application/json")
	out.Header.Set("User-Agent", "agent-proxy/1.0")
	if req.Platform == "github" {
		out.Header.Set("Authorization", "Bearer "+token)
		out.Header.Set("Accept", "application/vnd.github+json")
	}

	resp, err := s.cfg.HTTPClient.Do(out)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		return http.StatusBadGateway, mustJSON(map[string]string{
			"error": safe, "request_id": rid, "hint": "upstream unreachable; retry later",
		})
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxBody))
	if resp.StatusCode/100 == 2 {
		// Success: refresh the cache with the post-commit blob sha so the
		// next write to this file skips the GET (issue #15).
		s.cacheNewSHA(req.Platform, req.Owner, req.Repo, req.Branch, req.Path, data)
	} else if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusUnprocessableEntity {
		// Stale sha (or a rejected update): drop the cached entry either way.
		s.cfg.SHA.invalidate(cacheKey)
		// The bare upstream body ("sha wasn't supplied or is stale") carried
		// neither a request_id nor a next step, so an agent could not tell a
		// conflict from any other rejection, and the audit trail had nothing
		// to correlate with. Keep the upstream status (422 with "sha" in the
		// body is the platform's other shape for the same conflict) and add
		// both.
		status := resp.StatusCode
		lower := strings.ToLower(string(data))
		shaConflict := strings.Contains(lower, "sha")
		if status == http.StatusUnprocessableEntity && shaConflict {
			status = http.StatusConflict
		}
		hint := "the platform rejected the write; read the reason"
		if shaConflict {
			hint = "the file changed since you read it: re-read it (/read?sha=1), merge your change, retry with the new sha; do NOT blind-retry with the old sha"
		}
		return status, mustJSON(map[string]interface{}{
			"error":           "upstream rejected the write",
			"upstream_status": resp.StatusCode,
			"reason":          json.RawMessage(mustJSON(clip(string(data), 500))),
			"request_id":      rid,
			"hint":            hint,
		})
	}
	return resp.StatusCode, data
}

// pathLocks serializes /append calls on the same file path within this
// instance, so read-append-write races cannot drop lines.
var pathLocks sync.Map

func lockPath(p string) func() {
	v, _ := pathLocks.LoadOrStore(p, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}
