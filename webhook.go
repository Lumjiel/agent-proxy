package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

func verifyHMACSignature(sig, secret string, body []byte) bool {
	if !strings.HasPrefix(sig, "sha256=") {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(sig[7:]), []byte(expected))
}

// handleHook receives platform webhook pushes. It is called by GitHub/Gitee,
// NOT by agents — auth is the webhook signature, never a proxy token.
// Configure the webhook URL as https://<host>/hooks/github (or /hooks/gitee)
// and set GITHUB_WEBHOOK_SECRET / GITEE_WEBHOOK_SECRET in the environment.
func (s *server) handleHook(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	platform := strings.TrimPrefix(r.URL.Path, "/hooks/")
	if platform != "github" && platform != "gitee" {
		writeErrID(w, rid, http.StatusNotFound, "unknown platform: "+platform)
		return
	}
	secret := s.cfg.GitHubWebhookSecret
	if platform == "gitee" {
		secret = s.cfg.GiteeWebhookSecret
	}
	if secret == "" {
		writeErrID(w, rid, http.StatusServiceUnavailable, platform+" webhook secret not configured (GITHUB_WEBHOOK_SECRET / GITEE_WEBHOOK_SECRET)")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, "read body failed")
		return
	}
	verified := false
	if platform == "github" {
		verified = verifyHMACSignature(r.Header.Get("X-Hub-Signature-256"), secret, raw)
	} else {
		// Gitee sends the webhook password verbatim in X-Gitee-Token, or an
		// HMAC-SHA256 in X-Gitee-Signature (format "sha256=...").
		if r.Header.Get("X-Gitee-Token") == secret {
			verified = true
		} else {
			verified = verifyHMACSignature(r.Header.Get("X-Gitee-Signature"), secret, raw)
		}
	}
	if !verified {
		s.cfg.audit(rid, "-", platform, "POST", "/hooks/"+platform, 401, "webhook-signature-invalid")
		writeErrID(w, rid, http.StatusUnauthorized, "webhook signature invalid")
		return
	}

	var payload map[string]interface{}
	_ = json.Unmarshal(raw, &payload)
	evType := r.Header.Get("X-GitHub-Event")
	if evType == "" {
		evType = r.Header.Get("X-Gitee-Event")
	}
	if evType == "" {
		evType = "unknown"
	}
	repo := ""
	if repoObj, ok := payload["repository"].(map[string]interface{}); ok {
		if fn, ok := repoObj["full_name"].(string); ok && fn != "" {
			repo = fn
		} else if p, _ := repoObj["path"].(string); p != "" {
			if ns, _ := repoObj["namespace"].(string); ns != "" {
				repo = ns + "/" + p
			} else {
				repo = p
			}
		}
	}
	ref, _ := payload["ref"].(string)
	sha, _ := payload["after"].(string)
	if sha == "" {
		sha, _ = payload["sha"].(string)
	}
	action, _ := payload["action"].(string)

	// Issue #15: an external push means cached shas for this repo may be
	// stale — drop the whole repo prefix immediately.
	if repo != "" {
		if parts := strings.SplitN(repo, "/", 2); len(parts) == 2 {
			s.cfg.SHA.invalidatePrefix(repoKeyPrefix(platform, parts[0], parts[1]))
		}
	}

	ev := map[string]interface{}{
		"ts":       time.Now().UTC().Format(time.RFC3339),
		"platform": platform,
		"event":    evType,
		"repo":     repo,
	}
	if ref != "" {
		ev["ref"] = ref
	}
	if sha != "" {
		ev["sha"] = sha[:min(len(sha), 10)]
	}
	if action != "" {
		ev["action"] = action
	}
	if commits, ok := payload["commits"].([]interface{}); ok {
		ev["commits"] = len(commits)
	} else if n, ok := payload["total_commits_count"].(float64); ok {
		ev["commits"] = int(n)
	}

	s.cfg.EventsMu.Lock()
	ev["id"] = s.cfg.EventsNextID
	s.cfg.EventsNextID++
	s.cfg.Events = append(s.cfg.Events, ev)
	if len(s.cfg.Events) > 2000 {
		s.cfg.Events = s.cfg.Events[len(s.cfg.Events)-2000:]
	}
	b, _ := json.Marshal(ev)
	_, _ = s.cfg.EventsFile.Write(append(b, '\n'))
	s.cfg.EventsMu.Unlock()

	s.cfg.audit(rid, "-", platform, "POST", "/hooks/"+platform, 200, "event="+evType+" repo="+repo)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "event_id": ev["id"], "request_id": rid})
}
