// compat.go — the bridge between layer 1 (ported from the previous binary)
// and the new identity/audit interfaces. The old code speaks in token scopes,
// token fingerprints and cfg.audit; the new system speaks in identity and
// structured audit lines. This file translates, so the ported handlers need
// no edits beyond the mechanical ones.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
)

// Legacy scope names used by the ported layer-1 handlers. capability is a
// string type, so the old comparisons compile unchanged.
const (
	scopeRO  = capRO
	scopeRW  = capRW
	scopeOPS = capOPS
)

// tokenScope is the old name of capability, kept so ported signatures read
// naturally.
type tokenScope = capability

// authenticateHash resolves the caller the old way: fingerprint, hash,
// capability. It goes through the unified resolver, so root and session
// tickets resolve to the same identity model.
func (s *server) authenticateHash(r *http.Request) (fp, hash string, scope capability, ok bool) {
	res := s.resolveToken(r)
	if !res.ok {
		return "", res.hash, "", false
	}
	return fingerprint(res.hash), res.hash, res.id.Cap, true
}

// authenticateDetailed resolves the caller and also returns the ticket kind
// and identity, for handlers that need more than the legacy four values.
func (s *server) authenticateDetailed(r *http.Request) (id identity, fp, hash string, scope capability, kind string, ok bool) {
	res := s.resolveToken(r)
	if !res.ok {
		return identity{}, fingerprint(res.hash), res.hash, "", res.kind, false
	}
	return res.id, fingerprint(res.hash), res.hash, res.id.Cap, res.kind, true
}

// authenticate resolves the caller without identity context injection, for
// handlers that run outside requireIdentity (the git channel handles its own
// 401 challenge and cannot go through the wrapper).
func (s *server) authCompat(r *http.Request) (fp, hash string, scope capability, ok bool) {
	return s.authenticateHash(r)
}

// sourceIdentity is what the ported proxy-stamping code expects back from
// sourceForRequest. The new system has no device field: the line is app only.
type sourceIdentity struct {
	App     string
	Device  string
	Session string // always empty: sessions were dropped (operator decision)
}

// sessionInfo is the ghost of the dropped session mechanism: the ported
// handlers read it from the request context, so it answers "none" forever.
type sessionInfo struct {
	App   string
	Short string
	State string
}

func (si sessionInfo) ok() bool { return false }

func (si sessionInfo) sessionOrEmpty() string { return "" }

// sessionFrom always reports none: sessions were dropped from the new system
// (operator decision, 2026-12-08). The ported handlers still call it; the
// value must never reach a source line or trailer, and it never will.
func sessionFrom(ctx context.Context) sessionInfo { return sessionInfo{State: "dropped"} }

// line renders the first-line attribution block for an issue body.
func (si sourceIdentity) line() string {
	return "> source: " + si.App
}

// label returns the issue label for this source: "source:<app>".
func (si sourceIdentity) label() string { return "source:" + si.App }

// sourceForRequest resolves the APP behind a token hash (ported handlers).
// Root tickets hit the registry; session tickets hit the memory session table,
// so attribution works for both kinds.
func (s *server) sourceForRequest(hash string) (sourceIdentity, bool) {
	if hash == "" || hash == "-" {
		return sourceIdentity{}, false
	}
	if id, ok := s.reg.lookup(strings.ToLower(hash)); ok {
		return sourceIdentity{App: id.App}, true
	}
	if id, _, _, ok := s.sessions.lookup(hash); ok {
		return sourceIdentity{App: id.App}, true
	}
	return sourceIdentity{}, false
}

// registeredApps lists the source apps currently in the registry, sorted.
func (s *server) registeredApps() []string {
	return s.reg.apps()
}

// appByFingerprint resolves a fingerprint back to the APP name.
func (r *registry) appByFingerprint(fp string) string {
	id, ok := r.appByFingerprintEntry(fp)
	if !ok {
		return ""
	}
	return id.App
}

// appByFingerprintEntry resolves a fingerprint to the full identity. Root
// tickets are scanned in the registry; session tickets in the session table.
func (r *registry) appByFingerprintEntry(fp string) (identity, bool) {
	if fp == "" || fp == "-" {
		return identity{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for h, id := range r.byHash {
		if strings.HasPrefix(h, fp) {
			return id, true
		}
	}
	return identity{}, false
}

// ticketKindForFP attributes an audit line to root or session without ever
// touching the plaintext.
func (s *server) ticketKindForFP(fp string) string {
	if _, ok := s.reg.appByFingerprintEntry(fp); ok {
		return "root"
	}
	if s.sessions.hasFP(fp) {
		return "session"
	}
	return ""
}

// auditCompat adapts the ported handlers' audit calls (fingerprint +
// platform) onto the new audit line. The platform rides inside the note: the
// new format has no platform column, and losing it entirely would make
// git-vs-REST harder to tell apart when reading the log. The ticket kind and
// fp8 are recorded alongside, so a push's credential kind is auditable.
func (s *server) auditCompat(rid, fp, platform, method, path string, status int, note string) {
	if platform != "" && platform != "-" {
		if note != "" {
			note = "platform=" + platform + " " + note
		} else {
			note = "platform=" + platform
		}
	}
	app := s.reg.appByFingerprint(fp)
	s.auditAuth(rid, app, method, path, status, note, s.ticketKindForFP(fp), fp)
}

// notifyCompat forwards ported alerts to the registry-backed notifier.
func (s *server) notifyCompat(a alert) { s.cfg.notify(a) }

// writeErrScoped keeps the old error shape (error + scope + request_id) that
// ported handlers emit on capability mismatches.
func writeErrScoped(w http.ResponseWriter, rid string, status int, scope capability, msg string) {
	writeJSON(w, status, map[string]string{
		"error":      msg,
		"scope":      string(scope),
		"request_id": rid,
	})
}

// ParamMap accepts numbers/booleans as well as strings in query params;
// everything is coerced to string. Plain map[string]string would 400 on
// {"page": 1} which trips up agents constantly.
type ParamMap map[string]string

func (p *ParamMap) UnmarshalJSON(b []byte) error {
	raw := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	m := map[string]string{}
	for k, v := range raw {
		s := strings.TrimSpace(string(v))
		if strings.HasPrefix(s, "\"") {
			var str string
			if err := json.Unmarshal(v, &str); err != nil {
				return fmt.Errorf("param %q: %w", k, err)
			}
			m[k] = str
		} else {
			m[k] = s // numbers, booleans: keep literal text
		}
	}
	*p = m
	return nil
}

// sourceByFP resolves an audit fingerprint to a pointer form for alerts and
// commit attribution (ported signature).
func (s *server) sourceByFP(fp string) *sourceIdentity {
	if fp == "" || fp == "-" {
		return nil
	}
	id, ok := s.reg.appByFingerprintEntry(fp)
	if !ok {
		return nil
	}
	return &sourceIdentity{App: id.App}
}

// protectBranches parses PROTECTED_BRANCHES (ported verbatim).
func protectBranches() []string {
	v, ok := os.LookupEnv("PROTECTED_BRANCHES")
	if !ok || strings.TrimSpace(v) == "" {
		return []string{"main"}
	}
	v = strings.TrimSpace(v)
	if v == "off" || v == "-" {
		return nil
	}
	var out []string
	for _, b := range strings.Split(v, ",") {
		if b = strings.TrimSpace(b); b != "" {
			out = append(out, b)
		}
	}
	return out
}

// writeScopeErr is the ported handlers' capability-denial shape: 403 always,
// the scope named so the agent knows what to ask the operator for.
func writeScopeErr(w http.ResponseWriter, rid string, scope capability, msg string) {
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error":      msg,
		"scope":      string(scope),
		"request_id": rid,
	})
}

// gitRelayPerToken is how many git exchanges one token may have in flight.
const gitRelayPerToken = 16

func (c *config) gitRelayEnter(fp string) bool {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	if c.relayActive == nil {
		c.relayActive = map[string]int{}
	}
	if c.relayActive[fp] >= gitRelayPerToken {
		return false
	}
	c.relayActive[fp]++
	return true
}

func (c *config) gitRelayLeave(fp string) {
	c.relayMu.Lock()
	c.relayActive[fp]--
	if c.relayActive[fp] <= 0 {
		delete(c.relayActive, fp)
	}
	c.relayMu.Unlock()
}

// githubIssueCreateRe matches GitHub's issue-creation path exactly.
var githubIssueCreateRe = regexp.MustCompile(`^/repos/[^/]+/[^/]+/issues$`)

// isIssueCreatePath reports whether this REST path creates an issue (ported).
func isIssueCreatePath(platform, path string) bool {
	if platform == "github" {
		return githubIssueCreateRe.MatchString(path)
	}
	// Gitee: /repos/{owner}/issues with params.repo={repo} (post-rewrite).
	return regexp.MustCompile(`^/repos/[^/]+/issues$`).MatchString(path)
}

// stampIssueSource writes the server-resolved attribution into an
// issue-creation body (ported verbatim).
func stampIssueSource(body interface{}, src sourceIdentity) {
	m, ok := body.(map[string]interface{})
	if !ok {
		return
	}
	label := src.label()
	labels, _ := m["labels"].([]interface{})
	kept := labels[:0:0]
	for _, l := range labels {
		if s, ok := l.(string); ok && strings.HasPrefix(s, "source:") {
			continue
		}
		kept = append(kept, l)
	}
	m["labels"] = append(kept, label)
	text, _ := m["body"].(string)
	text = stripSourceLine(text)
	if strings.TrimSpace(text) == "" {
		m["body"] = src.line()
	} else {
		m["body"] = src.line() + "\n\n" + text
	}
}

// githubIssueCommentRe matches GitHub's comment-creation path exactly (a PR
// is an issue for this API, so it covers PR comments too).
var githubIssueCommentRe = regexp.MustCompile(`^/repos/[^/]+/[^/]+/issues/[0-9]+/comments$`)

// isIssueCommentCreatePath reports whether a /proxy call creates a comment.
func isIssueCommentCreatePath(platform, path string) bool {
	if platform == "github" {
		return githubIssueCommentRe.MatchString(path)
	}
	return regexp.MustCompile(`^/repos/[^/]+/issues/[^/]+/comments$`).MatchString(path)
}

// githubPRCreateRe matches GitHub's pull-request creation path.
var githubPRCreateRe = regexp.MustCompile(`^/repos/[^/]+/[^/]+/pulls$`)

// isPRCreatePath reports whether a /proxy call creates a PR. Gitee's PR shape
// was never exercised, so PR stamping stays GitHub-only.
func isPRCreatePath(platform, path string) bool {
	return platform == "github" && githubPRCreateRe.MatchString(path)
}

// stampPRSource writes the attribution line into a PR body. Labels are not
// part of GitHub's create-PR payload; the label is added by a follow-up call
// once the PR number is known.
func stampPRSource(body interface{}, src sourceIdentity) {
	m, ok := body.(map[string]interface{})
	if !ok {
		return
	}
	text, _ := m["body"].(string)
	text = stripSourceLine(text)
	if strings.TrimSpace(text) == "" {
		m["body"] = src.line()
		return
	}
	m["body"] = src.line() + "\n\n" + text
}

// stampCommentSource writes the attribution line into a comment body
// (ported; identical shape to PR stamping).
func stampCommentSource(body interface{}, src sourceIdentity) {
	m, ok := body.(map[string]interface{})
	if !ok {
		return
	}
	text, _ := m["body"].(string)
	text = stripSourceLine(text)
	if strings.TrimSpace(text) == "" {
		m["body"] = src.line()
		return
	}
	m["body"] = src.line() + "\n\n" + text
}

// wrapUpstreamError keeps the upstream status code but guarantees the body
// carries request_id + a sanitized reason (issue #6, ported verbatim).
func wrapUpstreamError(w http.ResponseWriter, rid string, upstreamStatus int, raw []byte) {
	w.Header().Set("X-Request-Id", rid)
	w.Header().Set("Content-Type", "application/json")
	var obj map[string]interface{}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &obj); err == nil && obj != nil {
		obj["upstream_status"] = upstreamStatus
		obj["request_id"] = rid
		w.WriteHeader(upstreamStatus)
		_ = json.NewEncoder(w).Encode(obj)
		return
	}
	w.WriteHeader(upstreamStatus)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error":           "upstream returned an error",
		"upstream_status": upstreamStatus,
		"reason":          string(raw),
		"request_id":      rid,
	})
}

var _ = fmt.Sprintf
var _ = strings.TrimSpace
