// sources.go — token-to-source attribution for the collaboration protocol
// (issue #30). Each proxy token used by an agent app is registered in
// TOKEN_SOURCES_FILE as "<sha256-hex> <app> [device ...]". The server never
// learns an app's identity from what the agent claims: the source comes from
// which token made the call, so attribution cannot be dodged by the client.
package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// sourceAppRe is what a source label may look like: lowercase words joined by
// single hyphens, e.g. "claude-code-ios", "codex-cli-macos". It becomes the
// issue label "source:<app>" and part of the audit trail, so nothing a client
// could smuggle through is allowed.
var sourceAppRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// sourceIdentity is who is behind a token. The device part is free-form text
// the operator wrote at registration time; it is cleaned before it reaches
// any log or alert. Session is filled per request from the verified
// X-Agent-Session (issue #53) and is empty when there is none.
type sourceIdentity struct {
	App     string
	Device  string
	Session string
}

// label returns the issue label for this source: "source:<app>".
func (s sourceIdentity) label() string { return "source:" + s.App }

// line renders the first-line attribution block for an issue body:
// "> source: claude-code-ios · device: iPhone 17 Pro / iOS 26.1". A verified
// session is appended as "· session: 7f3a91bc".
func (s sourceIdentity) line() string {
	out := "> source: " + s.App
	if s.Device != "" {
		out += " · device: " + s.Device
	}
	if s.Session != "" {
		out += " · session: " + s.Session
	}
	return out
}

// loadSources reads TOKEN_SOURCES_FILE. The file is optional: an absent file
// simply means no token carries a source (the protocol is then unenforced
// except for the issue-creation gate, which refuses unregistered tokens).
// A malformed line is a hard error, matching how token_hashes.txt behaves:
// an operator who pasted a real token instead of its hash must not have it
// silently ignored.
func loadSources(path string) (map[string]sourceIdentity, error) {
	set := map[string]sourceIdentity{}
	if path == "" {
		return set, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return set, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read TOKEN_SOURCES_FILE: %w", err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("TOKEN_SOURCES_FILE line %d: want \"<sha256-hex> <app> [device]\"", i+1)
		}
		h := strings.ToLower(fields[0])
		if len(h) != 64 {
			return nil, fmt.Errorf("TOKEN_SOURCES_FILE line %d: token hash must be 64 hex characters", i+1)
		}
		app := strings.ToLower(fields[1])
		if !sourceAppRe.MatchString(app) {
			return nil, fmt.Errorf("TOKEN_SOURCES_FILE line %d: app must be lowercase words joined by single hyphens (got %q)", i+1, fields[1])
		}
		device := ""
		if len(fields) > 2 {
			device = oneLine(strings.Join(fields[2:], " "), 80)
		}
		set[h] = sourceIdentity{App: app, Device: device}
	}
	return set, nil
}

// sourcesLookup guards the two views of the sources table. Reloads swap the
// whole map under the write lock; lookups take the read lock.
type sourcesLookup struct {
	mu     sync.RWMutex
	byHash map[string]sourceIdentity
	byFP   map[string]sourceIdentity // 8-hex prefix; same precision the audit log already carries
}

func newSourcesLookup() *sourcesLookup {
	return &sourcesLookup{byHash: map[string]sourceIdentity{}, byFP: map[string]sourceIdentity{}}
}

// swap replaces both views atomically. Called from reloadTokens, which is
// itself serialised, but the lock keeps lookups race-free under -race.
func (l *sourcesLookup) swap(byHash map[string]sourceIdentity) {
	byFP := make(map[string]sourceIdentity, len(byHash))
	for h, src := range byHash {
		byFP[fingerprintFromHash(h)] = src
	}
	l.mu.Lock()
	l.byHash, l.byFP = byHash, byFP
	l.mu.Unlock()
}

// ofHash resolves a token's full sha256 to its registered source.
func (l *sourcesLookup) ofHash(hash string) (sourceIdentity, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	src, ok := l.byHash[hash]
	return src, ok
}

// ofFP resolves an audit fingerprint (8-hex prefix) to its source. The
// precision matches what the audit log already records, so this never
// reveals more than the log could.
func (l *sourcesLookup) ofFP(fp string) (sourceIdentity, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	src, ok := l.byFP[fp]
	return src, ok
}

// fingerprintFromHash is fingerprint() minus the rehash: sources.go needs the
// prefix of an already-hashed token and cannot call fingerprint(token)
// without the plaintext.
func fingerprintFromHash(hash string) string {
	if len(hash) > 8 {
		return hash[:8]
	}
	return hash
}

// sourceForRequest resolves the source identity behind an authenticated
// request. hash comes from authenticateHash; "-" (no credential) never hits
// the table.
func (c *config) sourceForRequest(hash string) (sourceIdentity, bool) {
	if hash == "" || hash == "-" {
		return sourceIdentity{}, false
	}
	return c.sources.ofHash(strings.ToLower(hash))
}

// reloadSources re-reads TOKEN_SOURCES_FILE. It runs together with
// reloadTokens on SIGHUP so one signal refreshes both tables. Lazy-init
// keeps hand-built test configs safe when they call reloadTokens directly.
func (c *config) reloadSources() error {
	if c.sources == nil {
		c.sources = newSourcesLookup()
	}
	byHash, err := loadSources(c.SourceFile)
	if err != nil {
		return err
	}
	c.sources.swap(byHash)
	return nil
}

// registeredApps lists the source apps currently in the table, for /about and
// error messages. Sorted for stable output.
func (c *config) registeredApps() []string {
	c.sources.mu.RLock()
	defer c.sources.mu.RUnlock()
	seen := map[string]bool{}
	var apps []string
	for _, src := range c.sources.byHash {
		if !seen[src.App] {
			seen[src.App] = true
			apps = append(apps, src.App)
		}
	}
	// Small table; insertion sort keeps this dependency-free.
	for i := 1; i < len(apps); i++ {
		for j := i; j > 0 && apps[j] < apps[j-1]; j-- {
			apps[j], apps[j-1] = apps[j-1], apps[j]
		}
	}
	return apps
}

// sourceByFP resolves an audit fingerprint to a pointer form for alert
// builders. Nil when the token is unregistered — attribution then simply
// stays absent instead of being guessed.
func (c *config) sourceByFP(fp string) *sourceIdentity {
	if c.sources == nil || fp == "" || fp == "-" {
		return nil
	}
	if src, ok := c.sources.ofFP(fp); ok {
		return &src
	}
	return nil
}

// sourceField returns the app name for audit/alert records, or "" when the
// fingerprint is not a registered token. Called from audit(), which runs on
// every request, so it must never allocate under contention: RLock only.
// Nil-safe: hand-built configs in tests may not have run loadConfig.
func (c *config) sourceField(fp string) string {
	if fp == "" || fp == "-" || c.sources == nil {
		return ""
	}
	src, ok := c.sources.ofFP(fp)
	if !ok {
		return ""
	}
	return src.App
}

// protectBranches parses PROTECTED_BRANCHES. Default "main"; the explicit
// values "off" or "-" disable protection entirely (an escape hatch for a
// solo operator mid-migration). Unknown entries are kept verbatim: a typo
// would silently widen what is protected, so the value that reaches /about
// is exactly what was configured.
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

// timeNow is a seam for tests that assert on reload timing.
var timeNow = time.Now

// githubIssueCreateRe matches GitHub's issue-creation path exactly. GET on
// the same path lists issues; only POST creates, and the caller checks the
// method before this regex runs.
var githubIssueCreateRe = regexp.MustCompile(`^/repos/[^/]+/[^/]+/issues$`)

// isIssueCreatePath reports whether a /proxy call creates an issue. Gitee's
// creation lives at the owner level with the repo in params (see
// rewriteGiteeIssuePath), so after the rewrite both platforms funnel through
// a shape this covers.
func isIssueCreatePath(platform, path string) bool {
	if platform == "github" {
		return githubIssueCreateRe.MatchString(path)
	}
	// Gitee: /repos/{owner}/issues with params.repo={repo} (post-rewrite).
	return regexp.MustCompile(`^/repos/[^/]+/issues$`).MatchString(path)
}

// stampIssueSource writes the server-resolved attribution into an
// issue-creation body (issue #30): the source line goes on the first line of
// the body and the source label joins the labels. Whatever the client
// claimed is overwritten — the server's identity resolution is authoritative.
// Bodies that are not JSON objects are passed through untouched; the
// upstream API will reject them with its own reason.
func stampIssueSource(body interface{}, src sourceIdentity) {
	m, ok := body.(map[string]interface{})
	if !ok {
		return
	}
	label := src.label()
	labels, _ := m["labels"].([]interface{})
	// The server's identity resolution is authoritative: any source label
	// the client wrote for itself is dropped, other labels survive.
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

// githubIssueCommentRe matches GitHub's comment-creation path exactly. A pull
// request is an issue for this API, so the same path also covers comments on
// a PR.
var githubIssueCommentRe = regexp.MustCompile(`^/repos/[^/]+/[^/]+/issues/[0-9]+/comments$`)

// isIssueCommentCreatePath reports whether a /proxy call creates a comment.
// Gitee's lives at the owner level with the repo in params (see
// rewriteGiteeIssuePath), so after the rewrite both platforms funnel through a
// shape this covers. Gitee issue numbers are alphanumeric (IL0PC0), GitHub's
// are numeric.
func isIssueCommentCreatePath(platform, path string) bool {
	if platform == "github" {
		return githubIssueCommentRe.MatchString(path)
	}
	return regexp.MustCompile(`^/repos/[^/]+/issues/[^/]+/comments$`).MatchString(path)
}

// stampCommentSource writes the server-resolved attribution into a comment
// body (issue #51). A comment is how an agent records an approval, so who
// wrote it has to be the server's answer rather than the caller's claim — the
// same rule issue bodies follow. Comments carry no labels, so nothing else is
// touched; a body that is not a JSON object passes through untouched.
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

// ---- commit trailers (issue #37) ----
//
// The protocol used to leave the trailer to the agent: AGENTS.md asked for
// "Source-App: <app>" at the end of the message, but nothing verified it, so
// `git log --format='%(trailers)'` regularly came back empty. The proxy now
// knows the identity from the token, so it writes the trailer itself and
// strips whatever the caller claimed first — the same rule issue bodies use.

// trailerLineRe matches an attribution line a client may have written.
var trailerLineRe = regexp.MustCompile(`^(Source-App|Source-Device|Source-Session|Issue):`)

// issueRefRe accepts "28" and "#28"; anything else is a caller error.
var issueRefRe = regexp.MustCompile(`^#?([0-9]+)$`)

// normalizeIssueRef turns the optional "issue" request field into the trailer
// form "#<n>". ok is false for a value that is neither a number nor "#<n>",
// so the handler can answer 400 instead of silently dropping the link.
func normalizeIssueRef(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", true
	}
	m := issueRefRe.FindStringSubmatch(v)
	if m == nil || m[1] == "0" {
		return "", false
	}
	return "#" + m[1], true
}

// stripCommitTrailers drops attribution lines at the end of a message,
// together with the blank line that separated them from the body. Only the
// trailing block is touched: a message that mentions "Issue: #5" mid-body
// keeps it.
func stripCommitTrailers(msg string) string {
	lines := strings.Split(strings.ReplaceAll(msg, "\r\n", "\n"), "\n")
	for len(lines) > 0 {
		last := strings.TrimSpace(lines[len(lines)-1])
		if last == "" || trailerLineRe.MatchString(last) {
			lines = lines[:len(lines)-1]
			continue
		}
		break
	}
	return strings.TrimRight(strings.Join(lines, "\n"), " \t\n")
}

// stampCommitMessage returns msg with the server-resolved trailer appended
// after exactly one blank line. Caller claims are removed first, so a forged
// "Source-App: evil-app" can never survive next to the real one.
func stampCommitMessage(msg string, src sourceIdentity, issue string) string {
	var b strings.Builder
	b.WriteString(stripCommitTrailers(msg))
	b.WriteString("\n\nSource-App: ")
	b.WriteString(src.App)
	b.WriteString("\n")
	if src.Device != "" {
		b.WriteString("Source-Device: ")
		b.WriteString(src.Device)
		b.WriteString("\n")
	}
	if src.Session != "" {
		b.WriteString("Source-Session: ")
		b.WriteString(src.Session)
		b.WriteString("\n")
	}
	if issue != "" {
		b.WriteString("Issue: ")
		b.WriteString(issue)
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// githubPRCreateRe matches GitHub's pull-request creation path. Gitee's PR
// shape was not exercised, so PR stamping stays GitHub-only (issue #37 §2).
var githubPRCreateRe = regexp.MustCompile(`^/repos/[^/]+/[^/]+/pulls$`)

func isPRCreatePath(platform, path string) bool {
	return platform == "github" && githubPRCreateRe.MatchString(path)
}

// stampPRSource writes the attribution line into a PR body. Labels are not
// part of GitHub's create-PR payload (a "labels" field there is ignored), so
// only the body is stamped here; the label is added by a follow-up call once
// the PR number is known.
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

// stripSourceLine removes a leading source attribution block so the server's
// stamp replaces a client-written one instead of stacking on top of it.
func stripSourceLine(s string) string {
	lines := strings.Split(s, "\n")
	i := 0
	for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
		i++
	}
	if i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "> source:") {
		i++
		if i < len(lines) && strings.TrimSpace(lines[i]) == "" {
			i++
		}
		return strings.Join(lines[i:], "\n")
	}
	return s
}
