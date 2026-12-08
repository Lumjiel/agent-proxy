// stamp.go — the server writes attribution; the caller cannot.
//
// Every issue, PR and comment body gets a first line "> source: <app>", and
// every commit message gets Source-App / Issue trailers. Both come from the
// identity the token resolved to, and whatever the client wrote is stripped
// first, so a forged claim can never sit next to the real one (issue #59).
package main

import (
	"regexp"
	"strings"
)

// line renders the attribution block for a body: "> source: personal-agent".
// There is no device and no session to add — the APP is the identity.
func (i identity) line() string { return "> source: " + i.App }

// stripSourceLine removes a leading attribution block so the server's stamp
// replaces a client-written one instead of stacking on top of it.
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

// stampBody writes the attribution line into a request body's "body" field.
// A body that is not a JSON object, or has no string body, passes through
// untouched: the proxy must not mangle a payload it does not understand.
func stampBody(body interface{}, id identity) {
	m, ok := body.(map[string]interface{})
	if !ok {
		return
	}
	text, ok := m["body"].(string)
	if !ok {
		return
	}
	text = stripSourceLine(text)
	if strings.TrimSpace(text) == "" {
		m["body"] = id.line()
		return
	}
	m["body"] = id.line() + "\n\n" + text
}

// issueCreateRe matches issue creation on both platforms. Gitee's path is the
// owner-level form the proxy rewrites to, so one shape covers both.
var issueCreateRe = regexp.MustCompile(`^/repos/[^/]+/[^/]+/issues$`)

// issueCommentRe matches comment creation. GitHub's path carries owner and
// repo; Gitee's lives at the owner level with the repo in params (the proxy
// rewrites to that form), so both shapes are accepted.
var issueCommentRe = regexp.MustCompile(`^/repos/[^/]+(/[^/]+)?/issues/[^/]+/comments$`)

var prCreateRe = regexp.MustCompile(`^/repos/[^/]+/[^/]+/pulls$`)

// stampsBody reports whether a forwarded call carries a body that should be
// attributed. Only creation calls are stamped: a PATCH that edits an existing
// body would otherwise accumulate a new source line on every save.
func stampsBody(method, path string) bool {
	if method != "POST" {
		return false
	}
	return issueCreateRe.MatchString(path) || issueCommentRe.MatchString(path) || prCreateRe.MatchString(path)
}

// ---- commit trailers ----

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
// together with the blank lines that separated them from the body. Only the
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

// stampCommitMessage returns msg with the server-resolved trailers appended
// after exactly one blank line. Caller claims are removed first, so a forged
// "Source-App: evil-app" can never survive next to the real one.
func stampCommitMessage(msg string, id identity, issue string) string {
	var b strings.Builder
	b.WriteString(stripCommitTrailers(msg))
	b.WriteString("\n\nSource-App: ")
	b.WriteString(id.App)
	b.WriteString("\n")
	if issue != "" {
		b.WriteString("Issue: ")
		b.WriteString(issue)
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}
