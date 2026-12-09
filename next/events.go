// events.go — objective events the server records by itself (issue #61).
//
// An agent does not have to remember to log anything: the events are extracted
// from the calls the proxy itself forwards, and appended to
//
//	shared/project/<owner>/<repo>/log-<YYYYMM>
//
// One key per month, so a long project rotates instead of hitting the 64 KiB
// per-value limit, and an old month can be archived with one DELETE.
//
// Every entry is {ts, app, kind, ref, summary}. Recording is best effort: a
// full log must never fail the call it describes.
package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Event kinds. The set is open: a reader that meets an unknown kind must keep
// the entry and carry on.
const (
	evPRMerged     = "pr_merged"
	evIssueOpened  = "issue_opened"
	evIssueClosed  = "issue_closed"
	evBranchPushed = "branch_pushed"
	evStateWritten = "state_written"
)

type event struct {
	TS      string `json:"ts"`
	App     string `json:"app"`
	Kind    string `json:"kind"`
	Ref     string `json:"ref,omitempty"`
	Summary string `json:"summary,omitempty"`
}

// repoFromPath pulls owner/repo out of an API path. ok is false for anything
// that is not a repository call, which is exactly the set that gets no event.
var repoPathRe = regexp.MustCompile(`^/repos/([^/]+)/([^/]+)(/.*)?$`)

func repoFromPath(path string) (owner, repo string, ok bool) {
	m := repoPathRe.FindStringSubmatch(path)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// monthOf turns an RFC3339 timestamp into the YYYYMM part of the log key.
func monthOf(ts string) string {
	if len(ts) >= 7 && ts[4] == '-' {
		return ts[:4] + ts[5:7]
	}
	if len(ts) >= 6 {
		return ts[:6]
	}
	return ""
}

// appendEvent adds one entry to a repository's monthly log. It never returns
// an error: the audit log already records the call, and losing an event must
// not break the operation that caused it.
func (s *server) appendEvent(owner, repo string, ev event) {
	if owner == "" || repo == "" {
		return
	}
	if ev.TS == "" {
		ev.TS = time.Now().UTC().Format(time.RFC3339)
	}
	month := monthOf(ev.TS)
	if month == "" {
		return
	}
	key := fmt.Sprintf("project/%s/%s/log-%s", owner, repo, month)
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	prev, found, err := s.state.read(stateSharedScope, key)
	if err != nil {
		return
	}
	rev := 0
	var arr []json.RawMessage
	if found {
		rev = prev.Rev
		if json.Unmarshal(prev.Value, &arr) != nil {
			// Something that is not an array lives at the log key: refuse to
			// overwrite it rather than destroy whatever an agent put there.
			return
		}
	}
	arr = append(arr, raw)
	value, err := json.Marshal(arr)
	if err != nil {
		return
	}
	_, _ = s.state.put(stateRecord{
		Scope:     stateSharedScope,
		Key:       key,
		Value:     value,
		Rev:       rev + 1,
		UpdatedAt: ev.TS,
		UpdatedBy: stateActor{App: "server"},
	})
}

// observeProxyCall extracts an event from a forwarded API call. status is the
// upstream status; only 2xx counts. ref is the issue or PR number when the
// caller could read it from the response, otherwise "". bodyState is the
// "state" field of a forwarded PATCH body ("closed" / "open") when the
// forwarder saw one; an empty value means "not known", and a PATCH is then
// recorded as issue_closed, which is what a PATCH on an issue almost always
// is.
//
// Layer 1 (the git channel and /proxy) calls this on every forwarded call and
// every accepted push (issue #67); it is also tested directly.
func (s *server) observeProxyCall(app, platform, method, path string, status int, ref, bodyState string) {
	if status/100 != 2 {
		return
	}
	owner, repo, ok := repoFromPath(path)
	if !ok {
		return
	}
	m := strings.ToUpper(method)
	switch {
	case m == "PUT" && prMergeRe.MatchString(path):
		n := prMergeRe.FindStringSubmatch(path)[3]
		s.appendEvent(owner, repo, event{
			App: app, Kind: evPRMerged, Ref: "#" + n,
			Summary: fmt.Sprintf("%s merged PR #%s on %s", app, n, platform),
		})
	case m == "POST" && issueCreateRe.MatchString(path):
		s.appendEvent(owner, repo, event{
			App: app, Kind: evIssueOpened, Ref: ref,
			Summary: fmt.Sprintf("%s opened an issue on %s", app, platform),
		})
	case m == "PATCH" && issuePatchRe.MatchString(path):
		n := issuePatchRe.FindStringSubmatch(path)[3]
		kind, verb := evIssueClosed, "closed"
		if bodyState == "open" {
			kind, verb = evIssueOpened, "reopened"
		}
		s.appendEvent(owner, repo, event{
			App: app, Kind: kind, Ref: "#" + n,
			Summary: fmt.Sprintf("%s %s issue #%s on %s", app, verb, n, platform),
		})
	}
}

var (
	prMergeRe    = regexp.MustCompile(`^/repos/([^/]+)/([^/]+)/pulls/([^/]+)/merge$`)
	issuePatchRe = regexp.MustCompile(`^/repos/([^/]+)/([^/]+)/issues/([^/]+)$`)
)

// observePush records a ref the git channel received.
func (s *server) observePush(app, owner, repo, ref string) {
	s.appendEvent(owner, repo, event{
		App: app, Kind: evBranchPushed, Ref: ref,
		Summary: fmt.Sprintf("%s pushed %s", app, ref),
	})
}

// observeStateWrite records that a project key was written — the scope and key
// only, never the value. A key outside shared/project/ has no repository to
// belong to, so it stays in the audit log alone.
func (s *server) observeStateWrite(app, scope, key string) {
	if scope != stateSharedScope {
		return
	}
	rest, ok := strings.CutPrefix(key, "project/")
	if !ok {
		return
	}
	segs := strings.Split(rest, "/")
	if len(segs) < 2 || segs[0] == "" || segs[1] == "" {
		return
	}
	s.appendEvent(segs[0], segs[1], event{
		App: app, Kind: evStateWritten, Ref: scope + "/" + key,
		Summary: fmt.Sprintf("%s wrote %s/%s", app, scope, key),
	})
}
