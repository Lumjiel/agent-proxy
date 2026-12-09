// handlers_events.go — GET /events: read a project's objective event log
// (issue #77).
//
// The server has been writing events since #67, into
// shared/project/<owner>/<repo>/log-<YYYYMM>. Nobody read them, because
// reading meant guessing that key and parsing the array by hand — so "what
// happened here recently" was still answered by scrolling issues and git.
//
// This endpoint is the read side and nothing more: it does not filter, search
// or aggregate. Events are best-effort observations, not a ledger, and the
// answer says so.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	// owner and repo become path segments of a state key, so they are kept to
	// the characters a repository name actually uses.
	eventsSegRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	// One log key per month: YYYYMM.
	eventsMonthRe = regexp.MustCompile(`^\d{6}$`)
)

const (
	eventsDefaultLimit = 20
	eventsMaxLimit     = 200
)

// eventsLegacyKey is where events were written before issue #77.
func eventsLegacyKey(owner, repo, month string) string {
	return fmt.Sprintf("project/%s/%s/log-%s-%s", owner, repo, month[:4], month[4:])
}

// readEventLog returns one month's log for a project: the documented
// log-<YYYYMM> key first, then the older log-<YYYY-MM> key. key is the one
// that was actually read, olderFound says whether the older key exists.
func (s *server) readEventLog(owner, repo, month string) (stateRecord, bool, string, bool, error) {
	key := fmt.Sprintf("project/%s/%s/log-%s", owner, repo, month)
	legacy := eventsLegacyKey(owner, repo, month)
	rec, found, err := s.state.read(stateSharedScope, key)
	if err != nil {
		return stateRecord{}, false, key, false, err
	}
	legacyRec, legacyFound, legacyErr := s.state.read(stateSharedScope, legacy)
	if legacyErr != nil {
		legacyFound = false
	}
	if !found && legacyFound {
		return legacyRec, true, legacy, true, nil
	}
	return rec, found, key, legacyFound, nil
}

func (s *server) handleEvents(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		s.audit(rid, id.App, r.Method, "/events", http.StatusMethodNotAllowed, "events is read-only")
		writeErrID(w, rid, http.StatusMethodNotAllowed, "the event log is read-only: use GET")
		return
	}

	q := r.URL.Query()
	owner := strings.TrimSpace(q.Get("owner"))
	repo := strings.TrimSpace(q.Get("repo"))
	if owner == "" || repo == "" {
		s.audit(rid, id.App, "GET", "/events", http.StatusBadRequest, "missing owner or repo")
		writeErrID(w, rid, http.StatusBadRequest,
			"owner and repo are required: GET /events?owner=Lumjiel&repo=agent-proxy")
		return
	}
	if !eventsSegRe.MatchString(owner) || !eventsSegRe.MatchString(repo) {
		s.audit(rid, id.App, "GET", "/events", http.StatusBadRequest, "bad owner or repo")
		writeErrID(w, rid, http.StatusBadRequest,
			"owner and repo may only contain letters, digits, dot, underscore and hyphen")
		return
	}

	month := strings.TrimSpace(q.Get("month"))
	if month == "" {
		month = time.Now().UTC().Format("200601")
	}
	if !eventsMonthRe.MatchString(month) {
		s.audit(rid, id.App, "GET", "/events", http.StatusBadRequest, "bad month")
		writeErrID(w, rid, http.StatusBadRequest,
			"month must look like 202612 (YYYYMM); omit it for the current month")
		return
	}

	limit := eventsDefaultLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > eventsMaxLimit {
			s.audit(rid, id.App, "GET", "/events", http.StatusBadRequest, "bad limit")
			writeErrID(w, rid, http.StatusBadRequest,
				fmt.Sprintf("limit must be a number between 1 and %d", eventsMaxLimit))
			return
		}
		limit = n
	}

	resp := map[string]interface{}{
		"owner": owner,
		"repo":  repo,
		"month": month,
		"scope": stateSharedScope,
		"limit": limit,
		// What this is and is not, said once so no reader mistakes it for a
		// ledger.
		"what": "objective events the server itself recorded while forwarding calls and pushes; " +
			"recording is best effort, so this shows what the server saw, not a complete history",
	}

	// Events written before issue #77 used log-<YYYY-MM>; the documented key is
	// log-<YYYYMM>. Read the documented key first and say so when an older key
	// for the same month also exists, instead of pretending it is empty.
	legacyKey := eventsLegacyKey(owner, repo, month)

	rec, found, key, olderFound, err := s.readEventLog(owner, repo, month)
	if err != nil {
		s.audit(rid, id.App, "GET", "/events", http.StatusInternalServerError, "read failed")
		writeErrID(w, rid, http.StatusInternalServerError, err.Error())
		return
	}
	resp["key"] = key
	if olderFound {
		resp["older_key"] = legacyKey
	}

	events := make([]json.RawMessage, 0, limit)
	switch {
	case !found:
		resp["note"] = "no events were recorded for this month"
	case json.Unmarshal(rec.Value, &events) != nil:
		// Something that is not an event array lives at the log key. The
		// writer refuses to overwrite it, and so does the reader: say what is
		// there instead of pretending the month is empty.
		events = make([]json.RawMessage, 0)
		resp["note"] = "the log key holds something that is not an event array; the server left it untouched — read it with GET /state?scope=shared&key=" + key
	default:
	}
	total := len(events)
	truncated := false
	if total > limit {
		events = events[total-limit:]
		truncated = true
	}
	resp["events"] = events
	resp["total"] = total
	resp["truncated"] = truncated
	switch {
	case truncated:
		resp["note"] = fmt.Sprintf("showing the last %d of %d events; raise limit (max %d) or ask for another month",
			limit, total, eventsMaxLimit)
	case olderFound && found && key == legacyKey:
		resp["note"] = "this month was recorded under the older log-<YYYY-MM> key; read it with GET /state?scope=shared&key=" + legacyKey
	case olderFound:
		resp["note"] = "events recorded before " + legacyKey + " was retired also exist for this month; read them with GET /state?scope=shared&key=" + legacyKey
	}

	s.audit(rid, id.App, "GET", "/events", http.StatusOK,
		fmt.Sprintf("events key=%s total=%d returned=%d", key, total, len(events)))
	writeJSON(w, http.StatusOK, resp)
}
