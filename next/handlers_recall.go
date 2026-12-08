// handlers_recall.go — GET /recall: find a memory without listing every key
// (issue #63).
//
// Layer 3 gave memory a place to live; this is how an APP finds what it wrote
// last month. It is deliberately the smallest thing that works:
//
//   - literal, case-insensitive substring matching over the key and the stored
//     value — no tokeniser, no vectors, no ranking model (the proxy has zero
//     third-party dependencies and runs no model);
//   - hits carry a short snippet and a pointer, never the whole value, so one
//     search cannot flood a caller's context;
//   - only two scopes are reachable: shared and the caller's own app scope.
//     Another APP's private keys are invisible and are not even counted;
//   - a hard scan cap keeps a search cheap; the caller narrows the range
//     instead of the server reading the whole store.
//
// Staleness is computed from the value's optional `expires_at` at read time
// (see state.go): searching never rewrites, expires or deletes anything.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	recallDefaultLimit = 50
	recallMaxLimit     = 200
	recallMaxScan      = 500
	recallSnippetRunes = 200
)

type recallHit struct {
	Scope     string     `json:"scope"`
	Key       string     `json:"key"`
	Rev       int        `json:"rev"`
	Bytes     int        `json:"bytes"`
	UpdatedAt string     `json:"updated_at"`
	UpdatedBy stateActor `json:"updated_by"`
	Stale     bool       `json:"stale"`
	Snippet   string     `json:"snippet"`
}

// recallCandidate is one key the search may look at, before its value is read.
type recallCandidate struct {
	scope string
	key   string
	entry stateIndexEntry
}

func (s *server) handleRecall(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())
	if r.Method != http.MethodGet {
		writeErrID(w, rid, http.StatusMethodNotAllowed, "use GET on /recall")
		return
	}
	started := time.Now()

	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	if query == "" {
		writeErrID(w, rid, http.StatusBadRequest, "q is required: /recall?q=<substring>")
		return
	}
	scopes, err := recallScopes(q.Get("scope"), id.App)
	if err != nil {
		s.audit(rid, id.App, "GET", "/recall", http.StatusForbidden, "recall scope-denied")
		writeErrID(w, rid, http.StatusForbidden, err.Error())
		return
	}
	limit := recallDefaultLimit
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		n, cerr := strconv.Atoi(v)
		if cerr != nil || n < 1 || n > recallMaxLimit {
			writeErrID(w, rid, http.StatusBadRequest,
				fmt.Sprintf("limit must be 1-%d", recallMaxLimit))
			return
		}
		limit = n
	}
	cursor := 0
	if v := strings.TrimSpace(q.Get("cursor")); v != "" {
		n, cerr := strconv.Atoi(v)
		if cerr != nil || n < 0 {
			writeErrID(w, rid, http.StatusBadRequest, "cursor must be a non-negative number")
			return
		}
		cursor = n
	}
	var since, until time.Time
	if v := strings.TrimSpace(q.Get("since")); v != "" {
		t, perr := time.Parse(time.RFC3339, v)
		if perr != nil {
			writeErrID(w, rid, http.StatusBadRequest, "since must be RFC3339, e.g. 2026-12-01T00:00:00Z")
			return
		}
		since = t
	}
	if v := strings.TrimSpace(q.Get("until")); v != "" {
		t, perr := time.Parse(time.RFC3339, v)
		if perr != nil {
			writeErrID(w, rid, http.StatusBadRequest, "until must be RFC3339, e.g. 2026-12-31T00:00:00Z")
			return
		}
		until = t
	}
	prefix := strings.TrimSpace(q.Get("prefix"))
	byApp := strings.TrimSpace(q.Get("app"))

	cands := s.recallCandidates(scopes, prefix, byApp, since, until)
	hits := make([]recallHit, 0, limit)
	scanned, truncated := 0, false
	i := cursor
	for ; i < len(cands); i++ {
		if scanned >= recallMaxScan {
			truncated = true
			break
		}
		c := cands[i]
		rec, found, rerr := s.state.read(c.scope, c.key)
		if rerr != nil || !found {
			// Archived between listing and reading: it is not a hit, and it
			// cost nothing.
			continue
		}
		scanned++
		text := string(rec.Value)
		at := indexFold(text, query)
		if at < 0 && indexFold(c.key, query) < 0 {
			continue
		}
		hits = append(hits, recallHit{
			Scope: c.scope, Key: c.key, Rev: rec.Rev, Bytes: rec.Bytes,
			UpdatedAt: rec.UpdatedAt, UpdatedBy: rec.UpdatedBy,
			Stale:   c.entry.stale(time.Now().UTC()),
			Snippet: snippetAround(text, at, recallSnippetRunes),
		})
		if len(hits) >= limit {
			i++
			break
		}
	}
	next := ""
	if i < len(cands) {
		next = strconv.Itoa(i)
	}

	// The audit line carries the shape of the search, never the query itself
	// (a query can contain anything) and never a value.
	sum := sha256.Sum256([]byte(query))
	s.audit(rid, id.App, "GET", "/recall", http.StatusOK, fmt.Sprintf(
		"recall q_len=%d q_fp=%s scopes=%s prefix=%q scanned=%d hits=%d truncated=%t ms=%d",
		len(query), hex.EncodeToString(sum[:4]), strings.Join(scopes, "+"), prefix,
		scanned, len(hits), truncated, time.Since(started).Milliseconds()))

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"hits":        hits,
		"count":       len(hits),
		"scanned":     scanned,
		"truncated":   truncated,
		"next_cursor": next,
		"note": "values are not returned; GET /state?scope=..&key=.. for one value. " +
			"An entry's own app field is not trusted — updated_by is what the server recorded. " +
			"stale comes from the value's optional expires_at and is computed at read time; nothing was rewritten or deleted.",
		"request_id": rid,
	})
}

// memoryBlock is what /about tells an APP about its own memory, so a new
// conversation can see how much it has and what went stale without listing
// every key (issue #63).
func (s *server) memoryBlock(app string) map[string]interface{} {
	out := map[string]interface{}{
		"read_next": "GET /recall?scope=all&since=<latest> shows what changed while you were away",
		"curate":    "at the end of a task, POST one entry to shared/knowledge/<topic> and put the source keys in its refs",
		"trust":     "an entry's own app field is not trusted; updated_by is what the server recorded",
	}
	if app == "" {
		out["private"] = map[string]interface{}{"keys": 0, "bytes": 0, "stale": 0, "latest": ""}
		out["shared_knowledge"] = map[string]interface{}{"keys": 0, "entries": 0, "stale": 0}
		out["note"] = "this token is not registered as an APP, so it has no memory"
		return out
	}
	now := time.Now().UTC()
	out["private"] = scopeSummary(s, "app:"+app, "", now)
	kn := scopeSummary(s, stateSharedScope, "knowledge/", now)
	kn["entries"], kn["entries_truncated"] = s.countEntries(stateSharedScope, "knowledge/")
	out["shared_knowledge"] = kn
	return out
}

// scopeSummary counts keys, bytes and stale values under a prefix, plus the
// most recent update. It reads the index only — no file is touched.
func scopeSummary(s *server, scope, prefix string, now time.Time) map[string]interface{} {
	keys, entries, err := s.state.list(scope, prefix)
	out := map[string]interface{}{"keys": 0, "bytes": 0, "stale": 0, "latest": ""}
	if err != nil {
		return out
	}
	bytesTotal, stale := 0, 0
	latest := ""
	for i := range keys {
		e := entries[i]
		bytesTotal += e.Bytes
		if e.stale(now) {
			stale++
		}
		if e.UpdatedAt > latest {
			latest = e.UpdatedAt
		}
	}
	out["keys"], out["bytes"], out["stale"], out["latest"] = len(keys), bytesTotal, stale, latest
	return out
}

// countEntries adds up the array lengths under a prefix. It reads values, so
// it is capped; a truncated count says so rather than pretending to be exact.
func (s *server) countEntries(scope, prefix string) (int, bool) {
	keys, _, err := s.state.list(scope, prefix)
	if err != nil {
		return 0, false
	}
	total, truncated := 0, false
	for i, k := range keys {
		if i >= recallMaxScan {
			truncated = true
			break
		}
		rec, found, rerr := s.state.read(scope, k)
		if rerr != nil || !found {
			continue
		}
		var arr []json.RawMessage
		if json.Unmarshal(rec.Value, &arr) == nil {
			total += len(arr)
		}
	}
	return total, truncated
}

// recallScopes resolves the scope parameter. There are only two reachable
// scopes, so "all" is simply their union and any other app scope is refused.
func recallScopes(raw, app string) ([]string, error) {
	v := strings.TrimSpace(raw)
	switch {
	case v == "" || v == "all":
		return []string{stateSharedScope, "app:" + app}, nil
	case v == stateSharedScope:
		return []string{stateSharedScope}, nil
	case v == "app:"+app:
		return []string{"app:" + app}, nil
	default:
		return nil, fmt.Errorf("scope %q is not yours: you may search shared and app:%s", v, app)
	}
}

// recallCandidates lists the keys a search may read, newest first. Time and
// writer filters are applied from the index, so they cost no file reads.
func (s *server) recallCandidates(scopes []string, prefix, byApp string, since, until time.Time) []recallCandidate {
	var out []recallCandidate
	for _, scope := range scopes {
		keys, entries, err := s.state.list(scope, prefix)
		if err != nil {
			continue
		}
		for i, k := range keys {
			e := entries[i]
			if byApp != "" && e.UpdatedBy.App != byApp {
				continue
			}
			if !since.IsZero() || !until.IsZero() {
				t, perr := time.Parse(time.RFC3339, e.UpdatedAt)
				if perr != nil {
					continue
				}
				if !since.IsZero() && t.Before(since) {
					continue
				}
				if !until.IsZero() && t.After(until) {
					continue
				}
			}
			out = append(out, recallCandidate{scope: scope, key: k, entry: e})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].entry.UpdatedAt > out[j].entry.UpdatedAt })
	return out
}

// indexFold returns the byte offset of needle in haystack, ignoring ASCII
// case. -1 when absent. No allocation, no locale: this is a substring search,
// not a linguistic one.
func indexFold(haystack, needle string) int {
	if needle == "" || len(needle) > len(haystack) {
		return -1
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		ok := true
		for j := 0; j < len(needle); j++ {
			a, b := haystack[i+j], needle[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

// snippetAround returns at most max runes of text centred on the match at
// offset (a byte offset; -1 means the match was in the key, so the head of the
// value is used). Runes, not bytes, so a snippet never cuts a UTF-8 sequence,
// and the ellipsis markers are counted so the result never exceeds max.
func snippetAround(text string, offset, max int) string {
	runes := []rune(text)
	if len(runes) <= max {
		return text
	}
	centre := 0
	if offset >= 0 {
		centre = len([]rune(text[:offset]))
	}
	window := max - 2
	if window < 1 {
		window = max
	}
	start := centre - window/2
	if start < 0 {
		start = 0
	}
	if start+window > len(runes) {
		start = len(runes) - window
	}
	end := start + window
	out := string(runes[start:end])
	if start > 0 {
		out = "…" + out
	}
	if end < len(runes) {
		out += "…"
	}
	return out
}
