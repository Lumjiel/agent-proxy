// handlers_claim.go — POST /claim: one issue, one owner (issue #61).
//
// Two APPs picking up the same issue is how duplicate work happens. The
// server settles it: the first claim wins, everyone else gets 409 with the
// name of whoever holds it. Atomicity comes from the store's "must not exist"
// write, done under one lock — no read-then-write race.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type claimRequest struct {
	Issue int `json:"issue"`
}

// claimRecord is what lives at shared/claims/<issue>.
type claimRecord struct {
	Issue     int    `json:"issue"`
	App       string `json:"app"`
	ClaimedAt string `json:"claimed_at"`
}

// claimMu serialises claims in this process. The store's create is already
// atomic; this keeps the "read the holder for the 409 body" step inside the
// same critical section, so the answer cannot describe a claim that has
// already been replaced.
var claimMu sync.Mutex

func claimKey(issue int) string { return fmt.Sprintf("claims/%d", issue) }

func (s *server) handleClaim(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())

	var req claimRequest
	if status, err := s.readJSONBody(r, &req); err != nil {
		s.audit(rid, id.App, r.Method, r.URL.Path, status, "bad body")
		writeErrID(w, rid, status, err.Error())
		return
	}
	if req.Issue < 1 {
		writeErrID(w, rid, http.StatusBadRequest, "issue must be a positive number")
		return
	}
	if id.Cap == capRO {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusForbidden, "claim with "+string(id.Cap))
		writeErrID(w, rid, http.StatusForbidden, "claiming an issue needs the rw, ops or admin capability")
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	rec := claimRecord{Issue: req.Issue, App: id.App, ClaimedAt: now}
	value, err := json.Marshal(rec)
	if err != nil {
		writeErrID(w, rid, http.StatusInternalServerError, "could not encode the claim")
		return
	}

	claimMu.Lock()
	saved, created, err := s.state.create(stateRecord{
		Scope:     stateSharedScope,
		Key:       claimKey(req.Issue),
		Value:     value,
		Rev:       1,
		UpdatedAt: now,
		UpdatedBy: stateActor{App: id.App},
	})
	var holder claimRecord
	if err == nil && !created {
		if prev, found, rerr := s.state.read(stateSharedScope, claimKey(req.Issue)); rerr == nil && found {
			_ = json.Unmarshal(prev.Value, &holder)
		}
	}
	claimMu.Unlock()

	if err != nil {
		status := http.StatusInternalServerError
		if se, ok := err.(*stateErr); ok {
			status = se.status
		}
		s.audit(rid, id.App, r.Method, r.URL.Path, status, "claim refused")
		writeErrID(w, rid, status, err.Error())
		return
	}
	if !created {
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusConflict,
			fmt.Sprintf("claim lost on #%d to %s", req.Issue, holder.App))
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"error":      "someone already claimed this issue",
			"issue":      req.Issue,
			"claimed_by": holder.App,
			"claimed_at": holder.ClaimedAt,
			"how":        "pick another issue, or ask the holder to hand it over",
			"request_id": rid,
		})
		return
	}
	s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusOK, fmt.Sprintf("claimed #%d", req.Issue))
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"claimed":    true,
		"issue":      req.Issue,
		"app":        id.App,
		"claimed_at": now,
		"key":        stateSharedScope + "/" + claimKey(req.Issue),
		"rev":        saved.Rev,
		"request_id": rid,
	})
}

// claimOf reports who holds an issue, for /about and for agents checking
// before they start. found is false when nobody has claimed it.
func (s *server) claimOf(issue int) (claimRecord, bool) {
	rec, found, err := s.state.read(stateSharedScope, claimKey(issue))
	if err != nil || !found {
		return claimRecord{}, false
	}
	var c claimRecord
	if json.Unmarshal(rec.Value, &c) != nil {
		return claimRecord{}, false
	}
	return c, true
}

// claimSummary lists the current claims, for /about. Sorted by issue.
func (s *server) claimSummary() []claimRecord {
	keys, _, err := s.state.list(stateSharedScope, "claims/")
	if err != nil {
		return nil
	}
	out := make([]claimRecord, 0, len(keys))
	for _, k := range keys {
		n := strings.TrimPrefix(k, "claims/")
		var issue int
		if _, err := fmt.Sscanf(n, "%d", &issue); err != nil {
			continue
		}
		if c, ok := s.claimOf(issue); ok {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Issue < out[j].Issue })
	return out
}
