// handlers_state.go — GET / PUT / POST / DELETE on /state (issue #61).
//
// Layer 3's four blocks (project file, APP profiles, tasks + inbox, claims)
// are nothing but key conventions in the shared scope, so this one endpoint
// is the whole storage API. Writing needs rw, ops or admin; reading needs any
// registered APP.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

type stateWriteReq struct {
	Scope       string           `json:"scope"`
	Key         string           `json:"key"`
	Value       *json.RawMessage `json:"value"`
	Entry       *json.RawMessage `json:"entry"`
	ExpectedRev *int             `json:"expected_rev"`
}

// stateView is a stored record plus the read-time `stale` flag (issue #63).
// The embedded record keeps the JSON shape of /state unchanged.
type stateView struct {
	stateRecord
	Stale bool `json:"stale"`
}

// appendOnlyKey reports whether a key may only grow: shared knowledge topics
// and a project's notes. A non-admin PUT over them would let one APP silently
// rewrite what others contributed, so the proxy refuses it (issue #63).
func appendOnlyKey(scope, key string) bool {
	if scope != stateSharedScope {
		return false
	}
	if key == "knowledge" || strings.HasPrefix(key, "knowledge/") {
		return true
	}
	segs := strings.Split(key, "/")
	return len(segs) >= 4 && segs[0] == "project" && segs[3] == "notes"
}

func (s *server) handleState(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())

	q := r.URL.Query()
	scope := strings.TrimSpace(q.Get("scope"))
	key := strings.TrimSpace(q.Get("key"))
	var req stateWriteReq
	// DELETE takes its target from the query string, and also from a JSON body
	// when a client prefers to send one.
	if r.Method == http.MethodPut || r.Method == http.MethodPost ||
		(r.Method == http.MethodDelete && r.ContentLength != 0) {
		if status, err := s.readJSONBody(r, &req); err != nil {
			s.audit(rid, id.App, r.Method, r.URL.Path, status, "bad body")
			writeErrID(w, rid, status, err.Error())
			return
		}
		if strings.TrimSpace(req.Scope) != "" {
			scope = strings.TrimSpace(req.Scope)
		}
		if strings.TrimSpace(req.Key) != "" {
			key = strings.TrimSpace(req.Key)
		}
	}
	if scope == "" {
		scope = "app:" + id.App
	}
	if !stateScopeAllowed(scope, id.App) {
		s.audit(rid, id.App, r.Method, "/state/"+scope, http.StatusForbidden, "state scope-denied")
		writeErrID(w, rid, http.StatusForbidden,
			fmt.Sprintf("scope %q is not yours: you are %q, so you may use app:%s and shared", scope, id.App, id.App))
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.stateGet(w, rid, id, scope, key, q.Get("prefix"))
	case http.MethodPut, http.MethodPost:
		if id.Cap == capRO {
			s.audit(rid, id.App, r.Method, "/state/"+scope+"/"+key, http.StatusForbidden, "state write with "+string(id.Cap))
			writeErrID(w, rid, http.StatusForbidden, "writing state needs the rw, ops or admin capability")
			return
		}
		s.stateWrite(w, rid, id, scope, key, r.Method, req)
	case http.MethodDelete:
		if id.Cap == capRO {
			s.audit(rid, id.App, r.Method, "/state/"+scope+"/"+key, http.StatusForbidden, "state delete with "+string(id.Cap))
			writeErrID(w, rid, http.StatusForbidden, "archiving state needs the rw, ops or admin capability")
			return
		}
		s.stateDelete(w, rid, id, scope, key)
	default:
		writeErrID(w, rid, http.StatusMethodNotAllowed, "use GET, PUT, POST or DELETE on /state")
	}
}

func (s *server) stateGet(w http.ResponseWriter, rid string, id identity, scope, key, prefix string) {
	if key != "" {
		if err := validStateKey(key); err != nil {
			writeErrID(w, rid, http.StatusBadRequest, err.Error())
			return
		}
		rec, found, err := s.state.read(scope, key)
		if err != nil {
			writeErrID(w, rid, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			writeErrID(w, rid, http.StatusNotFound, fmt.Sprintf("no value at %s/%s", scope, key))
			return
		}
		s.audit(rid, id.App, "GET", "/state/"+scope+"/"+key, http.StatusOK,
			fmt.Sprintf("state bytes=%d rev=%d", rec.Bytes, rec.Rev))
		stale := false
		if t, ok := expiryOf(rec.Value); ok {
			stale = time.Now().UTC().After(t)
		}
		writeJSON(w, http.StatusOK, stateView{stateRecord: rec, Stale: stale})
		return
	}
	keys, entries, err := s.state.list(scope, prefix)
	if err != nil {
		writeErrID(w, rid, http.StatusInternalServerError, "list failed: "+err.Error())
		return
	}
	out := make([]map[string]interface{}, 0, len(keys))
	now := time.Now().UTC()
	for i, k := range keys {
		e := entries[i]
		out = append(out, map[string]interface{}{
			"key": k, "rev": e.Rev, "bytes": e.Bytes,
			"updated_at": e.UpdatedAt, "updated_by": e.UpdatedBy,
			"stale": e.stale(now),
		})
	}
	s.audit(rid, id.App, "GET", "/state/"+scope, http.StatusOK, fmt.Sprintf("state list prefix=%q count=%d", prefix, len(out)))
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"scope": scope, "prefix": prefix, "count": len(out), "keys": out,
		"note": "values are not listed; GET /state?scope=..&key=.. for one value",
	})
}

func (s *server) stateWrite(w http.ResponseWriter, rid string, id identity, scope, key, method string, req stateWriteReq) {
	if key == "" {
		writeErrID(w, rid, http.StatusBadRequest, "key is required")
		return
	}
	if err := validStateKey(key); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	prev, found, err := s.state.read(scope, key)
	if err != nil {
		writeErrID(w, rid, http.StatusInternalServerError, err.Error())
		return
	}
	curRev := 0
	if found {
		curRev = prev.Rev
	}
	if req.ExpectedRev != nil && *req.ExpectedRev != curRev {
		s.audit(rid, id.App, method, "/state/"+scope+"/"+key, http.StatusConflict,
			fmt.Sprintf("state conflict want=%d have=%d", *req.ExpectedRev, curRev))
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"error":       fmt.Sprintf("expected_rev %d but %s/%s is at rev %d", *req.ExpectedRev, scope, key, curRev),
			"scope":       scope,
			"key":         key,
			"current_rev": curRev,
			"how":         "GET the value again, merge your change, retry with the new rev. Never overwrite blindly.",
			"request_id":  rid,
		})
		return
	}
	// Shared knowledge and project notes may only grow (issue #63). Replacing
	// them wholesale would let one APP erase what others contributed.
	if method == http.MethodPut && id.Cap != capAdmin && appendOnlyKey(scope, key) {
		s.audit(rid, id.App, method, "/state/"+scope+"/"+key, http.StatusForbidden, "append-only key replaced by a non-admin")
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"error":      "this key is append-only",
			"scope":      scope,
			"key":        key,
			"how":        "POST /state to append an entry; only an admin token may PUT (replace) this key",
			"request_id": rid,
		})
		return
	}

	// An operator can lock a self-reported profile: once `locked: true` is in
	// the stored value, only admin may change it (issue #61, apps/<app>).
	if found && id.Cap != capAdmin && valueLocked(prev.Value) {
		s.audit(rid, id.App, method, "/state/"+scope+"/"+key, http.StatusForbidden, "state key locked by the operator")
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"error":      "this key was locked by the operator",
			"scope":      scope,
			"key":        key,
			"how":        "the operator overrode this value and set locked: true; only an admin token may change it",
			"request_id": rid,
		})
		return
	}

	var value json.RawMessage
	switch method {
	case http.MethodPut:
		if req.Value == nil {
			writeErrID(w, rid, http.StatusBadRequest, "value is required for PUT (any JSON value)")
			return
		}
		value = *req.Value
	case http.MethodPost:
		if req.Entry == nil {
			writeErrID(w, rid, http.StatusBadRequest, "entry is required for POST (it is appended to an array value)")
			return
		}
		var arr []json.RawMessage
		if found {
			if err := json.Unmarshal(prev.Value, &arr); err != nil {
				writeErrID(w, rid, http.StatusConflict,
					fmt.Sprintf("%s/%s is not an array, so nothing can be appended; PUT a whole value instead", scope, key))
				return
			}
		}
		arr = append(arr, *req.Entry)
		raw, merr := json.Marshal(arr)
		if merr != nil {
			writeErrID(w, rid, http.StatusBadRequest, "entry is not representable as JSON: "+merr.Error())
			return
		}
		value = raw
	}

	rec := stateRecord{
		Scope:     scope,
		Key:       key,
		Value:     value,
		Rev:       curRev + 1,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		UpdatedBy: stateActor{App: id.App},
	}
	saved, err := s.state.put(rec)
	if err != nil {
		status := http.StatusInternalServerError
		var se *stateErr
		if errors.As(err, &se) {
			status = se.status
		}
		// The audit note carries the key and the status, never the value.
		s.audit(rid, id.App, method, "/state/"+scope+"/"+key, status, "state write-refused")
		writeErrID(w, rid, status, err.Error())
		return
	}
	s.audit(rid, id.App, method, "/state/"+scope+"/"+key, http.StatusOK,
		fmt.Sprintf("state bytes=%d rev=%d", saved.Bytes, saved.Rev))
	// An objective event for a project key, recorded by the server (never the
	// value). Best effort: it must never fail the write it describes.
	s.observeStateWrite(id.App, scope, key)
	writeJSON(w, http.StatusOK, saved)
}

func (s *server) stateDelete(w http.ResponseWriter, rid string, id identity, scope, key string) {
	if key == "" {
		writeErrID(w, rid, http.StatusBadRequest, "key is required")
		return
	}
	if err := validStateKey(key); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	rel, err := s.state.archive(scope, key)
	if errors.Is(err, os.ErrNotExist) {
		writeErrID(w, rid, http.StatusNotFound, fmt.Sprintf("no value at %s/%s", scope, key))
		return
	}
	if err != nil {
		writeErrID(w, rid, http.StatusInternalServerError, "archive failed: "+err.Error())
		return
	}
	s.audit(rid, id.App, "DELETE", "/state/"+scope+"/"+key, http.StatusOK, "state archived")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"scope": scope, "key": key, "archived": true,
		"archive":    rel,
		"note":       "nothing is hard-deleted: the value was moved under .archive/ and the operator can still read it",
		"request_id": rid,
	})
}

// valueLocked reports whether a stored value carries the operator's lock.
func valueLocked(raw json.RawMessage) bool {
	var v struct {
		Locked bool `json:"locked"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	return v.Locked
}
