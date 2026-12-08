// state.go — per-app server-side memory (issue #53, P2).
//
// One token per app, sessions per conversation — and then a place to keep
// what an app learned, so a new session (or another app) does not start from
// nothing. This is deliberately small: a key/value store with two kinds of
// scope, not a database and not a replacement for the memory repo.
//
//	app:<app>  private to that app; nobody else can read or write it
//	shared     every registered app may read and write; each write records
//	           which app and which session made it
//
// Rules that matter more than the features:
//   - values never reach the audit log; only scope, key, bytes and status do;
//   - nothing is ever hard-deleted: DELETE moves the file under .archive/;
//   - writes are atomic (temp file + fsync + rename) and carry a revision, so
//     two sessions of the same app cannot silently overwrite each other;
//   - a token with no registered source has no app, so it gets 403;
//   - ops tokens never get here at all (scopeIsolation keeps them on /ops/*).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	stateSharedScope   = "shared"
	stateValueMaxBytes = 64 * 1024
	stateScopeMaxKeys  = 2000
	stateScopeMaxBytes = 32 * 1024 * 1024
)

// stateKeyRe is the whole allowed key alphabet. Keys become file paths, so
// anything that could climb out of the state directory has to be impossible
// by construction rather than by a later check.
var stateKeyRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)

// validStateKey rejects empty segments, "..", and any segment starting with
// a dot — the latter keeps keys away from .archive/ and the temp files.
func validStateKey(k string) error {
	if !stateKeyRe.MatchString(k) {
		return errors.New("key must be 1-200 characters from [A-Za-z0-9._/-]")
	}
	if strings.HasPrefix(k, "/") || strings.HasSuffix(k, "/") {
		return errors.New("key must not start or end with /")
	}
	for _, seg := range strings.Split(k, "/") {
		if seg == "" || seg == ".." || strings.HasPrefix(seg, ".") {
			return errors.New("key segments must be non-empty and must not start with a dot")
		}
	}
	return nil
}

// stateActor is who wrote a value. The server fills it in from the token and
// the verified session; a client cannot claim it.
type stateActor struct {
	App     string `json:"app"`
	Device  string `json:"device,omitempty"`
	Session string `json:"session,omitempty"`
}

// stateRecord is one stored value as it is written to disk and returned.
type stateRecord struct {
	Scope     string          `json:"scope"`
	Key       string          `json:"key"`
	Value     json.RawMessage `json:"value"`
	Rev       int             `json:"rev"`
	Bytes     int             `json:"bytes"`
	UpdatedAt string          `json:"updated_at"`
	UpdatedBy stateActor      `json:"updated_by"`
}

// stateIndexEntry is the in-memory summary kept per key so listing and quota
// checks never have to open a file.
type stateIndexEntry struct {
	Rev       int
	Bytes     int
	UpdatedAt string
	UpdatedBy stateActor
}

type stateStore struct {
	dir string

	mu     sync.Mutex
	loaded bool
	idx    map[string]map[string]stateIndexEntry // scope -> key -> entry
	bytes  map[string]int64                      // scope -> bytes on disk
}

// stateStore lazily builds the store on first use, so hand-built test configs
// and a server without STATE_DIR both work without extra wiring.
func (c *config) stateStore() (*stateStore, error) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.state != nil {
		return c.state, nil
	}
	dir := strings.TrimSpace(c.StateDir)
	if dir == "" {
		dir = "./state"
	}
	st := &stateStore{
		dir:   dir,
		idx:   map[string]map[string]stateIndexEntry{},
		bytes: map[string]int64{},
	}
	if err := st.load(); err != nil {
		return nil, err
	}
	st.loaded = true
	c.state = st
	return st, nil
}

// scopeDir maps a scope to its directory: "shared" or "app/<app>".
func stateScopeDir(scope string) string {
	if scope == stateSharedScope {
		return stateSharedScope
	}
	return filepath.Join("app", strings.TrimPrefix(scope, "app:"))
}

// load rebuilds the index from disk. Anything under a dot-directory (the
// archive, temp files) and anything that is not a .json file is skipped.
func (st *stateStore) load() error {
	if err := os.MkdirAll(st.dir, 0o700); err != nil {
		return fmt.Errorf("state dir: %w", err)
	}
	return filepath.Walk(st.dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		rel, rerr := filepath.Rel(st.dir, path)
		if rerr != nil || rel == "." {
			return nil
		}
		segs := strings.Split(filepath.ToSlash(rel), "/")
		for _, seg := range segs {
			if strings.HasPrefix(seg, ".") {
				if info.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if info.IsDir() || !strings.HasSuffix(rel, ".json") {
			return nil
		}
		if len(segs) < 2 {
			return nil
		}
		scope, key := stateSharedScope, strings.TrimSuffix(strings.Join(segs[1:], "/"), ".json")
		if segs[0] == "app" {
			if len(segs) < 3 {
				return nil
			}
			scope, key = "app:"+segs[1], strings.TrimSuffix(strings.Join(segs[2:], "/"), ".json")
		} else if segs[0] != stateSharedScope {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		var rec stateRecord
		if json.Unmarshal(data, &rec) != nil {
			return nil // an unreadable file must not stop the server
		}
		if st.idx[scope] == nil {
			st.idx[scope] = map[string]stateIndexEntry{}
		}
		st.idx[scope][key] = stateIndexEntry{Rev: rec.Rev, Bytes: len(data), UpdatedAt: rec.UpdatedAt, UpdatedBy: rec.UpdatedBy}
		st.bytes[scope] += int64(len(data))
		return nil
	})
}

func (st *stateStore) path(scope, key string) string {
	return filepath.Join(st.dir, stateScopeDir(scope), filepath.FromSlash(key)+".json")
}

// read returns one record. Caller holds no lock; this only touches the file.
func (st *stateStore) read(scope, key string) (stateRecord, bool, error) {
	data, err := os.ReadFile(st.path(scope, key))
	if os.IsNotExist(err) {
		return stateRecord{}, false, nil
	}
	if err != nil {
		return stateRecord{}, false, err
	}
	var rec stateRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return stateRecord{}, false, fmt.Errorf("stored value for %s/%s is not readable: %v", scope, key, err)
	}
	rec.Scope, rec.Key = scope, key
	return rec, true, nil
}

// writeFile is the atomic write: temp file in the same directory, fsync, then
// rename. A crash mid-write leaves either the old value or the new one.
func writeStateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// stateErr carries the status a store refusal should be reported with.
type stateErr struct {
	status int
	msg    string
}

func (e *stateErr) Error() string { return e.msg }

// put writes rec under the store lock, enforcing the scope quotas. The index
// is only updated after the rename succeeded.
func (st *stateStore) put(rec stateRecord) (stateRecord, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.loaded {
		if err := st.load(); err != nil {
			return stateRecord{}, &stateErr{http.StatusInternalServerError, err.Error()}
		}
		st.loaded = true
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return stateRecord{}, &stateErr{http.StatusBadRequest, "value is not representable as JSON: " + err.Error()}
	}
	rec.Bytes = len(data)
	if rec.Bytes > stateValueMaxBytes {
		return stateRecord{}, &stateErr{http.StatusRequestEntityTooLarge,
			fmt.Sprintf("value is %d bytes; the limit is %d. Keep state small — long text belongs in the memory repo", rec.Bytes, stateValueMaxBytes)}
	}
	keys := st.idx[rec.Scope]
	_, exists := keys[rec.Key]
	if !exists && len(keys) >= stateScopeMaxKeys {
		return stateRecord{}, &stateErr{http.StatusInsufficientStorage,
			fmt.Sprintf("scope %s already holds %d keys (limit %d); archive what you no longer need", rec.Scope, len(keys), stateScopeMaxKeys)}
	}
	prev := int64(0)
	if exists {
		prev = int64(keys[rec.Key].Bytes)
	}
	if st.bytes[rec.Scope]-prev+int64(rec.Bytes) > stateScopeMaxBytes {
		return stateRecord{}, &stateErr{http.StatusInsufficientStorage,
			fmt.Sprintf("scope %s is full (%d bytes, limit %d); archive what you no longer need", rec.Scope, st.bytes[rec.Scope], stateScopeMaxBytes)}
	}
	if err := writeStateFile(st.path(rec.Scope, rec.Key), data); err != nil {
		return stateRecord{}, &stateErr{http.StatusInternalServerError, "write failed: " + err.Error()}
	}
	if st.idx[rec.Scope] == nil {
		st.idx[rec.Scope] = map[string]stateIndexEntry{}
	}
	st.idx[rec.Scope][rec.Key] = stateIndexEntry{Rev: rec.Rev, Bytes: rec.Bytes, UpdatedAt: rec.UpdatedAt, UpdatedBy: rec.UpdatedBy}
	st.bytes[rec.Scope] = st.bytes[rec.Scope] - prev + int64(rec.Bytes)
	return rec, nil
}

// list returns the index entries whose key starts with prefix, sorted by key.
func (st *stateStore) list(scope, prefix string) ([]stateIndexEntry, []string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.loaded {
		if err := st.load(); err != nil {
			return nil, nil, err
		}
		st.loaded = true
	}
	var keys []string
	for k := range st.idx[scope] {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]stateIndexEntry, 0, len(keys))
	for _, k := range keys {
		out = append(out, st.idx[scope][k])
	}
	return out, keys, nil
}

// archive moves a key under .archive/ and drops it from the index. Nothing is
// ever removed from disk: a "deleted" value can still be read by the operator.
func (st *stateStore) archive(scope, key string) (string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.loaded {
		if err := st.load(); err != nil {
			return "", err
		}
		st.loaded = true
	}
	src := st.path(scope, key)
	if _, err := os.Stat(src); err != nil {
		if os.IsNotExist(err) {
			return "", os.ErrNotExist
		}
		return "", err
	}
	dst := filepath.Join(st.dir, stateScopeDir(scope), ".archive",
		filepath.FromSlash(key)+"."+fmt.Sprintf("%d", time.Now().UTC().Unix())+".json")
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	if err := os.Rename(src, dst); err != nil {
		return "", err
	}
	if e, ok := st.idx[scope][key]; ok {
		st.bytes[scope] -= int64(e.Bytes)
		delete(st.idx[scope], key)
	}
	rel, err := filepath.Rel(st.dir, dst)
	if err != nil {
		return dst, nil
	}
	return filepath.ToSlash(rel), nil
}

// stateScopeAllowed is the whole authorization rule: your own app scope, or
// shared. There is no third case.
func stateScopeAllowed(scope, app string) bool {
	return scope == stateSharedScope || scope == "app:"+app
}

type stateWriteReq struct {
	Scope       string           `json:"scope"`
	Key         string           `json:"key"`
	Value       *json.RawMessage `json:"value"`
	Entry       *json.RawMessage `json:"entry"`
	ExpectedRev *int             `json:"expected_rev"`
}

// handleState is the single /state endpoint: GET reads, PUT replaces, POST
// appends to an array, DELETE archives.
func (s *server) handleState(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, hash, tokScope, ok := s.authenticateHash(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, http.StatusUnauthorized, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	src, registered := s.cfg.sourceForRequest(hash)
	if !registered {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, http.StatusForbidden, "state source-unregistered")
		writeErrID(w, rid, http.StatusForbidden,
			"state needs a source-registered token: the operator must add a line \"<sha256-hex> <app> [device]\" to the token sources file and reload")
		return
	}
	si := sessionFrom(r.Context())
	actor := stateActor{App: src.App, Device: src.Device, Session: si.sessionOrEmpty()}

	st, err := s.cfg.stateStore()
	if err != nil {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, http.StatusInternalServerError, "state unavailable")
		writeErrID(w, rid, http.StatusInternalServerError, "state is unavailable: "+err.Error())
		return
	}

	q := r.URL.Query()
	scope := strings.TrimSpace(q.Get("scope"))
	key := strings.TrimSpace(q.Get("key"))
	var req stateWriteReq
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		if status, err := s.readJSONBody(r, &req); err != nil {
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
		scope = "app:" + src.App
	}
	if !stateScopeAllowed(scope, src.App) {
		s.cfg.audit(rid, fp, "-", r.Method, "/state/"+scope, http.StatusForbidden, "state scope-denied")
		writeErrID(w, rid, http.StatusForbidden,
			fmt.Sprintf("scope %q is not yours: you are %q, so you may use app:%s and shared", scope, src.App, src.App))
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.stateGet(w, rid, fp, st, scope, key, q.Get("prefix"))
	case http.MethodPut, http.MethodPost:
		if tokScope != scopeRW {
			s.cfg.audit(rid, fp, "-", r.Method, "/state/"+scope+"/"+key, http.StatusForbidden, "state write with "+string(tokScope))
			writeScopeErr(w, rid, tokScope, "writing state needs an rw token")
			return
		}
		s.stateWrite(w, rid, fp, st, scope, key, r.Method, req, actor)
	case http.MethodDelete:
		if tokScope != scopeRW {
			s.cfg.audit(rid, fp, "-", r.Method, "/state/"+scope+"/"+key, http.StatusForbidden, "state delete with "+string(tokScope))
			writeScopeErr(w, rid, tokScope, "archiving state needs an rw token")
			return
		}
		s.stateDelete(w, rid, fp, st, scope, key)
	default:
		writeErrID(w, rid, http.StatusMethodNotAllowed, "use GET, PUT, POST or DELETE on /state")
	}
}

func (s *server) stateGet(w http.ResponseWriter, rid, fp string, st *stateStore, scope, key, prefix string) {
	if key != "" {
		if err := validStateKey(key); err != nil {
			writeErrID(w, rid, http.StatusBadRequest, err.Error())
			return
		}
		rec, found, err := st.read(scope, key)
		if err != nil {
			s.cfg.audit(rid, fp, "-", "GET", "/state/"+scope+"/"+key, http.StatusInternalServerError, "state read-failed")
			writeErrID(w, rid, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			s.cfg.audit(rid, fp, "-", "GET", "/state/"+scope+"/"+key, http.StatusNotFound, "state miss")
			writeErrID(w, rid, http.StatusNotFound, fmt.Sprintf("no value at %s/%s", scope, key))
			return
		}
		s.cfg.audit(rid, fp, "-", "GET", "/state/"+scope+"/"+key, http.StatusOK, fmt.Sprintf("state bytes=%d rev=%d", rec.Bytes, rec.Rev))
		writeJSON(w, http.StatusOK, rec)
		return
	}
	entries, keys, err := st.list(scope, prefix)
	if err != nil {
		writeErrID(w, rid, http.StatusInternalServerError, "list failed: "+err.Error())
		return
	}
	out := make([]map[string]interface{}, 0, len(keys))
	for i, k := range keys {
		e := entries[i]
		out = append(out, map[string]interface{}{
			"key": k, "rev": e.Rev, "bytes": e.Bytes,
			"updated_at": e.UpdatedAt, "updated_by": e.UpdatedBy,
		})
	}
	s.cfg.audit(rid, fp, "-", "GET", "/state/"+scope, http.StatusOK, fmt.Sprintf("state list prefix=%q count=%d", prefix, len(out)))
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"scope": scope, "prefix": prefix, "count": len(out), "keys": out,
		"note": "values are not listed; GET /state?scope=..&key=.. for one value",
	})
}

func (s *server) stateWrite(w http.ResponseWriter, rid, fp string, st *stateStore, scope, key, method string, req stateWriteReq, actor stateActor) {
	if key == "" {
		writeErrID(w, rid, http.StatusBadRequest, "key is required")
		return
	}
	if err := validStateKey(key); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	prev, found, err := st.read(scope, key)
	if err != nil {
		writeErrID(w, rid, http.StatusInternalServerError, err.Error())
		return
	}
	curRev := 0
	if found {
		curRev = prev.Rev
	}
	if req.ExpectedRev != nil && *req.ExpectedRev != curRev {
		s.cfg.audit(rid, fp, "-", method, "/state/"+scope+"/"+key, http.StatusConflict,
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
		UpdatedBy: actor,
	}
	saved, err := st.put(rec)
	if err != nil {
		status := http.StatusInternalServerError
		var se *stateErr
		if errors.As(err, &se) {
			status = se.status
		}
		// The audit note carries the key and the status, never the value.
		s.cfg.audit(rid, fp, "-", method, "/state/"+scope+"/"+key, status, "state write-refused")
		writeErrID(w, rid, status, err.Error())
		return
	}
	s.cfg.audit(rid, fp, "-", method, "/state/"+scope+"/"+key, http.StatusOK,
		fmt.Sprintf("state bytes=%d rev=%d session=%s", saved.Bytes, saved.Rev, actor.Session))
	writeJSON(w, http.StatusOK, saved)
}

func (s *server) stateDelete(w http.ResponseWriter, rid, fp string, st *stateStore, scope, key string) {
	if key == "" {
		writeErrID(w, rid, http.StatusBadRequest, "key is required")
		return
	}
	if err := validStateKey(key); err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}
	rel, err := st.archive(scope, key)
	if errors.Is(err, os.ErrNotExist) {
		s.cfg.audit(rid, fp, "-", "DELETE", "/state/"+scope+"/"+key, http.StatusNotFound, "state miss")
		writeErrID(w, rid, http.StatusNotFound, fmt.Sprintf("no value at %s/%s", scope, key))
		return
	}
	if err != nil {
		s.cfg.audit(rid, fp, "-", "DELETE", "/state/"+scope+"/"+key, http.StatusInternalServerError, "state archive-failed")
		writeErrID(w, rid, http.StatusInternalServerError, "archive failed: "+err.Error())
		return
	}
	s.cfg.audit(rid, fp, "-", "DELETE", "/state/"+scope+"/"+key, http.StatusOK, "state archived")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"scope": scope, "key": key, "archived": true,
		"archive":    rel,
		"note":       "nothing is hard-deleted: the value was moved under .archive/ and the operator can still read it",
		"request_id": rid,
	})
}
