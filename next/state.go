// state.go — the key/value store layer 3 is built on (issue #61).
//
// Two scopes and nothing else:
//
//	shared      every registered APP may read and write
//	app:<app>   private to that APP
//
// Rules that matter more than the features:
//   - values never reach the audit log; only scope, key, bytes and status do;
//   - nothing is hard-deleted: DELETE moves the file under .archive/;
//   - writes are atomic (temp file + fsync + rename) and carry a revision, so
//     two APPs cannot silently overwrite each other — a stale expected_rev is
//     a 409, never a blind overwrite;
//   - layer 3 needs no new endpoint for a new kind of collaboration data: a
//     new block is a new key convention in the shared scope.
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

// stateActor is who wrote a value. The server fills it in from the token; a
// client cannot claim it.
type stateActor struct {
	App string `json:"app"`
}

// stateRecord is one stored value as written to disk and returned.
type stateRecord struct {
	Scope     string          `json:"scope"`
	Key       string          `json:"key"`
	Value     json.RawMessage `json:"value"`
	Rev       int             `json:"rev"`
	Bytes     int             `json:"bytes"`
	UpdatedAt string          `json:"updated_at"`
	UpdatedBy stateActor      `json:"updated_by"`
}

// stateIndexEntry is what the store keeps in memory per key. ExpiresAt is
// derived from the stored value's optional `expires_at` field (issue #63): it
// lives only in the index, so knowing whether a value went stale never
// rewrites or removes the value itself.
type stateIndexEntry struct {
	Rev       int
	Bytes     int
	UpdatedAt string
	UpdatedBy stateActor
	ExpiresAt time.Time
	HasExpiry bool
}

// indexEntryOf builds the in-memory index entry for a record, including the
// expiry derived from the value.
func indexEntryOf(rec stateRecord, size int) stateIndexEntry {
	e := stateIndexEntry{Rev: rec.Rev, Bytes: size, UpdatedAt: rec.UpdatedAt, UpdatedBy: rec.UpdatedBy}
	if t, ok := expiryOf(rec.Value); ok {
		e.ExpiresAt, e.HasExpiry = t, true
	}
	return e
}

// stale reports whether an entry's own expiry has passed. It is computed at
// read time; the proxy runs no timers, so nothing is deleted or rewritten.
func (e stateIndexEntry) stale(now time.Time) bool {
	return e.HasExpiry && now.After(e.ExpiresAt)
}

// expiryOf reads the optional `expires_at` (RFC3339) of a stored value.
// Only an object can carry it; an array value (an append-only log or a
// knowledge topic) never goes stale as a whole.
func expiryOf(raw json.RawMessage) (time.Time, bool) {
	var v struct {
		ExpiresAt string `json:"expires_at"`
	}
	if json.Unmarshal(raw, &v) != nil || v.ExpiresAt == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, v.ExpiresAt)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

type stateStore struct {
	dir string

	mu     sync.Mutex
	idx    map[string]map[string]stateIndexEntry // scope -> key -> entry
	bytes  map[string]int64                      // scope -> bytes on disk
	loaded bool
}

// stateErr carries the status a store refusal should be reported with.
type stateErr struct {
	status int
	msg    string
}

func (e *stateErr) Error() string { return e.msg }

func newStateStore(dir string) (*stateStore, error) {
	st := &stateStore{
		dir:   dir,
		idx:   map[string]map[string]stateIndexEntry{},
		bytes: map[string]int64{},
	}
	if err := st.load(); err != nil {
		return nil, err
	}
	st.loaded = true
	return st, nil
}

// scopeDir maps a scope to its directory: "shared" or "app/<app>".
func stateScopeDir(scope string) string {
	if scope == stateSharedScope {
		return stateSharedScope
	}
	return filepath.Join("app", strings.TrimPrefix(scope, "app:"))
}

// stateScopeAllowed is the whole authorization rule: your own APP scope, or
// shared. There is no third case.
func stateScopeAllowed(scope, app string) bool {
	return scope == stateSharedScope || scope == "app:"+app
}

func (st *stateStore) path(scope, key string) string {
	return filepath.Join(st.dir, stateScopeDir(scope), filepath.FromSlash(key)+".json")
}

// load rebuilds the index from disk. Anything under a dot-directory (the
// archive, temp files) and anything that is not a .json file is skipped, and
// one unreadable file must not stop the server.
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
		if info.IsDir() || !strings.HasSuffix(rel, ".json") || len(segs) < 2 {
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
			return nil
		}
		if st.idx[scope] == nil {
			st.idx[scope] = map[string]stateIndexEntry{}
		}
		st.idx[scope][key] = indexEntryOf(rec, len(data))
		st.bytes[scope] += int64(len(data))
		return nil
	})
}

// read returns one record. It only touches the file.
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

// writeStateFile is the atomic write: temp file in the same directory, fsync,
// then rename. A crash mid-write leaves either the old value or the new one.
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

func (st *stateStore) ensureLoadedLocked() error {
	if st.loaded {
		return nil
	}
	if err := st.load(); err != nil {
		return err
	}
	st.loaded = true
	return nil
}

// put writes rec under the store lock, enforcing the scope quotas. The index
// is only updated after the rename succeeded.
func (st *stateStore) put(rec stateRecord) (stateRecord, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.putLocked(rec)
}

// create writes rec only when the key does not exist yet. It is the
// "must not exist" primitive the atomic claim of issue #61 is built on: the
// check and the write happen under one lock, so exactly one caller wins.
func (st *stateStore) create(rec stateRecord) (stateRecord, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := st.ensureLoadedLocked(); err != nil {
		return stateRecord{}, false, &stateErr{http.StatusInternalServerError, err.Error()}
	}
	if _, exists := st.idx[rec.Scope][rec.Key]; exists {
		return stateRecord{}, false, nil
	}
	saved, err := st.putLocked(rec)
	if err != nil {
		return stateRecord{}, false, err
	}
	return saved, true, nil
}

func (st *stateStore) putLocked(rec stateRecord) (stateRecord, error) {
	if err := st.ensureLoadedLocked(); err != nil {
		return stateRecord{}, &stateErr{http.StatusInternalServerError, err.Error()}
	}
	// The stored record carries its own size, so it is encoded until the size
	// it reports matches the encoded length. Without this every file on disk
	// would claim "bytes": 0, and a single re-encode would still be off by the
	// digits the size itself adds.
	data, err := json.Marshal(rec)
	if err != nil {
		return stateRecord{}, &stateErr{http.StatusBadRequest, "value is not representable as JSON: " + err.Error()}
	}
	rec.Bytes = len(data)
	for i := 0; i < 4; i++ {
		if data, err = json.Marshal(rec); err != nil {
			return stateRecord{}, &stateErr{http.StatusBadRequest, "value is not representable as JSON: " + err.Error()}
		}
		if len(data) == rec.Bytes {
			break
		}
		rec.Bytes = len(data)
	}
	if rec.Bytes != len(data) {
		return stateRecord{}, &stateErr{http.StatusInternalServerError, "could not settle the stored size"}
	}
	if rec.Bytes > stateValueMaxBytes {
		return stateRecord{}, &stateErr{http.StatusRequestEntityTooLarge,
			fmt.Sprintf("value is %d bytes; the limit is %d. Keep state small — long text belongs in the repository", rec.Bytes, stateValueMaxBytes)}
	}
	keys := st.idx[rec.Scope]
	prev, exists := keys[rec.Key]
	if !exists && len(keys) >= stateScopeMaxKeys {
		return stateRecord{}, &stateErr{http.StatusInsufficientStorage,
			fmt.Sprintf("scope %s already holds %d keys (limit %d); archive what you no longer need", rec.Scope, len(keys), stateScopeMaxKeys)}
	}
	prevBytes := int64(0)
	if exists {
		prevBytes = int64(prev.Bytes)
	}
	if st.bytes[rec.Scope]-prevBytes+int64(rec.Bytes) > stateScopeMaxBytes {
		return stateRecord{}, &stateErr{http.StatusInsufficientStorage,
			fmt.Sprintf("scope %s is full (%d bytes, limit %d); archive what you no longer need", rec.Scope, st.bytes[rec.Scope], stateScopeMaxBytes)}
	}
	if err := writeStateFile(st.path(rec.Scope, rec.Key), data); err != nil {
		return stateRecord{}, &stateErr{http.StatusInternalServerError, "write failed: " + err.Error()}
	}
	if st.idx[rec.Scope] == nil {
		st.idx[rec.Scope] = map[string]stateIndexEntry{}
	}
	st.idx[rec.Scope][rec.Key] = indexEntryOf(rec, len(data))
	st.bytes[rec.Scope] = st.bytes[rec.Scope] - prevBytes + int64(rec.Bytes)
	return rec, nil
}

// list returns the keys under prefix, sorted, with their index entries.
func (st *stateStore) list(scope, prefix string) ([]string, []stateIndexEntry, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := st.ensureLoadedLocked(); err != nil {
		return nil, nil, err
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
	return keys, out, nil
}

// archive moves a key under .archive/ and drops it from the index. Nothing is
// ever removed from disk: a "deleted" value can still be read by the operator.
func (st *stateStore) archive(scope, key string) (string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := st.ensureLoadedLocked(); err != nil {
		return "", err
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
