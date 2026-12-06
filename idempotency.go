package main

import (
	"bytes"
	"net/http"
	"sync"
	"time"
)

// idempotency.go — deduplicates retry-after-timeout on write endpoints
// (issue #26 proposal §4). A client that sends Idempotency-Key: <id> gets the
// cached first response replayed on any repeat within the TTL, so a network
// timeout retry cannot create a second commit. In-memory only: a process
// restart loses the table, but the platform's sha/409 check still prevents
// silent overwrites (the documented fallback).
type idemEntry struct {
	status  int
	header  http.Header
	body    []byte
	created time.Time
}

type idemStore struct {
	mu    sync.Mutex
	ttl   time.Duration
	max   int
	data  map[string]idemEntry
	order []string
}

func newIdemStore() *idemStore {
	return &idemStore{ttl: 10 * time.Minute, max: 500, data: map[string]idemEntry{}}
}

func (st *idemStore) get(key string) (idemEntry, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e, ok := st.data[key]
	if !ok {
		return idemEntry{}, false
	}
	if time.Since(e.created) > st.ttl {
		delete(st.data, key)
		return idemEntry{}, false
	}
	return e, true
}

func (st *idemStore) put(key string, e idemEntry) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, exists := st.data[key]; exists {
		return
	}
	e.created = time.Now()
	st.data[key] = e
	st.order = append(st.order, key)
	for len(st.order) > st.max {
		old := st.order[0]
		st.order = st.order[1:]
		delete(st.data, old)
	}
}

// captureWriter records status/headers/body while forwarding to the real
// ResponseWriter. Only used for idempotent write endpoints.
type captureWriter struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (cw *captureWriter) WriteHeader(code int) {
	cw.status = code
	cw.ResponseWriter.WriteHeader(code)
}

func (cw *captureWriter) Write(b []byte) (int, error) {
	if cw.status == 0 {
		cw.status = http.StatusOK
	}
	cw.buf.Write(b)
	return cw.ResponseWriter.Write(b)
}

// idemMiddleware replays cached responses for retried write requests.
// Keys are scoped by endpoint path + the client-supplied id so the same id
// on /commit and /append cannot collide.
func idemMiddleware(store *idemStore, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("Idempotency-Key")
		if id == "" || r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		// Only the mutating endpoints are deduplicated.
		switch r.URL.Path {
		case "/commit", "/append", "/batch-commit":
		default:
			next.ServeHTTP(w, r)
			return
		}
		key := r.URL.Path + "|" + id
		if e, ok := store.get(key); ok {
			for k, vals := range e.header {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.Header().Set("X-Idempotent-Replay", "1")
			w.WriteHeader(e.status)
			_, _ = w.Write(e.body)
			return
		}
		cw := &captureWriter{ResponseWriter: w}
		next.ServeHTTP(cw, r)
		if cw.status == 0 {
			cw.status = http.StatusOK
		}
		store.put(key, idemEntry{status: cw.status, header: cw.Header().Clone(), body: append([]byte(nil), cw.buf.Bytes()...)})
	})
}
