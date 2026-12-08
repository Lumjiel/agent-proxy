package main

import (
	"bytes"
	"net/http"
	"sync"
	"time"
)

// idempotency.go — deduplicates retry-after-timeout on the two write
// endpoints. A client that sends "Idempotency-Key: <id>" gets the first
// response replayed on any repeat within the TTL, so a network timeout retry
// cannot append a journal line twice or commit twice.
//
// /append is read-append-write: without this, a lost response plus one retry
// duplicates the line, and nothing downstream can tell the copies apart.
// In-memory only — a restart loses the table, but the platform's sha check
// still prevents silent overwrites on /commit.
//
// Three things the first version (on main, removed with the git rewrite) got
// wrong and are fixed here:
//   - the key was path+id only, so ANY token could replay another agent's
//     response body by guessing an id; the key is now scoped by the presented
//     token's fingerprint;
//   - failures were cached too, so a transient 502 was replayed for ten
//     minutes instead of being retried; only 2xx is stored;
//   - the stored body was unbounded.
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

const (
	idemTTL     = 10 * time.Minute
	idemMax     = 500
	idemMaxBody = 64 * 1024
	idemMaxKey  = 200
)

func newIdemStore() *idemStore {
	return &idemStore{ttl: idemTTL, max: idemMax, data: map[string]idemEntry{}}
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
// ResponseWriter. Only used for the idempotent write endpoints.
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

// presentedToken returns the credential the client sent, without validating it
// (validation stays in the handlers, so a bad token is still counted and
// answered exactly once).
func presentedToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); len(h) > 7 && (h[:7] == "Bearer " || h[:7] == "bearer ") {
		return h[7:]
	}
	if u, p, ok := r.BasicAuth(); ok {
		if p != "" {
			return p
		}
		return u
	}
	return r.URL.Query().Get("token")
}

// idemMiddleware replays cached responses for retried write requests.
func idemMiddleware(store *idemStore, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("Idempotency-Key")
		if id == "" || len(id) > idemMaxKey || r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		switch r.URL.Path {
		case "/commit", "/append":
		default:
			next.ServeHTTP(w, r)
			return
		}
		token := presentedToken(r)
		if token == "" {
			next.ServeHTTP(w, r) // no credential to scope by; the handler answers 401
			return
		}
		key := fingerprint(token) + "|" + r.URL.Path + "|" + id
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
		// Only a success is worth remembering: caching a failure would make a
		// retry replay the failure instead of trying again.
		if cw.status/100 != 2 || cw.buf.Len() > idemMaxBody {
			return
		}
		store.put(key, idemEntry{
			status: cw.status,
			header: cw.Header().Clone(),
			body:   append([]byte(nil), cw.buf.Bytes()...),
		})
	})
}
