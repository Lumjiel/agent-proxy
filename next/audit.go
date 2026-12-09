// audit.go — one JSON line per request, written where the caller cannot reach
// it (issue #59). The log lives on the server; an APP only ever holds an API
// token, so it cannot rewrite its own history.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type ridKey struct{}

// newRequestID is short enough to paste into a bug report and unique enough
// to correlate the proxy's line with anything the caller logs.
func newRequestID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%012x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// auditLog appends records under a mutex: concurrent requests must not
// interleave half-lines.
type auditLog struct {
	mu sync.Mutex
	f  *os.File
}

func openAudit(path string) (*auditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &auditLog{f: f}, nil
}

func (a *auditLog) write(rec map[string]interface{}) {
	if a == nil || a.f == nil {
		return
	}
	rec["ts"] = time.Now().UTC().Format(time.RFC3339)
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	a.mu.Lock()
	_, _ = a.f.Write(append(b, '\n'))
	a.mu.Unlock()
}

func (a *auditLog) close() {
	if a != nil && a.f != nil {
		_ = a.f.Close()
	}
}

// audit records one request. app is "" for a token nobody registered.
func (s *server) audit(rid, app, method, path string, status int, note string) {
	rec := map[string]interface{}{
		"rid":    rid,
		"app":    app,
		"method": method,
		"path":   path,
		"status": status,
	}
	if note != "" {
		rec["note"] = note
	}
	s.log.write(rec)
}

// auditAuth is audit plus the ticket kind ("root" | "session") and the ticket
// fingerprint (fp8). The plaintext never appears; these two fields are the
// only proof an audit line carries about which credential was used.
func (s *server) auditAuth(rid, app, method, path string, status int, note, ticket, fp string) {
	rec := map[string]interface{}{
		"rid":    rid,
		"app":    app,
		"method": method,
		"path":   path,
		"status": status,
		"ticket": ticket,
		"fp":     fp,
	}
	if note != "" {
		rec["note"] = note
	}
	s.log.write(rec)
}

// readAllLimited reads a body, refusing anything above limit with 413 rather
// than silently truncating it.
func readAllLimited(r *http.Request, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %v", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("request body is larger than the limit of %d bytes", limit)
	}
	return body, nil
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeErrID is writeErr plus the request id every error carries, so a failure
// can be found in the audit log without guessing.
func writeErrID(w http.ResponseWriter, rid string, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg, "request_id": rid})
}

// oneLine flattens text that must never break a log line or a source stamp.
func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
