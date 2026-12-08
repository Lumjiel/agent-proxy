package main

// session.go — server-minted session identity (issue #53).
//
// One token per app, handed out once by the operator. A session is something
// the agent asks for when a conversation starts: the server signs it, so a
// session id can neither be invented nor carried over to another app, and the
// operator never has to issue a token per session.
//
// What a session does and does not prove:
//   - it proves these calls came from the same minted session (strong: HMAC);
//   - it proves the app, because the id is bound to the app the token resolves
//     to and a mismatch is refused;
//   - it does NOT prove which model or which process made the call — nothing
//     the server can observe would, so that stays an unverified claim.
//
// A missing, invalid, expired or mismatched session is never an error: the
// call goes through and is recorded as `session: none` with the reason. The
// git relay cannot send custom headers at all, so refusing there would break
// clone and push; making the gap visible beats hiding it.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	sessionHeader = "X-Agent-Session"
	sessionPrefix = "s1"
	// sessionState* are the reasons recorded in the audit log.
	sessionOK       = "ok"
	sessionMissing  = "missing"
	sessionInvalid  = "invalid"
	sessionExpired  = "expired"
	sessionMismatch = "mismatch"
)

type sessionKey struct{}

// sessionInfo is what the middleware worked out about this request.
type sessionInfo struct {
	App   string
	Short string // 8 hex chars, safe to put in a source line or a log
	State string
}

func (si sessionInfo) ok() bool { return si.State == sessionOK }

// sessionOrEmpty is the short id when the session verified, and "" otherwise:
// an unverified session must never reach a source line or a trailer.
func (si sessionInfo) sessionOrEmpty() string {
	if si.ok() {
		return si.Short
	}
	return ""
}

// sessionFrom reads the middleware's verdict out of a request context. A
// context without one (tests calling handlers directly) reads as "missing".
func sessionFrom(ctx context.Context) sessionInfo {
	if v, ok := ctx.Value(sessionKey{}).(sessionInfo); ok {
		return v
	}
	return sessionInfo{State: sessionMissing}
}

// sessionSig is the HMAC over the encoded payload. The secret never leaves
// the server, so a client cannot mint or edit a session id.
func (c *config) sessionSig(enc string) string {
	m := hmac.New(sha256.New, []byte(c.SessionSecret))
	m.Write([]byte(enc))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// mintSession returns a signed id for app, plus its validity window.
func (c *config) mintSession(app string, now time.Time) (id string, issued, expires time.Time, err error) {
	if c.SessionSecret == "" {
		return "", time.Time{}, time.Time{}, errors.New("sessions are disabled: SESSION_SECRET is not set")
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", time.Time{}, time.Time{}, err
	}
	issued = now.UTC()
	expires = issued.Add(c.SessionTTL)
	payload := app + "|" + strconv.FormatInt(issued.Unix(), 10) + "|" + hex.EncodeToString(nonce[:])
	enc := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return sessionPrefix + "." + enc + "." + c.sessionSig(enc), issued, expires, nil
}

// verifySession checks the signature, the app binding and the age, and
// returns the short id plus the reason when it refuses.
func (c *config) verifySession(id, app string, now time.Time) (short, state string) {
	if c.SessionSecret == "" {
		return "", sessionInvalid
	}
	parts := strings.Split(id, ".")
	if len(parts) != 3 || parts[0] != sessionPrefix {
		return "", sessionInvalid
	}
	if !hmac.Equal([]byte(c.sessionSig(parts[1])), []byte(parts[2])) {
		return "", sessionInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", sessionInvalid
	}
	f := strings.Split(string(raw), "|")
	if len(f) != 3 || len(f[2]) < 8 {
		return "", sessionInvalid
	}
	if f[0] != app {
		return "", sessionMismatch
	}
	ts, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return "", sessionInvalid
	}
	if now.Unix() > ts+int64(c.SessionTTL/time.Second) {
		return "", sessionExpired
	}
	return f[2][:8], sessionOK
}

// handleSession mints a session for the calling app. A token with no
// registered source has no app to bind a session to, so it gets 403 — the
// same rule issue and PR creation already follow.
func (s *server) handleSession(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	fp, hash, scope, ok := s.authenticateHash(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, http.StatusUnauthorized, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		writeErrID(w, rid, http.StatusMethodNotAllowed, "use POST /session")
		return
	}
	src, registered := s.cfg.sourceForRequest(hash)
	if !registered {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, http.StatusForbidden, "source-unregistered")
		writeErrID(w, rid, http.StatusForbidden,
			"a session needs a source-registered token: the operator must add a line \"<sha256-hex> <app> [device]\" to the token sources file and reload")
		return
	}
	id, issued, expires, err := s.cfg.mintSession(src.App, time.Now())
	if err != nil {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, http.StatusServiceUnavailable, "session-unavailable")
		writeErrID(w, rid, http.StatusServiceUnavailable, err.Error())
		return
	}
	short, _ := s.cfg.verifySession(id, src.App, time.Now())
	s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, http.StatusOK, "session="+short)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id": id,
		"session":    short,
		"app":        src.App,
		"device":     src.Device,
		"scope":      string(scope),
		"issued_at":  issued.Format(time.RFC3339),
		"expires_at": expires.Format(time.RFC3339),
		"how_to_use": "send it as " + sessionHeader + " on every call; it is signed by the server, so do not edit it and do not reuse another app's",
		"request_id": rid,
	})
}

// sessionMiddleware resolves the session for the request and puts the verdict
// in the context. It deliberately uses the side-effect-free token lookup: the
// handler still authenticates once and counts failures itself.
func sessionMiddleware(s *server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := sessionInfo{State: sessionMissing}
		if id := strings.TrimSpace(r.Header.Get(sessionHeader)); id != "" {
			info = sessionInfo{State: sessionInvalid}
			if token := bearerToken(r); token != "" {
				if _, found := s.cfg.tokenScopeOf(token); found {
					if src, reg := s.cfg.sourceForRequest(hashToken(token)); reg {
						short, state := s.cfg.verifySession(id, src.App, time.Now())
						info = sessionInfo{App: src.App, Short: short, State: state}
					}
				}
			}
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), sessionKey{}, info)))
		// Only sessions that were actually presented are worth a line of
		// their own: the git relay never sends one, and logging every such
		// request would double the audit volume for nothing.
		if info.State != sessionMissing {
			fp := ""
			if token := bearerToken(r); token != "" {
				fp = fingerprint(token)
			}
			s.cfg.audit(newRequestID(), fp, "-", r.Method, r.URL.Path, rec.status,
				"session="+sessionLabel(info))
		}
	})
}

// sessionLabel renders the audit note: the short id when it verified, the
// reason when it did not.
func sessionLabel(info sessionInfo) string {
	if info.ok() {
		return info.Short
	}
	return "none (" + info.State + ")"
}

// statusRecorder remembers the status code so the middleware can log it.
type statusRecorder struct {
	http.ResponseWriter
	status  int
	written bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if !sr.written {
		sr.status = code
		sr.written = true
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	sr.written = true
	return sr.ResponseWriter.Write(b)
}

// Flush and Unwrap keep the wrapper transparent: the git relay flushes
// packfiles and drives read/write deadlines through http.ResponseController,
// and both would silently stop working behind a bare wrapper.
func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter { return sr.ResponseWriter }
