package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	scopeRO  tokenScope = "ro"  // read-only: /read /batch-read /manifest, GET /proxy, git fetch
	scopeRW  tokenScope = "rw"  // read-write: everything, git push included
	scopeOPS tokenScope = "ops" // server ops only: /ops/*, nothing else
)

// bearerToken extracts a token for the scope-isolation pre-check without
// recording failures. Mirrors authenticateHash's extraction order.
func bearerToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	if u, p, ok := r.BasicAuth(); ok {
		if p != "" {
			return p
		}
		return u
	}
	return r.URL.Query().Get("token")
}

// scopeIsolation keeps the two credential classes apart: an ops token
// cannot call any repo/file endpoint, and a normal token cannot call /ops.
// Implemented as middleware so no individual handler has to remember it.
func scopeIsolation(s *server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isOps := strings.HasPrefix(r.URL.Path, "/ops/")
		if r.URL.Path == "/health" || r.URL.Path == "/about" || r.URL.Path == "/manifest" {
			next.ServeHTTP(w, r) // self-describing endpoints are open
			return
		}
		// Look up scope without the side effects of authenticateHash (which
		// counts auth failures) — the real handler does that once, properly.
		token := bearerToken(r)
		if token != "" {
			if scope, found := s.cfg.tokenScopeOf(token); found {
				if isOps && scope != scopeOPS {
					writeScopeErr(w, newRequestID(), scope, "server ops needs an ops-scoped token")
					return
				}
				if !isOps && scope == scopeOPS {
					writeScopeErr(w, newRequestID(), scope, "an ops token can only call /ops/* endpoints")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func newRequestID() string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
	return hex.EncodeToString(sum[:])[:12]
}

// apiVersionHeader stamps every response with the API version (issue #19).
// Policy: additive changes keep the number; removing or renaming an endpoint
// or a field bumps it. 2 = the endpoints that re-implemented git were removed.
func apiVersionHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Agent-Proxy-Api", "2")
		w.Header().Set("X-Agent-Proxy-Version", version)
		next.ServeHTTP(w, r)
	})
}

func fingerprint(token string) string {
	h := hashToken(token)
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

type server struct {
	cfg *config
}

func (s *server) authenticate(r *http.Request) (string, tokenScope, bool) {
	fp, _, scope, ok := s.authenticateHash(r)
	return fp, scope, ok
}

// authenticateHash also returns the token's full sha256 so callers can
// resolve the registered source identity (issue #30). Most handlers only
// need the fingerprint; /proxy and /git need attribution.
func (s *server) authenticateHash(r *http.Request) (fp, hash string, scope tokenScope, ok bool) {
	token := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
		token = strings.TrimSpace(h[7:])
	}
	if token == "" {
		// git sends "user:password"; the password is the proxy token (a URL of
		// the form https://<token>@host sends it as the username instead).
		if u, p, ok := r.BasicAuth(); ok {
			if p != "" {
				token = p
			} else {
				token = u
			}
		}
	}
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if token == "" {
		return "", "", "", false
	}
	hash = hashToken(token)
	scope, found := s.cfg.tokenScopeOf(token)
	if !found {
		fp = fingerprint(token)
		s.cfg.noteAuthFailure(r, fp)
		return fp, hash, "", false
	}
	return fingerprint(token), hash, scope, true
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeErrID returns a structured error: message + request id, and the id is
// mirrored into the X-Request-Id response header so callers can correlate
// with audit logs without the operator grepping them (issue #6).
func writeErrID(w http.ResponseWriter, rid string, status int, msg string) {
	w.Header().Set("X-Request-Id", rid)
	writeJSON(w, status, map[string]string{"error": msg, "request_id": rid})
}

// writeScopeErr is a 403 that names the token scope so a read-only token can
// self-diagnose instead of guessing between auth vs permission failures.
func writeScopeErr(w http.ResponseWriter, rid string, scope tokenScope, msg string) {
	w.Header().Set("X-Request-Id", rid)
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": msg, "scope": string(scope), "request_id": rid,
	})
}

// wrapUpstreamError keeps the upstream status code but guarantees the body
// carries request_id + a sanitized reason (issue #6). Upstream JSON bodies
// pass through with our fields injected; non-JSON bodies are wrapped.
func wrapUpstreamError(w http.ResponseWriter, rid string, upstreamStatus int, raw []byte) {
	w.Header().Set("X-Request-Id", rid)
	w.Header().Set("Content-Type", "application/json")
	var obj map[string]interface{}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &obj); err == nil && obj != nil {
		obj["upstream_status"] = upstreamStatus
		obj["request_id"] = rid
		w.WriteHeader(upstreamStatus)
		_ = json.NewEncoder(w).Encode(obj)
		return
	}
	w.WriteHeader(upstreamStatus)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error":           "upstream returned an error",
		"upstream_status": upstreamStatus,
		"reason":          string(raw),
		"request_id":      rid,
	})
}

// ParamMap accepts numbers/booleans as well as strings in query params;
// everything is coerced to string. Plain map[string]string would 400 on
// {"page": 1} which trips up agents constantly.
type ParamMap map[string]string

func (p *ParamMap) UnmarshalJSON(b []byte) error {
	raw := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	m := map[string]string{}
	for k, v := range raw {
		s := strings.TrimSpace(string(v))
		if strings.HasPrefix(s, "\"") {
			var str string
			if err := json.Unmarshal(v, &str); err != nil {
				return fmt.Errorf("param %q: %w", k, err)
			}
			m[k] = str
		} else {
			m[k] = s // numbers, booleans: keep literal text
		}
	}
	*p = m
	return nil
}
