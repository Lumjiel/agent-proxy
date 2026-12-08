// auth.go — token → identity, and the one rule that follows from it: a token
// nobody registered gets nothing (issue #59).
//
// The token is accepted from the Authorization header only — Bearer, or Basic
// where the password is the token (that is how git sends it). A token in the
// query string is refused outright: it would end up in proxy logs, browser
// history and referrers.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type identityKey struct{}

// identityFrom reads the resolved identity out of a request context.
func identityFrom(ctx context.Context) (identity, bool) {
	id, ok := ctx.Value(identityKey{}).(identity)
	return id, ok
}

// tokenFromRequest returns the presented token, or "" when there is none.
// A token in the query string is not a token: it is a leak.
func tokenFromRequest(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	if u, p, ok := r.BasicAuth(); ok {
		if p != "" {
			return p
		}
		return u
	}
	return ""
}

// newToken mints an APP token. 32 random bytes, URL-safe, no padding: it is
// pasted into agent configs and git remotes, so it must survive both.
func newToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// authenticate resolves the caller. An unknown token is not an error here —
// the caller decides what an unregistered token may do (only /health and
// /about answer it, and /about says plainly that it is unregistered).
func (s *server) authenticate(r *http.Request) (identity, string, bool) {
	tok := tokenFromRequest(r)
	if tok == "" {
		return identity{}, "", false
	}
	hash := hashToken(tok)
	if id, ok := s.reg.lookup(hash); ok {
		return id, hash, true
	}
	if s.adminHash != "" && hash == s.adminHash {
		return identity{App: "admin", Cap: capAdmin}, hash, true
	}
	return identity{}, hash, false
}

// requireIdentity wraps a handler that needs a registered APP. An
// unregistered or missing token gets 403 with the reason and the fix, never a
// bare 401 that reads like "your token expired, retry".
func (s *server) requireIdentity(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, hash, ok := s.authenticate(r)
		if !ok {
			rid := newRequestID()
			fp := "-"
			if hash != "" {
				fp = fingerprint(hash)
			}
			s.audit(rid, "", r.Method, r.URL.Path, http.StatusForbidden, "unregistered-token fp="+fp)
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"error":      "this token is not registered as an APP",
				"why":        "every capability in this service belongs to a registered APP; an unknown token gets nothing",
				"how":        "ask the operator for a token issued by POST /admin/token/issue, then call GET /about to confirm you.app",
				"token_fp":   fp,
				"request_id": rid,
			})
			return
		}
		rid := newRequestID()
		ctx := context.WithValue(r.Context(), identityKey{}, id)
		ctx = context.WithValue(ctx, ridKey{}, rid)
		next(w, r.WithContext(ctx))
	}
}

// requireCapability is requireIdentity plus a capability check.
func (s *server) requireCapability(c capability, next http.HandlerFunc) http.HandlerFunc {
	return s.requireIdentity(func(w http.ResponseWriter, r *http.Request) {
		id, _ := identityFrom(r.Context())
		if id.Cap != c {
			rid, _ := r.Context().Value(ridKey{}).(string)
			s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusForbidden, "capability "+string(id.Cap)+" < "+string(c))
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"error":      fmt.Sprintf("this call needs the %q capability; you are %q", c, id.Cap),
				"app":        id.App,
				"capability": string(id.Cap),
				"request_id": rid,
			})
			return
		}
		next(w, r)
	})
}

// readJSONBody decodes a JSON body with a size limit, so an oversized body is
// refused as 413 instead of being cut into a confusing "invalid json".
func (s *server) readJSONBody(r *http.Request, v interface{}) (int, error) {
	body, err := readAllLimited(r, s.cfg.MaxBody)
	if err != nil {
		return http.StatusRequestEntityTooLarge, err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid json: %v", err)
	}
	return 0, nil
}
