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
	"net/netip"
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
		rid := newRequestID()
		src := clientIP(r, s.cfg.TrustXFF)

		id, hash, ok := s.authenticate(r)
		if !ok {
			fp := "-"
			if hash != "" {
				fp = fingerprint(hash)
				// Only a presented credential counts: git's first request
				// carries none while it waits for the challenge.
				s.guard.fail(r, fp, "unregistered token")
			}
			s.audit(rid, "", r.Method, r.URL.Path, http.StatusForbidden, "unregistered-token fp="+fp+" src="+src)
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"error":      "this token is not registered as an APP",
				"why":        "every capability in this service belongs to a registered APP; an unknown token gets nothing",
				"how":        "ask the operator for a token issued by POST /admin/token/issue, then call GET /about to confirm you.app",
				"token_fp":   fp,
				"request_id": rid,
			})
			return
		}

		if addr, err := netip.ParseAddr(src); err == nil && !id.allowsAddr(addr) {
			s.guard.fail(r, fingerprint(hash), "source address outside the allowlist")
			s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusForbidden, "ip-not-allowed src="+src)
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"error":      "this APP may not be used from this source address",
				"app":        id.App,
				"source":     src,
				"allow":      rolesOrEmpty(id.Allow),
				"how":        "the operator set a source-IP allowlist for this APP; run from an allowed network or ask them to widen it",
				"request_id": rid,
			})
			return
		}

		ctx := context.WithValue(r.Context(), identityKey{}, id)
		ctx = context.WithValue(ctx, ridKey{}, rid)
		next(w, r.WithContext(ctx))
	}
}

// requireCapabilities is requireIdentity plus a capability check against a
// set. /ops needs ops or admin; /admin needs admin only.
func (s *server) requireCapabilities(allowed []capability, next http.HandlerFunc) http.HandlerFunc {
	return s.requireIdentity(func(w http.ResponseWriter, r *http.Request) {
		id, _ := identityFrom(r.Context())
		for _, c := range allowed {
			if id.Cap == c {
				next(w, r)
				return
			}
		}
		rid, _ := r.Context().Value(ridKey{}).(string)
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusForbidden, "capability "+string(id.Cap)+" not in "+capList(allowed))
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"error":      fmt.Sprintf("this call needs one of %s; you are %q", capList(allowed), id.Cap),
			"app":        id.App,
			"capability": string(id.Cap),
			"request_id": rid,
		})
	})
}

func (s *server) requireCapability(c capability, next http.HandlerFunc) http.HandlerFunc {
	return s.requireCapabilities([]capability{c}, next)
}

func capList(caps []capability) string {
	names := make([]string, 0, len(caps))
	for _, c := range caps {
		names = append(names, string(c))
	}
	return strings.Join(names, ", ")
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
