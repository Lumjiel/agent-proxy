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
type kindKey struct{}
type fpKey struct{}

// identityFrom reads the resolved identity out of a request context.
func identityFrom(ctx context.Context) (identity, bool) {
	id, ok := ctx.Value(identityKey{}).(identity)
	return id, ok
}

// ticketKindFrom reads which ticket kind resolved the caller out of context.
func ticketKindFrom(ctx context.Context) string {
	if k, ok := ctx.Value(kindKey{}).(string); ok {
		return k
	}
	return ""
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

// authResult is what the unified resolver produces: the identity it resolved,
// the ticket kind ("root" or "session"), a reason for failure and whether the
// caller is accepted.
type authResult struct {
	id     identity
	hash   string
	kind   string
	reason string // "", "expired", "revoked", "unknown"
	ok     bool
}

// resolveToken is the single identity resolver both chains call. Root tickets
// hit the registry, session tickets hit the in-memory session table; an
// unmatched hash is checked against the revoked set (slice 2) before it is
// finally treated as unregistered. One identity model, not two parallel ones.
func (s *server) resolveToken(r *http.Request) authResult {
	tok := tokenFromRequest(r)
	if tok == "" {
		return authResult{}
	}
	hash := hashToken(tok)
	if id, ok := s.reg.lookup(hash); ok {
		return authResult{id: id, hash: hash, kind: "root", ok: true}
	}
	if s.adminHash != "" && hash == s.adminHash {
		return authResult{id: identity{App: "admin", Cap: capAdmin}, hash: hash, kind: "root", ok: true}
	}
	id, sessKind, reason, ok := s.sessions.lookup(hash)
	if ok {
		return authResult{id: id, hash: hash, kind: "session", ok: true}
	}
	if s.revoked.hit(hash) {
		return authResult{hash: hash, kind: "root", reason: "revoked", ok: false}
	}
	return authResult{hash: hash, kind: sessKind, reason: reason, ok: false}
}

// authenticate resolves the caller. An unknown token is not an error here —
// the caller decides what an unregistered token may do (only /health and
// /about answer it, and /about says plainly that it is unregistered).
func (s *server) authenticate(r *http.Request) (identity, string, bool) {
	res := s.resolveToken(r)
	return res.id, res.hash, res.ok
}

func authDeniedMessage(reason string) string {
	switch reason {
	case "expired":
		return "会话票已过期"
	case "revoked":
		return "这张票已被吊销"
	default:
		return "这张票未注册"
	}
}

// requireIdentity wraps a handler that needs a registered APP. An
// unregistered, revoked or expired ticket gets 401 with a specific reason;
// a capability mismatch stays 403 (that is a permission issue, not a bad
// credential).
func (s *server) requireIdentity(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rid := newRequestID()
		src := clientIP(r, s.cfg.TrustXFF)

		res := s.resolveToken(r)
		id, hash, ok := res.id, res.hash, res.ok
		if !ok {
			fp := "-"
			if hash != "" {
				fp = fingerprint(hash)
				// Only a presented credential counts: git's first request
				// carries none while it waits for the challenge.
				s.guard.fail(r, fp, "unregistered token")
			}
			s.auditAuth(rid, "", r.Method, r.URL.Path, http.StatusUnauthorized,
				"auth-denied reason="+res.reason+" fp="+fp+" src="+src, res.kind, fp)
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
				"error":      authDeniedMessage(res.reason),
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

		// AUTH_ROOT_MINT_ONLY canary: a restricted root ticket may mint
		// sessions, rotate its own root, and use the admin surface only.
		// Session tickets are unaffected.
		if res.kind == "root" && s.rootMintRestricted(id.App, r.URL.Path) {
			s.auditAuth(rid, id.App, r.Method, r.URL.Path, http.StatusForbidden,
				"root mint-only restriction", res.kind, fingerprint(hash))
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"error":      "root ticket restricted to minting/admin under AUTH_ROOT_MINT_ONLY",
				"app":        id.App,
				"request_id": rid,
			})
			return
		}

		ctx := context.WithValue(r.Context(), identityKey{}, id)
		ctx = context.WithValue(ctx, kindKey{}, res.kind)
		ctx = context.WithValue(ctx, fpKey{}, fingerprint(hash))
		ctx = context.WithValue(ctx, ridKey{}, rid)
		next(w, r.WithContext(ctx))
	}
}

// rootMintRestricted reports whether a root ticket for this APP is confined to
// minting sessions, rotating its own root, and the admin surface. The flag is
// off by default: unset AUTH_ROOT_MINT_ONLY means current behavior.
func (s *server) rootMintRestricted(app, path string) bool {
	if !s.cfg.RootMintOnlyGlobal && len(s.cfg.RootMintOnlyApps) == 0 {
		return false
	}
	if !s.cfg.RootMintOnlyGlobal && !s.cfg.RootMintOnlyApps[app] {
		return false
	}
	switch path {
	case "/auth/token", "/auth/token/rotate":
		return false
	}
	if strings.HasPrefix(path, "/admin/") {
		return false
	}
	return true
}

// gateSelfAuth applies the AUTH_ROOT_MINT_ONLY restriction to a self-auth
// chain (git relay, proxy, content, batch). It returns true when the request
// is refused and the response has been written. Session tickets are unaffected.
func (s *server) gateSelfAuth(w http.ResponseWriter, r *http.Request, id identity, kind string) bool {
	if kind != "root" || !s.rootMintRestricted(id.App, r.URL.Path) {
		return false
	}
	s.auditAuth("", id.App, r.Method, r.URL.Path, http.StatusForbidden,
		"root mint-only restriction", kind, "")
	writeErrScoped(w, "", http.StatusForbidden, id.Cap, "root ticket restricted to minting/admin under AUTH_ROOT_MINT_ONLY")
	return true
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
