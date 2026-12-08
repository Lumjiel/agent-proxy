// registry.go — the APP registry: who exists, what it can do (issue #59).
//
// One line per APP, one token per APP, permanent until revoked:
//
//	<sha256-hex> <app> <capability> <roles...>
//
// The token plaintext never appears here — only its sha256. An APP's
// capability (ro / rw / ops / admin) and its roles are the whole of its
// authority; machines are not named in this file at all (issue #60 binds
// roles to machines on the other side).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// capability is an APP's ability tier. admin is separate from the server
// roles because it governs tokens themselves, not machines.
type capability string

const (
	capRO    capability = "ro"
	capRW    capability = "rw"
	capOPS   capability = "ops"
	capAdmin capability = "admin"
)

func validCapability(c string) bool {
	switch capability(c) {
	case capRO, capRW, capOPS, capAdmin:
		return true
	}
	return false
}

// appRe is what an APP name may look like: lowercase words joined by single
// hyphens. It becomes an issue label (source:<app>) and part of the audit
// trail, so nothing a client could smuggle through is allowed.
var appRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// roleRe has the same shape as an APP name. The role vocabulary itself is
// deliberately open in this layer (issue #59): layer 2 decides what roles
// mean, this layer only carries them.
var roleRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// identity is who is behind a token, resolved by the server.
type identity struct {
	App   string
	Cap   capability
	Roles []string
}

func (i identity) hasRole(role string) bool {
	for _, r := range i.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// hashToken is the only thing ever stored or logged about a token.
func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// fingerprint is the first 8 hex characters of a hash: enough to correlate
// logs, useless for replay.
func fingerprint(hash string) string {
	if len(hash) > 8 {
		return hash[:8]
	}
	return hash
}

// registryEntry is one parsed line.
type registryEntry struct {
	Hash string
	identity
	Line int
}

// parseRegistry validates a whole registry file. Every rejection names the
// line, because an operator who pasted something wrong must not have it
// silently ignored.
func parseRegistry(data []byte) ([]registryEntry, error) {
	var out []registryEntry
	seenApp := map[string]int{}
	seenHash := map[string]int{}
	for i, raw := range strings.Split(string(data), "\n") {
		lineNo := i + 1
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			return nil, fmt.Errorf("line %d: want \"<sha256-hex> <app> <capability> [roles...]\"", lineNo)
		}
		h := strings.ToLower(f[0])
		if len(h) != 64 || !isHex(h) {
			return nil, fmt.Errorf("line %d: token hash must be 64 hex characters", lineNo)
		}
		app := f[1]
		if !appRe.MatchString(app) {
			return nil, fmt.Errorf("line %d: app must be lowercase words joined by single hyphens (got %q)", lineNo, f[1])
		}
		capab := f[2]
		if !validCapability(capab) {
			return nil, fmt.Errorf("line %d: capability must be one of ro, rw, ops, admin (got %q)", lineNo, f[2])
		}
		var roles []string
		seenRole := map[string]bool{}
		for _, r := range f[3:] {
			if !roleRe.MatchString(r) {
				return nil, fmt.Errorf("line %d: role must be lowercase words joined by single hyphens (got %q)", lineNo, r)
			}
			if !seenRole[r] {
				seenRole[r] = true
				roles = append(roles, r)
			}
		}
		if prev, dup := seenApp[app]; dup {
			return nil, fmt.Errorf("line %d: app %q is already registered on line %d (one token per app)", lineNo, app, prev)
		}
		if prev, dup := seenHash[h]; dup {
			return nil, fmt.Errorf("line %d: this token hash is already registered on line %d", lineNo, prev)
		}
		seenApp[app], seenHash[h] = lineNo, lineNo
		out = append(out, registryEntry{Hash: h, identity: identity{App: app, Cap: capability(capab), Roles: roles}, Line: lineNo})
	}
	return out, nil
}

func isHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// registry is the live table plus the file it came from. Lookups take the
// read lock; mutations rewrite the file first and only then swap the maps, so
// a failed write leaves the running table untouched.
type registry struct {
	path string

	mu     sync.RWMutex
	byHash map[string]identity
	byApp  map[string]registryEntry
	order  []registryEntry // as written, for stable rewrites
}

func newRegistry(path string) *registry {
	return &registry{path: path, byHash: map[string]identity{}, byApp: map[string]registryEntry{}}
}

// loadRegistry reads the file. A missing file is an empty registry: a fresh
// install has no APPs yet, which is a valid state (only the admin token works).
func loadRegistry(path string) (*registry, error) {
	r := newRegistry(path)
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// reload re-reads the file and swaps the tables. On any error the previous
// table stays in place: a typo must not lock every agent out.
func (r *registry) reload() error {
	data, err := os.ReadFile(r.path)
	if os.IsNotExist(err) {
		r.mu.Lock()
		r.byHash, r.byApp, r.order = map[string]identity{}, map[string]registryEntry{}, nil
		r.mu.Unlock()
		return nil
	}
	if err != nil {
		return fmt.Errorf("read registry: %w", err)
	}
	entries, err := parseRegistry(data)
	if err != nil {
		return fmt.Errorf("%s: %w", r.path, err)
	}
	byHash := make(map[string]identity, len(entries))
	byApp := make(map[string]registryEntry, len(entries))
	for _, e := range entries {
		byHash[e.Hash] = e.identity
		byApp[e.App] = e
	}
	r.mu.Lock()
	r.byHash, r.byApp, r.order = byHash, byApp, entries
	r.mu.Unlock()
	return nil
}

func (r *registry) lookup(hash string) (identity, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.byHash[hash]
	return id, ok
}

func (r *registry) entry(app string) (registryEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.byApp[app]
	return e, ok
}

func (r *registry) apps() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.byApp))
	for app := range r.byApp {
		out = append(out, app)
	}
	sort.Strings(out)
	return out
}

// add registers a new APP and returns its token hash. The file is rewritten
// atomically; a duplicate app or hash is refused without touching the file.
func (r *registry) add(app string, capab capability, roles []string, hash string) error {
	if !appRe.MatchString(app) {
		return fmt.Errorf("app must be lowercase words joined by single hyphens (got %q)", app)
	}
	if !validCapability(string(capab)) {
		return fmt.Errorf("capability must be one of ro, rw, ops, admin (got %q)", capab)
	}
	clean, err := cleanRoles(roles)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.byApp[app]; dup {
		return fmt.Errorf("app %q is already registered; revoke it first", app)
	}
	if _, dup := r.byHash[hash]; dup {
		return errors.New("this token hash is already registered")
	}
	e := registryEntry{Hash: hash, identity: identity{App: app, Cap: capab, Roles: clean}}
	next := append(append([]registryEntry{}, r.order...), e)
	if err := r.writeLocked(next); err != nil {
		return err
	}
	r.order = next
	r.byApp[app] = e
	r.byHash[hash] = e.identity
	return nil
}

// remove drops an APP. Its token stops working the moment this returns.
func (r *registry) remove(app string) (registryEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.byApp[app]
	if !ok {
		return registryEntry{}, fmt.Errorf("app %q is not registered", app)
	}
	next := make([]registryEntry, 0, len(r.order))
	for _, x := range r.order {
		if x.App != app {
			next = append(next, x)
		}
	}
	if err := r.writeLocked(next); err != nil {
		return registryEntry{}, err
	}
	r.order = next
	delete(r.byApp, app)
	delete(r.byHash, e.Hash)
	return e, nil
}

func cleanRoles(roles []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, r := range roles {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if !roleRe.MatchString(r) {
			return nil, fmt.Errorf("role must be lowercase words joined by single hyphens (got %q)", r)
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out, nil
}

// writeLocked serialises the entries and replaces the file atomically.
func (r *registry) writeLocked(entries []registryEntry) error {
	var b strings.Builder
	b.WriteString("# agent-proxy APP registry — one token per app\n")
	b.WriteString("# <sha256-hex> <app> <capability> [roles...]\n")
	for _, e := range entries {
		b.WriteString(e.Hash)
		b.WriteString(" ")
		b.WriteString(e.App)
		b.WriteString(" ")
		b.WriteString(string(e.Cap))
		for _, role := range e.Roles {
			b.WriteString(" ")
			b.WriteString(role)
		}
		b.WriteString("\n")
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.path), ".registry-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(b.String()); err != nil {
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
	return os.Rename(name, r.path)
}
