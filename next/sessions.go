// sessions.go — in-memory short-lived session tickets (stage 2, short tickets).
//
// A session ticket is minted by an APP from its root ticket and is equivalent
// to the root ticket for everyday endpoints. It lives only in memory: it is
// never written to the registry file, it dies on restart, and it is bound to
// the APP that minted it. The plaintext is returned exactly once at mint; the
// server keeps only the sha256, exactly as for root tickets.
package main

import (
	"strings"
	"sync"
	"time"
)

// sessionTTL is how long a minted session ticket stays valid. The client
// refreshes before this elapses; this is the hard server-side ceiling.
const sessionTTL = 600 * time.Second

type sessionEntry struct {
	identity identity
	Expires  time.Time
	Epoch    int
}

// sessionStore is the live table of session tickets. It is a pure memory
// map: nothing here survives a restart, which is what makes a leaked session
// ticket a 10-minute exposure instead of a permanent one.
type sessionStore struct {
	mu     sync.Mutex
	byHash map[string]sessionEntry
	epochs map[string]int // app -> revoke epoch; minted sessions carry the epoch at mint
}

func newSessionStore() *sessionStore {
	return &sessionStore{
		byHash: map[string]sessionEntry{},
		epochs: map[string]int{},
	}
}

// mints records a new session for the identity and returns the plaintext, its
// hash and expiry. The plaintext never reaches the store.
func (ss *sessionStore) mint(id identity) (token, hash string, expires time.Time, err error) {
	tok, err := newToken()
	if err != nil {
		return "", "", time.Time{}, err
	}
	hash = hashToken(tok)
	exp := time.Now().Add(sessionTTL)
	ss.mu.Lock()
	epoch := ss.epochs[id.App]
	ss.byHash[hash] = sessionEntry{identity: id, Expires: exp, Epoch: epoch}
	ss.mu.Unlock()
	return tok, hash, exp, nil
}

// lookup resolves a presented session hash. The returned reason is "" when
// valid, otherwise "expired", "revoked" or "unknown". kind is "session" when
// the hash looks like a session entry (hit in this map), "unknown" otherwise.
func (ss *sessionStore) lookup(hash string) (id identity, kind, reason string, ok bool) {
	ss.mu.Lock()
	e, hit := ss.byHash[hash]
	epoch := ss.epochs[e.identity.App]
	ss.mu.Unlock()
	if !hit {
		return identity{}, "session", "unknown", false
	}
	if e.Epoch != epoch {
		return e.identity, "session", "revoked", false
	}
	if time.Now().After(e.Expires) {
		return e.identity, "session", "expired", false
	}
	return e.identity, "session", "", true
}

// revokeApp increments the app's epoch, invalidating every session minted
// before this call. The sessions stay in the map but fail the epoch check.
func (ss *sessionStore) revokeApp(app string) {
	ss.mu.Lock()
	ss.epochs[app]++
	ss.mu.Unlock()
}

// hasFP reports whether any stored session ticket has the given fp8 prefix.
// Used only to attribute an audit line to the ticket kind; it never returns
// the plaintext.
func (ss *sessionStore) hasFP(fp string) bool {
	if fp == "" {
		return false
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for h := range ss.byHash {
		if strings.HasPrefix(h, fp) {
			return true
		}
	}
	return false
}
