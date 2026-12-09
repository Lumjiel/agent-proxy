// revoked.go — remembered fingerprints of revoked root tickets.
//
// Removing an APP from the registry drops its hash entirely, so a later call
// with that ticket would look indistinguishable from a ticket that never
// existed. Keeping a small in-memory set of revoked hashes lets the resolver
// answer "this ticket was revoked" instead of lumping it in with unregistered
// strangers. It holds hashes only — never plaintext — and is bounded in size.
package main

import "sync"

// revokedCap is the hard memory bound: once exceeded the set is cleared. A
// full rotation history is not needed; only "was this ticket revoked" matters.
const revokedCap = 2000

type revokedSet struct {
	mu     sync.Mutex
	hashes map[string]struct{}
}

func newRevokedSet() *revokedSet {
	return &revokedSet{hashes: map[string]struct{}{}}
}

// add remembers a revoked root ticket hash.
func (rs *revokedSet) add(hash string) {
	if hash == "" {
		return
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if len(rs.hashes) >= revokedCap {
		rs.hashes = map[string]struct{}{}
	}
	rs.hashes[hash] = struct{}{}
}

// hit reports whether the hash was revoked after the registry dropped it.
func (rs *revokedSet) hit(hash string) bool {
	if hash == "" {
		return false
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	_, ok := rs.hashes[hash]
	return ok
}
