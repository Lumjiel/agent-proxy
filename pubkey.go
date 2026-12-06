package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
)

// pubGrant authorizes capability-URL access. Since 2026-12-06 the key is a
// pure credential: it is NOT bound to one repo. The caller names the repo
// and ref in the URL; the boundary is the GitHub token's own visibility
// (all private repos of the account). A grant may optionally narrow that
// with Owner / Repo, left empty for an unrestricted key.
//
// The plaintext key never touches disk — only its SHA-256 hash is stored,
// so a leaked config cannot be replayed as a URL.
type pubGrant struct {
	Hash   string // sha256 hex of the capability key
	Owner  string // optional: restrict to one owner
	Repo   string // optional: restrict to one repo
	Prefix string // optional: legacy path-prefix note
	Label  string // operator note, never returned to clients
}

type pubKeyStore struct {
	mu     sync.RWMutex
	grants map[string]pubGrant // hash -> grant
	file   string
}

func newPubKeyStore(path string) *pubKeyStore {
	s := &pubKeyStore{file: path, grants: map[string]pubGrant{}}
	_ = s.reload()
	return s
}

// reload parses pub_keys.txt. Formats accepted (backward compatible):
//
//	<sha256>                                          — unrestricted key (new)
//	<sha256>|<owner>|<repo>|<ref>|<prefix>|<label>    — legacy, extra fields kept as restrictions
//
// Blank lines and lines starting with # are ignored. A malformed line is
// skipped rather than aborting — one bad row must not disable every key.
func (s *pubKeyStore) reload() error {
	data, err := os.ReadFile(s.file)
	if err != nil {
		if os.IsNotExist(err) {
			s.mu.Lock()
			s.grants = map[string]pubGrant{}
			s.mu.Unlock()
			return nil
		}
		return err
	}
	next := map[string]pubGrant{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline comments: "<hash>   # label" (new unrestricted format).
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
			if line == "" {
				continue
			}
		}
		parts := strings.Split(line, "|")
		h := strings.ToLower(strings.TrimSpace(parts[0]))
		if len(h) != 64 {
			fmt.Fprintf(os.Stderr, "pubkeys: skip invalid hash: %q\n", h)
			continue
		}
		g := pubGrant{Hash: h}
		if len(parts) >= 3 {
			g.Owner = strings.TrimSpace(parts[1])
			g.Repo = strings.TrimSpace(parts[2])
		}
		if len(parts) >= 5 {
			g.Prefix = strings.TrimSpace(parts[4])
		}
		if len(parts) >= 6 {
			g.Label = strings.TrimSpace(parts[5])
		}
		next[h] = g
	}
	s.mu.Lock()
	s.grants = next
	s.mu.Unlock()
	return nil
}

func (s *pubKeyStore) lookup(key string) (pubGrant, bool) {
	sum := sha256.Sum256([]byte(key))
	h := hex.EncodeToString(sum[:])
	s.mu.RLock()
	g, ok := s.grants[h]
	s.mu.RUnlock()
	return g, ok
}
