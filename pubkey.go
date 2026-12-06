package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
)

// pubGrant binds an unguessable capability key to one read-only download.
// The key itself never appears on disk — only its SHA-256 hash does, so an
// audit/log leak of the config file cannot be replayed as a URL.
type pubGrant struct {
	Hash       string // sha256 hex of the capability key
	Owner      string
	Repo       string
	Ref        string // branch/tag/sha
	PathPrefix string // optional subdirectory inside the repo to export
	Label      string // operator note, never returned to clients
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

// reload parses pub_keys.txt. Format per line:
//
//	<sha256>|<owner>|<repo>|<ref>|<path_prefix>|<label>
//
// Blank lines and lines starting with # are ignored. A malformed line is
// skipped (logged to stderr) rather than aborting — one bad row must not
// take down every capability.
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
		parts := strings.Split(line, "|")
		if len(parts) < 4 {
			fmt.Fprintf(os.Stderr, "pubkeys: skip malformed line: %q\n", line)
			continue
		}
		h := strings.ToLower(strings.TrimSpace(parts[0]))
		if len(h) != 64 {
			fmt.Fprintf(os.Stderr, "pubkeys: skip invalid hash: %q\n", h)
			continue
		}
		g := pubGrant{
			Hash:  h,
			Owner: strings.TrimSpace(parts[1]),
			Repo:  strings.TrimSpace(parts[2]),
			Ref:   strings.TrimSpace(parts[3]),
		}
		if len(parts) > 4 {
			g.PathPrefix = strings.Trim(parts[4], "/")
		}
		if len(parts) > 5 {
			g.Label = strings.TrimSpace(parts[5])
		}
		if g.Owner == "" || g.Repo == "" {
			continue
		}
		if g.Ref == "" {
			g.Ref = "main"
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
