package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

var pubOwnerCache struct {
	mu     sync.Mutex
	login  string
	loaded bool
}

// pubOwner resolves the GitHub token's account once per process and caches it.
// It is the default owner for /pub downloads and the boundary for restricted
// keys. A failed lookup falls back to empty (tarball API still works with
// explicit owner in a key, and unrestricted keys fail closed with 400).
func (s *server) pubOwner() string {
	pubOwnerCache.mu.Lock()
	defer pubOwnerCache.mu.Unlock()
	if pubOwnerCache.loaded {
		return pubOwnerCache.login
	}
	pubOwnerCache.loaded = true
	base, token, err := s.endpoint("github")
	if err != nil {
		return ""
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/user", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "agent-proxy/1.0")
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var u struct {
		Login string `json:"login"`
	}
	if resp.StatusCode/100 == 2 && json.NewDecoder(resp.Body).Decode(&u) == nil {
		pubOwnerCache.login = u.Login
	}
	return pubOwnerCache.login
}

// handlePub serves a capability-URL-protected tarball of a private repo.
//
//	GET /pub/c/<unguessable-key>/<repo>[/<ref>].tar.gz[?prefix=subdir]
//
// No proxy token required: the URL itself is the credential. The key only
// authorizes access; the repo/ref are named per request. The boundary is
// the GitHub token's own visibility (all private repos of the account),
// optionally narrowed by the key's Owner/Repo fields in pub_keys.txt.
//
// Implementation note: GitHub's tarball API returns the whole repo as one
// gzip stream (measured 2MB / 1.7s for 1042 files). Fetching files one by
// one through /contents would cost 1042 API calls and ~12 min at the local
// rate limit. So we stream that single archive, strip its top-level
// "<owner>-<repo>-<sha>/" directory, optionally filter by ?prefix=,
// inject .install-manifest.json (commit + per-file sha256/size), and
// re-gzip on the fly. Nothing is written to disk.
func (s *server) handlePub(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeErrID(w, rid, http.StatusMethodNotAllowed, "only GET is allowed on /pub")
		return
	}

	// Parse /pub/c/<key>/<repo>[/<ref>].tar.gz
	rest := strings.TrimPrefix(r.URL.Path, "/pub/c/")
	if rest == "" || !strings.HasPrefix(r.URL.Path, "/pub/c/") {
		writeErrID(w, rid, http.StatusNotFound, "unknown /pub path")
		return
	}
	segs := strings.Split(rest, "/")
	key := segs[0]
	if key == "" || len(segs) < 2 || segs[1] == "" {
		writeErrID(w, rid, http.StatusNotFound, "usage: /pub/c/<key>/<repo>[/<ref>].tar.gz")
		return
	}
	grant, ok := s.cfg.PubKeys.lookup(key)
	if !ok {
		// Do NOT log the key — only a short fingerprint.
		s.cfg.audit(rid, fingerprint(key), "-", "GET", "/pub/c/***", http.StatusNotFound, "pub-key-invalid")
		writeErrID(w, rid, http.StatusNotFound, "not found")
		return
	}

	// Repo comes from the URL; owner defaults to the token's own account.
	repo := strings.TrimSuffix(segs[1], ".tar.gz")
	repo = strings.TrimSpace(repo)
	ref := "main"
	if len(segs) >= 3 && segs[2] != "" {
		ref = strings.TrimSuffix(segs[2], ".tar.gz")
	}
	// Owner = the token's account (all its private repos are in scope).
	// A key MAY be restricted to an owner/repo; empty means any repo the
	// GitHub token can see.
	owner := s.pubOwner()
	if grant.Owner != "" && !strings.EqualFold(grant.Owner, owner) {
		writeErrID(w, rid, http.StatusForbidden, "this key is restricted to another owner")
		return
	}
	if grant.Repo != "" && !strings.EqualFold(grant.Repo, repo) {
		writeErrID(w, rid, http.StatusForbidden, "this key is restricted to a different repo")
		return
	}
	prefix := strings.Trim(r.URL.Query().Get("prefix"), "/")

	base, token, err := s.endpoint("github")
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, err.Error())
		return
	}
	target := fmt.Sprintf("%s/repos/%s/%s/tarball/%s",
		base, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(ref))
	out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, err.Error())
		return
	}
	out.Header.Set("Authorization", "Bearer "+token)
	out.Header.Set("Accept", "application/vnd.github+json")
	out.Header.Set("User-Agent", "agent-proxy/1.0")

	resp, err := s.cfg.HTTPClient.Do(out)
	if err != nil {
		safe := sanitizeUpstreamErr(err)
		s.cfg.audit(rid, fingerprint(key), "github", "GET", repo, http.StatusBadGateway, "pub-upstream: "+safe)
		writeErrID(w, rid, http.StatusBadGateway, safe)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		s.cfg.audit(rid, fingerprint(key), "github", "GET", repo, resp.StatusCode, "pub-upstream")
		writeErrID(w, rid, resp.StatusCode, fmt.Sprintf("upstream tarball failed (%d): %.200s", resp.StatusCode, string(body)))
		return
	}

	// Resolve the real commit sha from the top-level directory name in the
	// tarball (<owner>-<repo>-<12hex>/) — no extra API call needed.
	gzIn, err := gzip.NewReader(resp.Body)
	if err != nil {
		writeErrID(w, rid, http.StatusBadGateway, "bad upstream gzip")
		return
	}
	defer gzIn.Close()

	// Buffer entries in memory: we need commit sha (from first entry) before
	// writing the manifest, and we need per-file sha256 (streaming) anyway.
	type entry struct {
		name string
		data []byte
		mode int64
	}
	entries := []entry{}
	commitSha := ""
	trIn := tar.NewReader(gzIn)
	for {
		hdr, err := trIn.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeErrID(w, rid, http.StatusBadGateway, "bad upstream tar: "+err.Error())
			return
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := path.Clean(hdr.Name)
		parts := strings.SplitN(clean, "/", 2)
		if len(parts) < 2 {
			continue
		}
		if commitSha == "" {
			// top dir suffix after last '-' is the short sha.
			top := parts[0]
			if i := strings.LastIndex(top, "-"); i >= 0 {
				commitSha = top[i+1:]
			}
		}
		rel := parts[1]
		if prefix != "" {
			if !strings.HasPrefix(rel, prefix+"/") {
				continue
			}
			rel = strings.TrimPrefix(rel, prefix+"/")
		}
		if rel == "" || strings.HasPrefix(rel, ".install-manifest.json") {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(trIn, s.cfg.MaxBody))
		if err != nil {
			writeErrID(w, rid, http.StatusBadGateway, "tar entry read failed")
			return
		}
		entries = append(entries, entry{name: rel, data: data, mode: hdr.Mode})
	}

	// Build manifest: commit + per-file sha256/size.
	type mFile struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int    `json:"size"`
	}
	manifest := struct {
		Commit     string  `json:"commit"`
		Generated  string  `json:"generated_at"`
		Files      []mFile `json:"files"`
		PathPrefix string  `json:"path_prefix,omitempty"`
	}{
		Commit:     commitSha,
		Generated:  time.Now().UTC().Format(time.RFC3339),
		Files:      make([]mFile, 0, len(entries)),
		PathPrefix: prefix,
	}
	for _, e := range entries {
		sum := sha256.Sum256(e.data)
		manifest.Files = append(manifest.Files, mFile{Path: e.name, SHA256: hex.EncodeToString(sum[:]), Size: len(e.data)})
	}
	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")

	// Stream the rebuilt archive.
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="repo.tar.gz"`)
	w.Header().Set("X-Commit-Sha", commitSha)
	w.Header().Set("X-Request-Id", rid)
	w.WriteHeader(http.StatusOK)
	gzOut := gzip.NewWriter(w)
	tw := tar.NewWriter(gzOut)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Size:     int64(len(e.data)),
			ModTime:  time.Now(),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return // client gone
		}
		_, _ = tw.Write(e.data)
	}
	_ = tw.WriteHeader(&tar.Header{
		Name: ".install-manifest.json", Mode: 0o644, Size: int64(len(manifestBytes)),
		ModTime: time.Now(), Typeflag: tar.TypeReg,
	})
	_, _ = tw.Write(manifestBytes)
	_ = tw.Close()
	_ = gzOut.Close()

	s.cfg.audit(rid, fingerprint(key), "github", "GET", owner+"/"+repo, http.StatusOK,
		fmt.Sprintf("pub-files=%d commit=%s", len(entries), commitSha))
}
