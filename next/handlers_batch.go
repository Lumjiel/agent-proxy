package main

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// handleBatchRead fetches many files in one round trip (issue #13): the
// client pays one proxy hop, the proxy fans out to the Contents API with
// bounded concurrency. Read-only endpoint — ro tokens may call it.
//
// Its sibling /batch-commit was removed together with the other endpoints
// that re-implemented git: several files in one atomic commit is exactly what
// a plain `git commit` + `git push` through /git does.
func (s *server) handleBatchRead(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	id, fp, _, _, kind, ok := s.authenticateDetailed(r)
	if !ok {
		s.auditCompat(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.gateSelfAuth(w, r, id, kind) {
		return
	}
	var req struct {
		Platform       string   `json:"platform"`
		Owner          string   `json:"owner"`
		Repo           string   `json:"repo"`
		Ref            string   `json:"ref"`
		Paths          []string `json:"paths"`
		IncludeContent bool     `json:"include_content"`
		// IncludeSHA asks for the real blob sha per file (issue #101). On
		// GitHub that means the JSON envelope instead of the raw body: the raw
		// media type carries the bytes but no sha, which is exactly why
		// /batch-read never returned one. The envelope costs about a third more
		// bytes, so it stays opt-in rather than always on.
		IncludeSHA bool `json:"include_sha"`
		Strict     bool `json:"strict"`
	}
	if status, err := s.readJSONBody(r, &req); err != nil {
		writeErrID(w, rid, status, err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = defaultPlatform
	}
	if req.Ref == "" {
		req.Ref = "main"
	}
	if req.Owner == "" || req.Repo == "" || len(req.Paths) == 0 {
		writeErrID(w, rid, http.StatusBadRequest, "owner, repo and paths[] are required")
		return
	}
	if len(req.Paths) > 50 {
		writeErrID(w, rid, http.StatusBadRequest, "paths[] capped at 50 per batch")
		return
	}
	_, token, err := s.endpoint(req.Platform)
	if err != nil {
		writeErrID(w, rid, http.StatusBadRequest, err.Error())
		return
	}

	start := time.Now()
	cnc := s.cfg.BatchCnc
	if cnc < 1 {
		cnc = 1 // a non-positive window must never wedge the request
	}
	sem := make(chan struct{}, cnc)
	batchCtx, cancelBatch := context.WithTimeout(r.Context(), s.cfg.BatchTime)
	defer cancelBatch()
	type itemResult struct {
		Path    string `json:"path"`
		Status  int    `json:"status"`
		SHA     string `json:"sha,omitempty"`
		Size    int    `json:"size,omitempty"`
		Content string `json:"content,omitempty"`
		Error   string `json:"error,omitempty"`
	}
	results := make([]itemResult, len(req.Paths))
	// Every item talks to the same platform, so one header set answers for the
	// batch; the last one that carried rate headers wins (issue #103).
	var rateMu sync.Mutex
	var rateHdr http.Header
	var wg sync.WaitGroup
	for i, p := range req.Paths {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, p string) {
			defer wg.Done()
			defer func() { <-sem }()
			raw := !req.IncludeSHA
			sha, size, plain, status, hdr, err := s.fetchFileWithHeaders(batchCtx, req.Platform, req.Owner, req.Repo, p, req.Ref, token, raw)
			if hdr != nil && hdr.Get("X-RateLimit-Remaining") != "" {
				rateMu.Lock()
				rateHdr = hdr
				rateMu.Unlock()
			}
			res := itemResult{Path: p, Status: status}
			if err != nil {
				res.Error = err.Error()
			} else {
				res.SHA, res.Size = sha, size
				if req.IncludeContent {
					res.Content = plain
				}
			}
			results[i] = res
		}(i, p)
	}
	wg.Wait()

	failed := 0
	for _, res := range results {
		if res.Error != "" {
			failed++
		}
	}
	rateMu.Lock()
	copyRateHeaders(w.Header(), rateHdr)
	rateMu.Unlock()
	elapsed := time.Since(start).Milliseconds()
	out := map[string]interface{}{
		"ref":        req.Ref,
		"platform":   req.Platform,
		"count":      len(results),
		"failed":     failed,
		"partial":    failed > 0 && failed < len(results),
		"total_ms":   elapsed,
		"results":    results,
		"request_id": rid,
	}
	if batchCtx.Err() == context.DeadlineExceeded {
		out["timeout"] = true
		out["hint"] = "batch window elapsed: completed items above are real, failed items may be retried"
	}
	status := http.StatusOK
	if req.Strict && failed > 0 {
		status = http.StatusFailedDependency // 424: all-or-nothing contract violated
	}
	s.auditCompat(rid, fp, req.Platform, "POST", "/batch-read", status, fmt.Sprintf("paths=%d failed=%d %dms", len(results), failed, elapsed))
	writeJSON(w, status, out)
}
