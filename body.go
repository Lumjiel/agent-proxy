package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// readJSONBody reads and decodes a JSON request body.
//
// A body above the proxy limit is refused with 413. Before this, the handlers
// decoded through io.LimitReader, so an oversized body was silently cut and
// the client got "400 invalid json: unexpected EOF" — which reads like a
// malformed request and invites pointless retries instead of "send less".
func (s *server) readJSONBody(r *http.Request, v interface{}) (int, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxBody+1))
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("read body: %v", err)
	}
	if int64(len(body)) > s.cfg.MaxBody {
		return http.StatusRequestEntityTooLarge, fmt.Errorf(
			"request body is larger than the proxy limit of %d MB; send less, or use git (clone through /git) for big content",
			s.cfg.MaxBody/(1024*1024))
	}
	if err := json.Unmarshal(body, v); err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid json: %v", err)
	}
	return 0, nil
}

// clip shortens s to at most n bytes, so an upstream error body can be quoted
// without copying a whole file into our response.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
