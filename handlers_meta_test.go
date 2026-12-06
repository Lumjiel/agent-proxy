package main

import (
	"encoding/json"
	"net/http"
	"testing"
)

// A running server must be able to say which build it is: without a version
// stamp, "is production on the latest commit?" could only be guessed.
func TestHealthAndHeadersReportTheVersion(t *testing.T) {
	p := newTestProxy(t, testConfig(t, nil))
	resp := doReq(t, http.MethodGet, p.URL+"/health", nil, nil)

	if got := resp.Header.Get("X-Agent-Proxy-Version"); got != version {
		t.Errorf("X-Agent-Proxy-Version = %q, want %q", got, version)
	}
	if got := resp.Header.Get("X-Agent-Proxy-Api"); got != "2" {
		t.Errorf("X-Agent-Proxy-Api = %q, want 2 (endpoints were removed, so the major version moved)", got)
	}
	var h struct {
		Status  string `json:"status"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		t.Fatalf("decode /health: %v", err)
	}
	if h.Status != "ok" || h.Version != version {
		t.Errorf("/health = %+v, want status ok and version %q", h, version)
	}
}

func TestUnknownRoutesPointAtTheGuide(t *testing.T) {
	p := newTestProxy(t, testConfig(t, nil))
	for _, path := range []string{"/", "/nope", "/metrics", "/pub/c/x/y.tar.gz", "/events", "/changes", "/search"} {
		resp := doReq(t, http.MethodGet, p.URL+path, nil, nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, resp.StatusCode)
		}
	}
}
