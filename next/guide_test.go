// guide_test.go — the operating manual is served by the server, so any project
// that works through this proxy gets the same rules without copying them.
package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestManualIsServedAsMarkdown(t *testing.T) {
	_, ts, _, _ := newTestServer(t)

	resp, err := http.Get(ts.URL + "/agents.md")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Errorf("content-type = %q, want text/markdown", ct)
	}
	raw, _ := io.ReadAll(resp.Body)
	body := string(raw)
	// The sections an agent cannot work without.
	for _, want := range []string{"铁律", "分支", "issue", "路线图", "Source-App", "合并前必须等云端检查全绿"} {
		if !strings.Contains(body, want) {
			t.Errorf("manual has no %q", want)
		}
	}
}

func TestManualNeedsNoTokenAndIsReadOnly(t *testing.T) {
	_, ts, _, _ := newTestServer(t)

	// No credential at all: an agent that cannot authenticate still has to be
	// able to read the rules.
	resp, err := http.Get(ts.URL + "/agents.md")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("anonymous status = %d, want 200", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/agents.md", strings.NewReader("x"))
	resp2, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d, want 405", resp2.StatusCode)
	}
}

func TestAboutPointsAtTheManual(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "guide-app", "rw")

	status, out := call(t, ts, http.MethodGet, "/about", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	eps, _ := out["endpoints"].(map[string]interface{})
	if _, ok := eps["GET /agents.md"]; !ok {
		t.Errorf("endpoints = %v, want an entry for GET /agents.md", eps)
	}
	guide, _ := out["guide"].(map[string]interface{})
	if guide == nil || !strings.Contains(guide["manual"].(string), "/agents.md") {
		t.Errorf("guide = %v, want it to name the manual", guide)
	}
}
