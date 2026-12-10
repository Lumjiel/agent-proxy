package main

import (
	stdhtml "html"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func overviewGet(t *testing.T, ts *httptest.Server, accept, token string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), resp.Header
}

func TestOverviewPageIsServedToABrowserOnly(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	status, body, hdr := overviewGet(t, ts, "text/html,application/xhtml+xml", tok)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", hdr.Get("X-Content-Type-Options"))
	}
	// The page explains itself without JavaScript: the content is in the HTML.
	for _, want := range []string{"agent-proxy", "刷新", `data-bind="version"`, `data-bind="endpoints"`, "reader"} {
		if !strings.Contains(body, want) {
			t.Errorf("page is missing %q", want)
		}
	}

	// An agent that calls GET / must keep the JSON answer it had before.
	status, body, _ = overviewGet(t, ts, "application/json", tok)
	if status != http.StatusNotFound {
		t.Fatalf("JSON status = %d, want 404", status)
	}
	if !strings.Contains(body, `"how"`) {
		t.Errorf("JSON answer = %s, want it to still say how", body)
	}
	if strings.Contains(body, "<html") {
		t.Errorf("a non-browser caller got a web page: %s", body)
	}
}

func TestOverviewPageShowsTheSameEndpointsAsAbout(t *testing.T) {
	_, ts, _, _ := newTestServer(t)
	_, body, _ := overviewGet(t, ts, "text/html", "")
	// The page escapes what it renders, so compare the text a reader sees.
	text := stdhtml.UnescapeString(body)

	for key, desc := range aboutEndpoints() {
		if !strings.Contains(text, key) {
			t.Errorf("the page does not list %q, but /about does", key)
		}
		if !strings.Contains(text, desc) {
			t.Errorf("the page does not carry the description of %q", key)
		}
	}
	for _, rule := range aboutIronRules() {
		if !strings.Contains(text, rule) {
			t.Errorf("the page does not carry the iron rule %q", rule)
		}
	}
}

func TestOverviewPagePullsNothingFromTheNetwork(t *testing.T) {
	_, ts, _, _ := newTestServer(t)
	_, body, _ := overviewGet(t, ts, "text/html", "")

	for _, bad := range []string{"http://", "https://", "<link", "@import", "url(", "<img", "<iframe"} {
		if strings.Contains(body, bad) {
			t.Errorf("the page contains %q: it must render with no outside resource", bad)
		}
	}
	if n := strings.Count(body, "<script"); n != 1 {
		t.Errorf("the page has %d script tags, want exactly the one inline script", n)
	}
}

func TestOverviewPageEscapesWhatItRenders(t *testing.T) {
	rec := httptest.NewRecorder()
	writeOverview(rec, overviewData{
		Version:   "dev",
		AppNames:  []string{`<script>alert(1)</script>`},
		Machines:  []overviewMachine{{Host: `"><img src=x onerror=alert(1)>`, Role: "sandbox"}},
		Endpoints: []overviewEndpoint{{Key: "GET /x", Desc: `<b>bold</b>`}},
		IronRules: []string{"never output the token"},
		Layer:     "0 身份",
		Now:       "now",
		RequestID: "rid",
	})
	body := rec.Body.String()

	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Error("an APP name was rendered as markup")
	}
	if strings.Contains(body, `<img src=x onerror=alert(1)>`) {
		t.Error("a machine alias was rendered as markup")
	}
	if strings.Contains(body, "<b>bold</b>") {
		t.Error("an endpoint description was rendered as markup")
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Error("the escaped APP name is missing from the page")
	}
}

func TestOverviewPageHonoursReducedMotion(t *testing.T) {
	_, ts, _, _ := newTestServer(t)
	_, body, _ := overviewGet(t, ts, "text/html", "")

	if !strings.Contains(body, "prefers-reduced-motion") {
		t.Error("the page animates without a way to turn the motion off")
	}
	if !strings.Contains(body, "prefers-color-scheme") {
		t.Error("the page has no dark mode")
	}
}
