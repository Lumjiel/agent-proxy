package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// consoleClient never follows a redirect: the console answers 303 to send a
// browser somewhere, and a test that follows it would measure the wrong page.
func consoleClient(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func consoleDo(t *testing.T, c *http.Client, method, url string, form url.Values, cookie *http.Cookie) (int, string, http.Header) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), resp.Header
}

// consoleLoginAs logs in with the admin token and returns the session cookie
// and the CSRF token the dashboard hands out.
func consoleLoginAs(t *testing.T, ops *httptest.Server, admin string) (*http.Cookie, string) {
	t.Helper()
	c := consoleClient(t)
	status, _, hdr := consoleDo(t, c, http.MethodPost, ops.URL+"/ui/login",
		url.Values{"token": {admin}}, nil)
	if status != http.StatusSeeOther {
		t.Fatalf("login status = %d, want 303", status)
	}
	var cookie *http.Cookie
	for _, ck := range hdr.Values("Set-Cookie") {
		if strings.HasPrefix(ck, consoleCookie+"=") {
			cookie = &http.Cookie{Name: consoleCookie, Value: strings.Trim(strings.Split(strings.Split(ck, ";")[0], "=")[1], "\"")}
		}
	}
	if cookie == nil || cookie.Value == "" {
		t.Fatal("login did not set a session cookie")
	}

	_, page, _ := consoleDo(t, c, http.MethodGet, ops.URL+"/ui/", nil, cookie)
	csrf := between(page, `name="_csrf" value="`, `"`)
	if csrf == "" {
		t.Fatal("the dashboard carries no CSRF token")
	}
	return cookie, csrf
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	rest := s[i+len(a):]
	j := strings.Index(rest, b)
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func TestConsoleRefusesPlainHTTPByDefault(t *testing.T) {
	s, _, ops, _ := newTestServer(t)
	s.cfg.UIAllowHTTP = false

	status, body, _ := consoleDo(t, consoleClient(t), http.MethodGet, ops.URL+"/ui/", nil, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 over clear text", status)
	}
	if !strings.Contains(body, "明文") {
		t.Error("the refusal does not say why")
	}
	if !strings.Contains(body, "UI_ALLOW_HTTP") {
		t.Error("the refusal does not say how to proceed")
	}
}

func TestConsoleNeedsTheAdminToken(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	s.cfg.UIAllowHTTP = true
	c := consoleClient(t)

	status, _, hdr := consoleDo(t, c, http.MethodGet, ops.URL+"/ui/", nil, nil)
	if status != http.StatusSeeOther || hdr.Get("Location") != "/ui/login" {
		t.Fatalf("anonymous status = %d, Location = %q, want 303 to /ui/login", status, hdr.Get("Location"))
	}

	status, body, _ := consoleDo(t, c, http.MethodPost, ops.URL+"/ui/login", url.Values{"token": {"wrong"}}, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", status)
	}
	if !strings.Contains(body, "令牌不对") {
		t.Error("the refusal does not say what was wrong")
	}

	// An APP token is not an admin token.
	tok := issueApp(t, ops, admin, "worker", "rw")
	status, _, _ = consoleDo(t, c, http.MethodPost, ops.URL+"/ui/login", url.Values{"token": {tok}}, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("APP token status = %d, want 401", status)
	}
}

func TestConsoleIssuesATokenExactlyOnce(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	s.cfg.UIAllowHTTP = true
	cookie, csrf := consoleLoginAs(t, ops, admin)
	c := consoleClient(t)

	status, page, _ := consoleDo(t, c, http.MethodPost, ops.URL+"/ui/apps", url.Values{
		"_csrf": {csrf}, "app": {"fresh-agent"}, "capability": {"rw"},
		"roles": {"sandbox"}, "allow": {"10.0.0.0/8"},
	}, cookie)
	if status != http.StatusOK {
		t.Fatalf("issue status = %d, want 200 (body %.300s)", status, page)
	}
	token := between(page, `<p class="secret">`, `</p>`)
	if token == "" {
		t.Fatal("the answer does not show the token")
	}
	if e, ok := s.reg.entry("fresh-agent"); !ok || string(e.Cap) != "rw" || len(e.Roles) != 1 {
		t.Fatalf("registry entry = %+v, want a rw app with one role", e)
	}

	// The plaintext is shown once and never again.
	_, dash, _ := consoleDo(t, c, http.MethodGet, ops.URL+"/ui/", nil, cookie)
	if strings.Contains(dash, token) {
		t.Error("the token plaintext is still on the dashboard after the one-time page")
	}
	if !strings.Contains(dash, "fresh-agent") {
		t.Error("the new APP is not in the list")
	}

	// And it is a real token: it works on the main listener.
	status, _ = call(t, ts, http.MethodGet, "/state", token, nil)
	if status == http.StatusUnauthorized {
		t.Error("the minted token does not authenticate")
	}
}

func TestConsoleRevokeNeedsTheNameTwice(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	s.cfg.UIAllowHTTP = true
	tok := issueApp(t, ops, admin, "doomed", "rw")
	cookie, csrf := consoleLoginAs(t, ops, admin)
	c := consoleClient(t)

	status, body, _ := consoleDo(t, c, http.MethodPost, ops.URL+"/ui/apps/revoke", url.Values{
		"_csrf": {csrf}, "app": {"doomed"}, "confirm": {""},
	}, cookie)
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 without the second name", status)
	}
	if !strings.Contains(body, "再写一遍") {
		t.Error("the refusal does not say what to do")
	}
	if _, ok := s.reg.entry("doomed"); !ok {
		t.Fatal("the APP was revoked without confirmation")
	}

	status, _, _ = consoleDo(t, c, http.MethodPost, ops.URL+"/ui/apps/revoke", url.Values{
		"_csrf": {csrf}, "app": {"doomed"}, "confirm": {"doomed"},
	}, cookie)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 with the name twice", status)
	}
	if _, ok := s.reg.entry("doomed"); ok {
		t.Error("the APP is still registered after a confirmed revoke")
	}
	if status, _ := call(t, ts, http.MethodGet, "/state", tok, nil); status != http.StatusUnauthorized {
		t.Errorf("the revoked token still answers %d, want 401", status)
	}

	// Revoking something that does not exist says so, instead of pretending.
	status, body, _ = consoleDo(t, c, http.MethodPost, ops.URL+"/ui/apps/revoke", url.Values{
		"_csrf": {csrf}, "app": {"ghost"}, "confirm": {"ghost"},
	}, cookie)
	if status != http.StatusNotFound || !strings.Contains(body, "没有这个 APP") {
		t.Errorf("unknown app: status = %d, body does not say so", status)
	}
}

func TestConsoleRefusesAPostWithoutTheCsrfToken(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	s.cfg.UIAllowHTTP = true
	cookie, _ := consoleLoginAs(t, ops, admin)

	status, body, _ := consoleDo(t, consoleClient(t), http.MethodPost, ops.URL+"/ui/apps", url.Values{
		"app": {"sneaky"}, "capability": {"admin"},
	}, cookie)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	if !strings.Contains(body, "不是从这个页面发出来的") {
		t.Error("the refusal does not say why")
	}
	if _, ok := s.reg.entry("sneaky"); ok {
		t.Error("an APP was minted without the CSRF token")
	}
}

func TestConsoleIsNotOnTheMainListener(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	s.cfg.UIAllowHTTP = true
	tok := issueApp(t, ops, admin, "worker", "rw")

	if status, _ := call(t, ts, http.MethodGet, "/ui/", tok, nil); status != http.StatusNotFound {
		t.Errorf("main listener /ui/ status = %d, want 404", status)
	}
	if status, _ := call(t, ts, http.MethodPost, "/ui/apps", tok, nil); status != http.StatusNotFound {
		t.Errorf("main listener /ui/apps status = %d, want 404", status)
	}
}

func TestConsoleCarriesNoOutsideResource(t *testing.T) {
	s, _, ops, admin := newTestServer(t)
	s.cfg.UIAllowHTTP = true
	cookie, _ := consoleLoginAs(t, ops, admin)
	_, page, _ := consoleDo(t, consoleClient(t), http.MethodGet, ops.URL+"/ui/", nil, cookie)

	for _, bad := range []string{"http://", "https://", "<link", "@import", "url(", "<img", "<iframe"} {
		if strings.Contains(page, bad) {
			t.Errorf("the console contains %q: it must render with no outside resource", bad)
		}
	}
}
