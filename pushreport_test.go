package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// pushStatusReport is what a platform sends back after a push. HTTP is 200
// whatever it decided; the verdict travels in these pkt-lines.
func pushStatusReport(sideband bool, lines ...string) []byte {
	var b []byte
	for _, l := range lines {
		if sideband {
			l = "\x01" + l
		}
		b = append(b, pktLine(l+"\n")...)
	}
	return append(b, "0000"...)
}

// sidebandFrame wraps a progress or error message the way side-band-64k does.
func sidebandFrame(band byte, text string) []byte {
	return pktLine(string(band) + text)
}

// requestedRefs reads the ref names out of the head of a receive-pack request.
func requestedRefs(body []byte) []string {
	s := string(body)
	var refs []string
	for len(s) >= 4 {
		n, err := strconv.ParseUint(s[:4], 16, 16)
		if err != nil || n < 4 || int(n) > len(s) {
			break
		}
		line := s[4:n]
		s = s[n:]
		if i := strings.IndexByte(line, 0); i >= 0 {
			line = line[:i]
		}
		if f := strings.Fields(line); len(f) == 3 {
			refs = append(refs, f[2])
		}
	}
	return refs
}

func TestPushAlertReportsWhatThePlatformDecided(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	reply := bytes.Join([][]byte{
		sidebandFrame(2, "Resolving deltas:  50%\r"),
		pushStatusReport(true, "unpack ok", "ok refs/heads/feature",
			"ng refs/heads/topic pre-receive hook declined", "ok refs/heads/keep"),
	}, nil)
	up.reply = func([]byte) []byte { return reply }
	sink := newAlertSink(t)
	p := newTestProxy(t, alertConfig(t, up.srv, sink, nil))
	body := pushBody(
		zeroOID+" "+strings.Repeat("a", 40)+" refs/heads/feature",
		strings.Repeat("b", 40)+" "+zeroOID+" refs/heads/topic",
		strings.Repeat("c", 40)+" "+strings.Repeat("d", 40)+" refs/heads/keep")

	resp := doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/git-receive-pack", pushHeaders(""), body)
	if got := bodyOf(t, resp); got != string(reply) {
		t.Fatalf("the client did not get the platform's reply byte for byte")
	}
	a := sink.await(t, 1)[0]
	if a["verdict"] != "partial" {
		t.Errorf("verdict = %v, want partial (one ref was refused)", a["verdict"])
	}
	text, _ := a["text"].(string)
	for _, want := range []string{
		"refs/heads/keep (update, accepted)",
		"refs/heads/topic (delete, REFUSED: pre-receive hook declined)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("alert text lacks %q: %q", want, text)
		}
	}
}

func TestPushAlertNeverCallsARefusedPushAccepted(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	up.reply = func([]byte) []byte {
		return pushStatusReport(false, "unpack ok", "ng refs/heads/topic non-fast-forward")
	}
	sink := newAlertSink(t)
	p := newTestProxy(t, alertConfig(t, up.srv, sink, nil))
	url := p.URL + "/git/github/acme/demo.git/git-receive-pack"
	// An unprotected branch: what is under test is the verdict parser, not
	// the relay's own protected-branch guard.
	body := pushBody(strings.Repeat("a", 40) + " " + strings.Repeat("b", 40) + " refs/heads/topic")

	// HTTP was 200; only the report says the platform said no.
	doReq(t, http.MethodPost, url, pushHeaders(""), body)
	a := sink.await(t, 1)[0]
	if a["verdict"] != "rejected" {
		t.Errorf("verdict = %v, want rejected", a["verdict"])
	}
	text, _ := a["text"].(string)
	if !strings.Contains(text, "push REFUSED") || !strings.Contains(text, "non-fast-forward") {
		t.Errorf("the operator should see the refusal and its reason, got: %q", text)
	}
	if strings.Contains(text, "push accepted") {
		t.Errorf("a refused push was reported as accepted: %q", text)
	}

	// A reply that is not a report (or was cut short) must not read as success.
	up.reply = func([]byte) []byte { return []byte("this is not a status report") }
	doReq(t, http.MethodPost, url, pushHeaders(""), body)
	if b := sink.await(t, 2)[1]; b["verdict"] != "unknown" {
		t.Errorf("verdict without a report = %v, want unknown", b["verdict"])
	}
}

func TestBrokenPlatformReplyCutsTheConnectionInsteadOfEndingCleanly(t *testing.T) {
	// A chunked reply that dies half way must reach the client as a failure,
	// not as a response that merely looks complete.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("001e# service=git-upload-pack\n"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(up.Close)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken, cfg.GitHubGitBase = "gh-real-token", up.URL
	p := newTestProxy(t, cfg)

	req, err := http.NewRequest(http.MethodGet, p.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Basic "+basicAuth("git", "tok-rw"))
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		_, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr == nil {
			t.Fatalf("the client saw a clean end of a reply that broke half way")
		}
	}
	audit, err := os.ReadFile(cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), "platform reply broke") || !strings.Contains(string(audit), `"status":502`) {
		t.Errorf("the audit log should record the broken reply as a 502, got: %s", audit)
	}
}

func TestRedirectsGoBackToTheClientInsteadOfBeingFollowed(t *testing.T) {
	moved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/New-Owner/Renamed.git/info/refs?service=git-upload-pack")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(moved.Close)
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://elsewhere.invalid/acme/demo.git/info/refs?service=git-upload-pack")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	t.Cleanup(elsewhere.Close)
	rewritten := "/git/github/New-Owner/Renamed.git/info/refs?service=git-upload-pack"

	cases := []struct {
		name, host, method, path string
		want                     int
		location                 string
	}{
		{"renamed repository", moved.URL, http.MethodGet, "/info/refs?service=git-upload-pack", http.StatusFound, rewritten},
		{"a POST is handed back, not turned into a GET", moved.URL, http.MethodPost, "/git-upload-pack", http.StatusFound, rewritten},
		{"another host cannot be relayed", elsewhere.URL, http.MethodGet, "/info/refs?service=git-upload-pack", http.StatusBadGateway, ""},
	}
	for _, tc := range cases {
		cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
		cfg.GitHubToken, cfg.GitHubGitBase = "gh-real-token", tc.host
		p := newTestProxy(t, cfg)
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		var body io.Reader
		if tc.method == http.MethodPost {
			body = strings.NewReader("0000")
		}
		req, err := http.NewRequest(tc.method, p.URL+"/git/github/acme/demo.git"+tc.path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Basic "+basicAuth("git", "tok-rw"))

		resp, err := client.Do(req)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		got := bodyOf(t, resp)
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status = %d, want %d (%s)", tc.name, resp.StatusCode, tc.want, got)
		}
		if loc := resp.Header.Get("Location"); loc != tc.location {
			t.Errorf("%s: Location = %q, want %q", tc.name, loc, tc.location)
		}
	}
}

func TestGiteeLookupFailureIsNotRetriedByEveryRequest(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	var lookups int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&lookups, 1)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(api.Close)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GiteeToken, cfg.GiteeBase, cfg.GiteeGitBase = "gitee-token", api.URL+"/api/v5", up.srv.URL
	cfg.GiteeUserRetry = time.Minute
	p := newTestProxy(t, cfg)
	url := p.URL + "/git/gitee/acme/demo.git/info/refs?service=git-upload-pack"

	for i := 0; i < 5; i++ {
		if resp := doReq(t, http.MethodGet, url, rwHeader, nil); resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("request %d: status = %d, want 502 while the lookup fails", i+1, resp.StatusCode)
		}
	}
	if n := atomic.LoadInt32(&lookups); n != 1 {
		t.Errorf("lookups = %d, want 1: five requests must not queue up behind five slow failures", n)
	}
}

func TestGiteeAccountNameIsLookedUpAgainAfterThePlatformRefusesIt(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	var lookups int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&lookups, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"login":"alice"}`)
	}))
	t.Cleanup(api.Close)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GiteeToken, cfg.GiteeBase, cfg.GiteeGitBase = "gitee-token", api.URL+"/api/v5", up.srv.URL
	p := newTestProxy(t, cfg)
	url := p.URL + "/git/gitee/acme/demo.git/info/refs?service=git-upload-pack"

	doReq(t, http.MethodGet, url, rwHeader, nil)
	doReq(t, http.MethodGet, url, rwHeader, nil)
	if n := atomic.LoadInt32(&lookups); n != 1 {
		t.Fatalf("lookups = %d, want 1 (the account name is cached)", n)
	}
	// The platform refusing the credential may mean the name is wrong or the
	// token was replaced: drop it so the next request asks again.
	up.setStatus(http.StatusUnauthorized)
	if resp := doReq(t, http.MethodGet, url, rwHeader, nil); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("refused credential: status = %d, want 502", resp.StatusCode)
	}
	up.setStatus(http.StatusOK)
	if resp := doReq(t, http.MethodGet, url, rwHeader, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 after the platform accepts again: %s", resp.StatusCode, bodyOf(t, resp))
	}
	if n := atomic.LoadInt32(&lookups); n != 2 {
		t.Errorf("lookups = %d, want 2: a refused credential must invalidate the cached name", n)
	}
}

func TestAppendPassesTheRealFetchStatusThrough(t *testing.T) {
	exact := strings.Repeat("x", 64)
	api := newContentsAPI(t, false, map[string]string{"big.txt": exact + "y"})
	cfg := testConfig(t, map[string]string{"tok": "rw"})
	// 100 bytes: room for the request itself, but not for the platform's
	// reply about a 65-byte file (base64 makes it ~150 bytes).
	cfg.GitHubToken, cfg.GitHubBase, cfg.MaxBody = "gh-token", api.srv.URL, 100
	p := newTestProxy(t, cfg)
	body := `{"platform":"github","owner":"o","repo":"r","path":"big.txt","text":"one more line"}`

	resp := doReq(t, http.MethodPost, p.URL+"/append?token=tok",
		map[string]string{"Content-Type": "application/json"}, []byte(body))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413 (the real reason), not a blanket 502: %s", resp.StatusCode, bodyOf(t, resp))
	}
}
