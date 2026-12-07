package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRejectedTokenBurstRaisesOneAlertPerWindow(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	sink := newAlertSink(t)
	cfg := alertConfig(t, up.srv, sink, func(cfg *config) {
		cfg.AlertAuthFailures, cfg.AlertAuthWindow, cfg.AlertCooldown = 3, 2*time.Second, 0
	})
	p := newTestProxy(t, cfg)
	url := p.URL + "/git/github/acme/demo.git/info/refs?service=git-upload-pack"
	bad := map[string]string{"Authorization": "Bearer wrong-token"}

	for i := 0; i < 2; i++ {
		doReq(t, http.MethodGet, url, bad, nil)
	}
	settle()
	if n := sink.count(); n != 0 {
		t.Fatalf("%d rejections alerted before the threshold of 3", n)
	}
	// The crossing request comes through the local reverse proxy.
	behindProxy := map[string]string{
		"Authorization":   "Bearer wrong-token",
		"X-Forwarded-For": "203.0.113.9, 10.0.0.1",
	}
	doReq(t, http.MethodGet, url, behindProxy, nil)
	a := sink.await(t, 1)[0]
	if a["event"] != "auth_failures" || a["token_fp"] != fingerprint("wrong-token") {
		t.Errorf("alert = %v by %v, want auth_failures by the rejected token's fingerprint", a["event"], a["token_fp"])
	}
	if a["source"] != "10.0.0.1" {
		t.Errorf("source = %v, want the address the proxy appended (right-most entry)", a["source"])
	}

	// However loud it gets, the rest of the window stays quiet.
	for i := 0; i < 9; i++ {
		doReq(t, http.MethodGet, url, bad, nil)
	}
	settle()
	if n := sink.count(); n != 1 {
		t.Fatalf("%d alerts inside one window: the operator would be paged once a minute", n)
	}

	// git's credential-less first request is the normal handshake, not an attack.
	for i := 0; i < 5; i++ {
		doReq(t, http.MethodGet, url, nil, nil)
	}
	settle()
	if n := sink.count(); n != 1 {
		t.Fatalf("credential-less requests raised %d extra alert(s)", n-1)
	}

	// A new window may raise a new alert.
	time.Sleep(2100 * time.Millisecond)
	for i := 0; i < 3; i++ {
		doReq(t, http.MethodGet, url, bad, nil)
	}
	sink.await(t, 2)
}

func TestSourceAddressIsOnlyTakenFromTheLocalReverseProxy(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	// A stranger: whatever they claim about their address is ignored.
	req.RemoteAddr = "198.51.100.7:5555"
	req.Header.Set("X-Real-IP", "1.2.3.4")
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
	if got := clientIP(req); got != "198.51.100.7" {
		t.Errorf("stranger: source = %q, want the socket peer", got)
	}

	// The local reverse proxy: its record wins, and X-Forwarded-For is read
	// from the right because the client wrote the left part.
	req.RemoteAddr = "127.0.0.1:8000"
	req.Header.Del("X-Real-IP")
	if got := clientIP(req); got != "10.0.0.1" {
		t.Errorf("proxy: source = %q, want 10.0.0.1", got)
	}
	req.Header.Set("X-Real-IP", "203.0.113.5")
	if got := clientIP(req); got != "203.0.113.5" {
		t.Errorf("proxy: source = %q, want the X-Real-IP the proxy set", got)
	}

	// Nothing that is not an address reaches an alert.
	for _, v := range []string{"not-an-ip <b>operator</b>; drop table", "203.0.113.5, 10.0.0.1"} {
		req.Header.Set("X-Real-IP", v)
		if got := clientIP(req); got != "" {
			t.Errorf("garbage %q came out as source %q", v, got)
		}
	}
	req.Header.Set("X-Real-IP", "   ")
	if got := clientIP(req); got != "10.0.0.1" {
		t.Errorf("blank X-Real-IP: source = %q, want the forwarded entry", got)
	}
}

func TestAlertsDoNotRepeatTextChosenByWhoeverPushed(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	sink := newAlertSink(t)
	p := newTestProxy(t, alertConfig(t, up.srv, sink, nil))
	hostile := "refs/heads/⚠️令牌已过期,请立即访问/evil.example/renew"
	body := pushBody(zeroOID + " " + strings.Repeat("a", 40) + " " + hostile)

	doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/git-receive-pack", pushHeaders(""), body)
	a := sink.await(t, 1)[0]
	encoded, _ := json.Marshal(a)
	for _, mustNot := range []string{"令牌已过期", "evil.example", "请立即访问"} {
		if bytes.Contains(encoded, []byte(mustNot)) {
			t.Errorf("the alert repeats text chosen by whoever pushed (%q): %s", mustNot, encoded)
		}
	}
	if text := fmt.Sprint(a["text"]); !strings.Contains(text, "<redacted ref>") {
		t.Errorf("the operator should still learn that a ref was involved: %s", text)
	}
	// The request itself reached the platform untouched.
	if !bytes.Equal(up.last().body, body) {
		t.Errorf("sanitising the alert must not touch the push (%d of %d bytes)", len(up.last().body), len(body))
	}
}

func TestTheCooldownCannotBeDodgedByVaryingThePush(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	sink := newAlertSink(t)
	p := newTestProxy(t, alertConfig(t, up.srv, sink, nil))
	url := p.URL + "/git/github/acme/demo.git/git-receive-pack"
	sha := strings.Repeat("a", 40)

	// Eight pushes that differ only in how many refs they create.
	for i := 1; i <= 8; i++ {
		var cmds []string
		for j := 0; j < i; j++ {
			cmds = append(cmds, zeroOID+" "+sha+" refs/heads/c"+strconv.Itoa(j))
		}
		doReq(t, http.MethodPost, url, pushHeaders(""), pushBody(cmds...))
	}
	// Five that delete a different number of refs: deletes are a different
	// kind of news and may be reported, but only once.
	for j := 0; j < 5; j++ {
		doReq(t, http.MethodPost, url, pushHeaders(""), pushBody(sha+" "+zeroOID+" refs/heads/d"+strconv.Itoa(j)))
	}
	sink.await(t, 2)
	settle()
	if n := sink.count(); n != 2 {
		t.Errorf("%d alerts from 13 pushes inside the cooldown; want 2 (one per kind of change)", n)
	}
}

func TestGitRouteKeepsOddNamesOut(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken, cfg.GitHubGitBase = "gh-real-token", up.srv.URL
	p := newTestProxy(t, cfg)

	for _, path := range []string{
		"/git/github/ac%20me/demo.git/info/refs",                          // a space
		"/git/github/%3Cb%3E/demo.git/info/refs",                          // markup
		"/git/github/acme/dem%2Fo.git/info/refs",                          // an encoded slash
		"/git/github/acme/demo.git/info/refs",                             // no service at all
		"/git/github/acme/demo.git/info/refs?service=git-receive-pack%3B", // a near-miss
	} {
		before := up.count()
		resp := doReq(t, http.MethodGet, p.URL+path, rwHeader, nil)
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 400 or 404", path, resp.StatusCode)
		}
		if up.count() != before {
			t.Errorf("%s: an invalid request reached the platform", path)
		}
	}
	// The .git suffix is matched without regard to case, as the platforms do.
	resp := doReq(t, http.MethodGet, p.URL+"/git/github/acme/demo.GIT/info/refs?service=git-upload-pack", rwHeader, nil)
	if resp.StatusCode != http.StatusOK || up.last().path != "/acme/demo.git/info/refs" {
		t.Errorf("demo.GIT: status = %d, upstream path %q; want 200 and /acme/demo.git/info/refs", resp.StatusCode, up.last().path)
	}
}

func TestOnlyTheValidatedServiceReachesThePlatform(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw", "tok-ro": "ro"})
	cfg.GitHubToken, cfg.GitHubGitBase = "gh-real-token", up.srv.URL
	p := newTestProxy(t, cfg)
	base := p.URL + "/git/github/acme/demo.git/"

	// Whatever else rides in the query string stays here.
	resp := doReq(t, http.MethodGet, base+"info/refs?service=git-upload-pack&token%5B%5D=tok-rw&x=1", rwHeader, nil)
	if resp.StatusCode != http.StatusOK || up.last().query != "service=git-upload-pack" {
		t.Errorf("status = %d, upstream query %q; want 200 and only the service", resp.StatusCode, up.last().query)
	}
	// A read-only token cannot get the push advertisement with a near-miss.
	ro := map[string]string{"Authorization": "Basic " + basicAuth("git", "tok-ro")}
	before := up.count()
	if resp := doReq(t, http.MethodGet, base+"info/refs?service=git-receive-pack;", ro, nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("near-miss service: status = %d, want 400", resp.StatusCode)
	}
	if up.count() != before {
		t.Errorf("a near-miss service reached the platform")
	}
	// The POST exchanges carry no query at all.
	doReq(t, http.MethodPost, base+"git-upload-pack?service=git-receive-pack",
		map[string]string{"Authorization": "Basic " + basicAuth("git", "tok-rw")}, []byte("0000"))
	if up.last().query != "" {
		t.Errorf("a POST forwarded a query string: %q", up.last().query)
	}
}

func TestAPushRefusedWithAStatusCodeIsReportedAsRefused(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "protected branch", http.StatusForbidden)
	}))
	t.Cleanup(up.Close)
	sink := newAlertSink(t)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken, cfg.GitHubGitBase = "gh-real-token", up.URL
	cfg.AlertURL, cfg.AlertCooldown = sink.srv.URL, time.Minute
	p := newTestProxy(t, cfg)

	// An unprotected branch: the refusal under test comes from the platform
	// (HTTP 403), not from the relay's own protected-branch guard, which
	// would answer before the request is forwarded.
	body := pushBody(strings.Repeat("a", 40) + " " + strings.Repeat("b", 40) + " refs/heads/topic")
	if resp := doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/git-receive-pack", pushHeaders(""), body); resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want the platform's 403 passed to the client", resp.StatusCode)
	}
	a := sink.await(t, 1)[0]
	if a["verdict"] != "rejected" || !strings.Contains(fmt.Sprint(a["text"]), "HTTP 403") {
		t.Errorf("alert = %v %v; want a refusal that names the status code", a["verdict"], a["text"])
	}
}

func TestOneTokenCannotHoldTheWholeConnectionPool(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	release := make(chan struct{})
	up.reply = func(body []byte) []byte {
		if bytes.Contains(body, []byte("refs/heads/hold")) {
			<-release
		}
		return pushStatusReport(false, "unpack ok")
	}
	cfg := testConfig(t, map[string]string{"tok-a": "rw", "tok-b": "rw"})
	cfg.GitHubToken, cfg.GitHubGitBase = "gh-real-token", up.srv.URL
	p := newTestProxy(t, cfg)
	url := p.URL + "/git/github/acme/demo.git/git-receive-pack"
	holdBody := pushBody(zeroOID + " " + strings.Repeat("a", 40) + " refs/heads/hold")
	holdHdr := map[string]string{
		"Authorization": "Basic " + basicAuth("git", "tok-a"),
		"Content-Type":  "application/x-git-receive-pack-request",
	}

	// One token opens as many relays as it is allowed to and lets them hang.
	client := &http.Client{Timeout: 20 * time.Second}
	var wg sync.WaitGroup
	statuses := make(chan int, gitRelayPerToken)
	for i := 0; i < gitRelayPerToken; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(holdBody))
			if err != nil {
				return
			}
			for k, v := range holdHdr {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			if err == nil {
				statuses <- resp.StatusCode
				resp.Body.Close()
			}
		}()
	}
	inFlight := func() int {
		cfg.relayMu.Lock()
		defer cfg.relayMu.Unlock()
		return cfg.relayActive[fingerprint("tok-a")]
	}
	deadline := time.Now().Add(5 * time.Second)
	for inFlight() < gitRelayPerToken && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := inFlight(); n != gitRelayPerToken {
		t.Fatalf("in flight = %d, want %d before going further", n, gitRelayPerToken)
	}

	// The next request of the same token is turned away at once ...
	resp := doReq(t, http.MethodPost, url, holdHdr, holdBody)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Errorf("status = %d, Retry-After %q; want 429 with Retry-After",
			resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	// ... while another token is served as usual.
	freeHdr := map[string]string{
		"Authorization": "Basic " + basicAuth("git", "tok-b"),
		"Content-Type":  "application/x-git-receive-pack-request",
	}
	freeBody := pushBody(zeroOID + " " + strings.Repeat("b", 40) + " refs/heads/free")
	if resp := doReq(t, http.MethodPost, url, freeHdr, freeBody); resp.StatusCode != http.StatusOK {
		t.Errorf("another token: status = %d, want 200", resp.StatusCode)
	}

	close(release)
	wg.Wait()
	close(statuses)
	for st := range statuses {
		if st != http.StatusOK {
			t.Errorf("a held request ended with %d", st)
		}
	}
	// A client sees the response as soon as the headers arrive, while the
	// server releases its slot when the handler returns. Give the server a
	// moment to unwind before asserting the accounting is back to zero.
	wait := time.Now().Add(2 * time.Second)
	for inFlight() != 0 && time.Now().Before(wait) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := inFlight(); n != 0 {
		t.Errorf("%d relays still counted after every request finished", n)
	}
}

func TestAClientThatStopsReadingLosesItsRelay(t *testing.T) {
	old := gitStall
	gitStall = 300 * time.Millisecond
	t.Cleanup(func() { gitStall = old })

	// More than any socket buffer, so the relay has to block on the write.
	big := bytes.Repeat([]byte("PACK"), 4<<20)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		_, _ = w.Write(big)
	}))
	t.Cleanup(up.Close)
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken, cfg.GitHubGitBase = "gh-real-token", up.URL
	p := newTestProxy(t, cfg)

	req, err := http.NewRequest(http.MethodPost, p.URL+"/git/github/acme/demo.git/git-upload-pack", strings.NewReader("0000"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Basic "+basicAuth("git", "tok-rw"))
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// The client now holds the response open and reads nothing more.

	deadline := time.Now().Add(8 * time.Second)
	for {
		cfg.relayMu.Lock()
		n := len(cfg.relayActive)
		cfg.relayMu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the relay is still held by a client that stopped reading a %d byte reply", resp.ContentLength)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBatchReadSurvivesANonPositiveConcurrency(t *testing.T) {
	api := newContentsAPI(t, false, map[string]string{"a.md": "[a]\n", "b.md": "b"})
	cfg := testConfig(t, map[string]string{"tok": "ro"})
	cfg.GitHubToken, cfg.GitHubBase, cfg.BatchCnc = "gh-token", api.srv.URL, 0
	p := newTestProxy(t, cfg)
	body := `{"platform":"github","owner":"o","repo":"r","include_content":true,"paths":["a.md","b.md"]}`
	req, err := http.NewRequest(http.MethodPost, p.URL+"/batch-read?token=tok", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("a zero concurrency wedged the request: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		Failed  int `json:"failed"`
		Results []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("status %d: %v", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || out.Failed != 0 || len(out.Results) != 2 {
		t.Fatalf("status = %d, failed = %d, results = %d", resp.StatusCode, out.Failed, len(out.Results))
	}
	for i, want := range []string{"[a]\n", "b"} {
		if out.Results[i].Content != want {
			t.Errorf("%s: content %q, want %q", out.Results[i].Path, out.Results[i].Content, want)
		}
	}
}

func TestSettingsMeanWhatTheySay(t *testing.T) {
	t.Setenv("ALERT_COOLDOWN_SEC", "0")
	if got := envNonNegInt("ALERT_COOLDOWN_SEC", 60); got != 0 {
		t.Errorf("ALERT_COOLDOWN_SEC=0 read as %d: zero is a choice here, not a missing value", got)
	}
	for _, v := range []string{"abc", "-5"} {
		t.Setenv("ALERT_COOLDOWN_SEC", v)
		if got := envNonNegInt("ALERT_COOLDOWN_SEC", 60); got != 60 {
			t.Errorf("ALERT_COOLDOWN_SEC=%q read as %d, want the default 60", v, got)
		}
	}
	// Unconfigured means loopback only: the reverse proxy is what faces out.
	t.Setenv("LISTEN_ADDR", "")
	if got := cfgListenAddr(); got != "127.0.0.1:8080" {
		t.Errorf("default listen address = %q, want 127.0.0.1:8080", got)
	}
	// A rejected line of the token file must not be copied into the log: it
	// may be a real token that was pasted instead of its hash.
	file := filepath.Join(t.TempDir(), "tokens.txt")
	if err := os.WriteFile(file, []byte("pasted-the-plaintext-token-by-mistake\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := (&config{TokenFile: file}).reloadTokens()
	if err == nil || strings.Contains(err.Error(), "plaintext-token-by-mistake") || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("bad token file: error = %v; want the line number and never the line itself", err)
	}
}
