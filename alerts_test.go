package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// alertSink stands in for the operator's webhook and collects what arrives.
// Delivery is asynchronous, so tests poll for what they expect.
type alertSink struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []map[string]interface{}
}

func newAlertSink(t *testing.T) *alertSink {
	s := &alertSink{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&m)
		s.mu.Lock()
		s.got = append(s.got, m)
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *alertSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

// await returns once n alerts have arrived, and fails if they do not.
func (s *alertSink) await(t *testing.T, n int) []map[string]interface{} {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.count() < n {
		if time.Now().After(deadline) {
			t.Fatalf("wanted %d alert(s), got %d", n, s.count())
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]interface{}(nil), s.got...)
}

// settle gives a delivery that should NOT happen the time to show up.
func settle() { time.Sleep(300 * time.Millisecond) }

const zeroOID = "0000000000000000000000000000000000000000"

func pktLine(payload string) []byte {
	return []byte(fmt.Sprintf("%04x%s", len(payload)+4, payload))
}

// pushBody builds a receive-pack request: the ref-update commands (the first
// one carries the capabilities), a flush-pkt, then the packfile.
func pushBody(commands ...string) []byte {
	var b []byte
	for i, c := range commands {
		if i == 0 {
			c += "\x00report-status agent=git/2.55"
		}
		b = append(b, pktLine(c+"\n")...)
	}
	return append(append(b, "0000"...), "PACK fake-pack-bytes"...)
}

func alertConfig(t *testing.T, up *httptest.Server, sink *alertSink, tweak func(*config)) *config {
	t.Helper()
	cfg := testConfig(t, map[string]string{"tok-rw": "rw"})
	cfg.GitHubToken, cfg.GitHubGitBase = "gh-real-token", up.URL
	cfg.AlertURL, cfg.AlertCooldown = sink.srv.URL, time.Minute
	cfg.AlertAuthFailures, cfg.AlertAuthWindow = 3, time.Minute
	if tweak != nil {
		tweak(cfg)
	}
	return cfg
}

func pushHeaders(encoding string) map[string]string {
	hdr := map[string]string{
		"Authorization": "Basic " + basicAuth("git", "tok-rw"),
		"Content-Type":  "application/x-git-receive-pack-request",
	}
	if encoding != "" {
		hdr["Content-Encoding"] = encoding
	}
	return hdr
}

func postPush(t *testing.T, p *httptest.Server, body []byte) {
	t.Helper()
	resp := doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/git-receive-pack", pushHeaders(""), body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("push: status = %d, want 200: %s", resp.StatusCode, bodyOf(t, resp))
	}
}

func refsOf(t *testing.T, a map[string]interface{}) string {
	t.Helper()
	raw, _ := a["refs"].([]interface{})
	parts := make([]string, 0, len(raw))
	for _, x := range raw {
		m := x.(map[string]interface{})
		parts = append(parts, fmt.Sprintf("%v %v", m["ref"], m["action"]))
	}
	return strings.Join(parts, ", ")
}

func TestPushAlertNamesTheRefsAndLeavesTheRequestByteForByte(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	sink := newAlertSink(t)
	p := newTestProxy(t, alertConfig(t, up.srv, sink, nil))
	body := pushBody(
		zeroOID+" "+strings.Repeat("a", 40)+" refs/heads/feature",
		strings.Repeat("b", 40)+" "+zeroOID+" refs/heads/topic",
		zeroOID+" "+strings.Repeat("c", 40)+" refs/heads/feat/new")
	postPush(t, p, body)

	if !bytes.Equal(up.last().body, body) {
		t.Fatalf("the platform did not receive the push byte for byte (%d of %d bytes)", len(up.last().body), len(body))
	}
	a := sink.await(t, 1)[0]
	if a["event"] != "push" || a["repo"] != "acme/demo" {
		t.Errorf("alert = %v on %v, want push on acme/demo", a["event"], a["repo"])
	}
	if got, want := refsOf(t, a), "refs/heads/feature create, refs/heads/topic delete, refs/heads/feat/new create"; got != want {
		t.Errorf("refs = %q, want %q", got, want)
	}
	if a["token_fp"] != fingerprint("tok-rw") {
		t.Errorf("token_fp = %v, want the fingerprint only", a["token_fp"])
	}
	encoded, _ := json.Marshal(a)
	for _, secret := range []string{"tok-rw", "gh-real-token"} {
		if bytes.Contains(encoded, []byte(secret)) {
			t.Errorf("the alert carries a credential (%q): %s", secret, encoded)
		}
	}
}

// The branch guard is a security boundary: a push whose ref updates
// cannot be read cleanly must be REFUSED, not forwarded with zero refs
// (which used to mean "no protected ref was requested" and let a shallow
// force-push reach main). A well-formed push, including a gzip-compressed
// one, still goes through with its body byte-for-byte intact.
func TestPushParsingFailsClosed(t *testing.T) {
	good := pushBody(zeroOID + " " + strings.Repeat("a", 40) + " refs/heads/feature")
	compressed := compressGzip(t, good)
	cases := []struct {
		name, encoding string
		body           []byte
		allowed        bool
	}{
		{"compressed request", "gzip", compressed, true},
		{"plain request", "", good, true},
		{"not pkt-line data", "", []byte("this is not a pkt-line stream"), false},
		{"length longer than the body", "", []byte("00a4too short"), false},
		{"empty command list", "", pushBody(), false},
		{"shallow preamble", "", append(pktLine("shallow "+strings.Repeat("9", 40)+"\n"), append(pktLine(zeroOID+" "+strings.Repeat("a", 40)+" refs/heads/feature\n"), "0000"...)...), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := newFakeGitHost(t, http.StatusOK)
			sink := newAlertSink(t)
			p := newTestProxy(t, alertConfig(t, up.srv, sink, nil))
			hdr := pushHeaders(tc.encoding)
			resp := doReq(t, http.MethodPost, p.URL+"/git/github/acme/demo.git/git-receive-pack", hdr, tc.body)
			want := http.StatusOK
			if !tc.allowed {
				want = http.StatusForbidden
			}
			if resp.StatusCode != want {
				t.Fatalf("status = %d, want %d: %s", resp.StatusCode, want, bodyOf(t, resp))
			}
			if tc.allowed {
				// A gzip push arrives inflated at the platform (we drop the
				// Content-Encoding header); every other body is byte-exact.
				wantBody := tc.body
				if tc.encoding == "gzip" {
					zr, err := gzip.NewReader(bytes.NewReader(tc.body))
					if err != nil {
						t.Fatal(err)
					}
					wantBody, err = io.ReadAll(zr)
					if err != nil {
						t.Fatal(err)
					}
				}
				if !bytes.Equal(up.last().body, wantBody) {
					t.Errorf("the request was altered (%d of %d bytes reached the platform)", len(up.last().body), len(wantBody))
				}
				raw, _ := sink.await(t, 1)[0]["refs"].([]interface{})
				if len(raw) == 0 {
					t.Error("the platform's verdict should still be reported")
				}
			} else if got := up.count(); got != 0 {
				t.Errorf("an unverifiable push reached the platform (%d calls)", got)
			}
		})
	}
}

func TestAnEmptyPushIsNotNews(t *testing.T) {
	// Four bytes, HTTP 200, no ref touched: must neither alert nor take up
	// a cooldown slot that would hide a real push afterwards.
	up := newFakeGitHost(t, http.StatusOK)
	sink := newAlertSink(t)
	p := newTestProxy(t, alertConfig(t, up.srv, sink, nil))
	url := p.URL + "/git/github/acme/demo.git/git-receive-pack"
	doReq(t, http.MethodPost, url, pushHeaders(""), []byte("0000"))
	settle()
	if n := sink.count(); n != 0 {
		t.Fatalf("an empty push produced %d alert(s)", n)
	}
	doReq(t, http.MethodPost, url, pushHeaders(""), pushBody(strings.Repeat("a", 40)+" "+strings.Repeat("b", 40)+" refs/heads/feature"))
	if a := sink.await(t, 1)[0]; a["verdict"] != "accepted" {
		t.Errorf("the real push right after an empty one was not reported as accepted: %v", a["verdict"])
	}
}

func TestRepeatedPushesCollapseButADeleteIsNeverHidden(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	sink := newAlertSink(t)
	p := newTestProxy(t, alertConfig(t, up.srv, sink, nil))
	update := pushBody(strings.Repeat("a", 40) + " " + strings.Repeat("b", 40) + " refs/heads/feature")
	postPush(t, p, update)
	postPush(t, p, update)
	sink.await(t, 1)
	settle()
	if n := sink.count(); n != 1 {
		t.Errorf("two identical updates produced %d alerts, want 1", n)
	}

	postPush(t, p, pushBody(strings.Repeat("b", 40)+" "+zeroOID+" refs/heads/feature"))
	second := sink.await(t, 2)[1]
	if text, _ := second["text"].(string); !strings.Contains(text, "delete") {
		t.Errorf("a delete right after an update must still be reported, got: %q", text)
	}
}

func TestCooldownOffMeansEveryPushIsReported(t *testing.T) {
	up := newFakeGitHost(t, http.StatusOK)
	sink := newAlertSink(t)
	p := newTestProxy(t, alertConfig(t, up.srv, sink, func(cfg *config) { cfg.AlertCooldown = 0 }))
	update := pushBody(strings.Repeat("a", 40) + " " + strings.Repeat("b", 40) + " refs/heads/feature")
	postPush(t, p, update)
	postPush(t, p, update)
	sink.await(t, 2)
}

func TestRefusedUpstreamCredentialAlertsOnce(t *testing.T) {
	up := newFakeGitHost(t, http.StatusUnauthorized)
	sink := newAlertSink(t)
	p := newTestProxy(t, alertConfig(t, up.srv, sink, nil))
	url := p.URL + "/git/github/acme/demo.git/info/refs?service=git-upload-pack"

	doReq(t, http.MethodGet, url, rwHeader, nil)
	doReq(t, http.MethodGet, url, rwHeader, nil)
	a := sink.await(t, 1)[0]
	if a["event"] != "upstream_credential" || a["repo"] != "acme/demo" {
		t.Errorf("alert = %v on %v, want upstream_credential on acme/demo", a["event"], a["repo"])
	}
	if text, _ := a["text"].(string); !strings.Contains(text, "GITHUB_TOKEN") {
		t.Errorf("the operator should be told which setting to fix, got: %q", text)
	}
	settle()
	if n := sink.count(); n != 1 {
		t.Errorf("a second refusal produced another alert (%d total); the cooldown should hold it", n)
	}
}

func TestAlertFormatsMatchTheCommonBots(t *testing.T) {
	inner := func(m map[string]interface{}, outer, inner string) string {
		container, _ := m[outer].(map[string]interface{})
		if container == nil {
			return ""
		}
		return fmt.Sprint(container[inner])
	}
	cases := []struct {
		format string
		check  func(map[string]interface{}) bool
	}{
		{"feishu", func(m map[string]interface{}) bool {
			return m["msg_type"] == "text" && strings.Contains(inner(m, "content", "text"), "push accepted")
		}},
		{"wecom", func(m map[string]interface{}) bool {
			return m["msgtype"] == "text" && strings.Contains(inner(m, "text", "content"), "push accepted")
		}},
		{"dingtalk", func(m map[string]interface{}) bool {
			return m["msgtype"] == "text" && strings.Contains(inner(m, "text", "content"), "push accepted")
		}},
		{"", func(m map[string]interface{}) bool { return m["event"] == "push" && m["repo"] == "acme/demo" }},
	}
	for _, tc := range cases {
		up := newFakeGitHost(t, http.StatusOK)
		sink := newAlertSink(t)
		p := newTestProxy(t, alertConfig(t, up.srv, sink, func(cfg *config) { cfg.AlertFormat = tc.format }))
		postPush(t, p, pushBody(strings.Repeat("a", 40)+" "+strings.Repeat("b", 40)+" refs/heads/feature"))
		if a := sink.await(t, 1)[0]; !tc.check(a) {
			t.Errorf("format %q: unexpected payload %v", tc.format, a)
		}
	}
}

func TestNothingIsSentWithoutAWebhook(t *testing.T) {
	sink := newAlertSink(t)
	up := newFakeGitHost(t, http.StatusOK)
	cfg := alertConfig(t, up.srv, sink, func(cfg *config) {
		cfg.AlertURL, cfg.AlertAuthFailures = "", 1
	})
	p := newTestProxy(t, cfg)
	postPush(t, p, pushBody(strings.Repeat("a", 40)+" "+strings.Repeat("b", 40)+" refs/heads/feature"))
	bad := map[string]string{"Authorization": "Bearer wrong-token"}
	for i := 0; i < 3; i++ {
		doReq(t, http.MethodGet, p.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", bad, nil)
	}
	settle()
	if n := sink.count(); n != 0 {
		t.Errorf("%d alert(s) were sent although no webhook is configured", n)
	}
}
