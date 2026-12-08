package main

// Coverage for issue #53: a session is minted by the server, signed, bound to
// the app the token resolves to, and expires. Nothing here may ever refuse a
// normal call — a bad session only loses attribution.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sessionProxy(t *testing.T, api *commentAPI) *httptest.Server {
	t.Helper()
	cfg := testConfig(t, map[string]string{"rw-tok": "rw", "other-tok": "rw", "anon-tok": "rw"})
	cfg.GitHubToken, cfg.GitHubBase = "gh-token", api.srv.URL
	cfg.SessionSecret = "test-secret"
	cfg.SessionTTL = time.Hour
	writeSources(t, cfg,
		hashToken("rw-tok")+" claude-code-ios iPhone 17 Pro",
		hashToken("other-tok")+" codex-cli-macos Mac Studio",
	)
	return newTestProxy(t, cfg)
}

// mint calls POST /session and returns the decoded answer.
func mint(t *testing.T, p *httptest.Server, token string) (int, map[string]interface{}) {
	t.Helper()
	resp := postJSON(t, p, "/session", token, nil, `{}`)
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]interface{}{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestSessionRoundTripAndTampering(t *testing.T) {
	api := newCommentAPI(t)
	p := sessionProxy(t, api)

	st, out := mint(t, p, "rw-tok")
	if st != http.StatusOK {
		t.Fatalf("POST /session = %d, want 200 (%v)", st, out)
	}
	if out["app"] != "claude-code-ios" || out["device"] != "iPhone 17 Pro" {
		t.Errorf("session answered with the wrong identity: %v", out)
	}
	id, _ := out["session_id"].(string)
	short, _ := out["session"].(string)
	if !strings.HasPrefix(id, "s1.") || len(short) != 8 {
		t.Fatalf("malformed session id %q / short %q", id, short)
	}

	cfg := &config{SessionSecret: "test-secret", SessionTTL: time.Hour}
	if got, state := cfg.verifySession(id, "claude-code-ios", time.Now()); state != sessionOK || got != short {
		t.Errorf("verify = (%q, %q), want (%q, ok)", got, state, short)
	}
	// Another app may not present it.
	if _, state := cfg.verifySession(id, "codex-cli-macos", time.Now()); state != sessionMismatch {
		t.Errorf("cross-app verify state = %q, want %q", state, sessionMismatch)
	}
	// Editing any byte breaks the signature.
	tampered := id[:len(id)-2] + "xy"
	if _, state := cfg.verifySession(tampered, "claude-code-ios", time.Now()); state != sessionInvalid {
		t.Errorf("tampered verify state = %q, want %q", state, sessionInvalid)
	}
	// An old id is expired, not invalid.
	old, _, _, err := cfg.mintSession("claude-code-ios", time.Now().Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, state := cfg.verifySession(old, "claude-code-ios", time.Now()); state != sessionExpired {
		t.Errorf("expired verify state = %q, want %q", state, sessionExpired)
	}
}

func TestUnregisteredTokenCannotMintASession(t *testing.T) {
	api := newCommentAPI(t)
	p := sessionProxy(t, api)

	st, out := mint(t, p, "anon-tok")
	if st != http.StatusForbidden {
		t.Fatalf("unregistered POST /session = %d, want 403", st)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "source-registered") {
		t.Errorf("403 does not explain why: %v", out)
	}
}

func TestSessionAppearsInTheSourceLineAndTheTrailer(t *testing.T) {
	api := newCommentAPI(t)
	p := sessionProxy(t, api)

	_, out := mint(t, p, "rw-tok")
	id, _ := out["session_id"].(string)
	short, _ := out["session"].(string)

	resp := postJSON(t, p, "/proxy", "rw-tok", map[string]string{sessionHeader: id},
		`{"platform":"github","method":"POST","path":"/repos/o/r/issues/12/comments","body":{"body":"verdict: approved"}}`)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("comment status = %d, want 2xx", resp.StatusCode)
	}
	_, body := api.last()
	if !strings.HasPrefix(body, "> source: claude-code-ios · device: iPhone 17 Pro · session: "+short) {
		t.Errorf("source line lacks the session:\n%q", body)
	}

	// A call without the header must still work, and must carry no session.
	resp = postJSON(t, p, "/proxy", "rw-tok", nil,
		`{"platform":"github","method":"POST","path":"/repos/o/r/issues/12/comments","body":{"body":"no session here"}}`)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("comment without session = %d, want 2xx", resp.StatusCode)
	}
	if _, body := api.last(); strings.Contains(body, "session:") {
		t.Errorf("a call without a session must not claim one:\n%q", body)
	}
}

func TestForeignOrBrokenSessionNeverBlocksTheCall(t *testing.T) {
	api := newCommentAPI(t)
	p := sessionProxy(t, api)

	_, out := mint(t, p, "other-tok")
	foreign, _ := out["session_id"].(string)

	for name, header := range map[string]string{
		"another app's session": foreign,
		"garbage":               "s1.not-a-session.not-a-signature",
		"empty":                 "",
	} {
		resp := postJSON(t, p, "/proxy", "rw-tok", map[string]string{sessionHeader: header},
			`{"platform":"github","method":"POST","path":"/repos/o/r/issues/12/comments","body":{"body":"still works"}}`)
		if resp.StatusCode/100 != 2 {
			t.Errorf("%s: status = %d, want 2xx (a bad session must not block the call)", name, resp.StatusCode)
		}
		if _, body := api.last(); strings.Contains(body, "session:") {
			t.Errorf("%s: an unverified session leaked into the source line:\n%q", name, body)
		}
	}
}

func TestAboutTellsTheCallerWhoItIs(t *testing.T) {
	api := newCommentAPI(t)
	p := sessionProxy(t, api)

	resp := doReq(t, http.MethodGet, p.URL+"/about",
		map[string]string{"Authorization": "Bearer rw-tok"}, nil)
	raw, _ := io.ReadAll(resp.Body)
	var out struct {
		You map[string]interface{} `json:"you"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode /about: %v", err)
	}
	if out.You["app"] != "claude-code-ios" || out.You["scope"] != "rw" || out.You["registered"] != true {
		t.Errorf("/about you block = %v", out.You)
	}

	resp = doReq(t, http.MethodGet, p.URL+"/about",
		map[string]string{"Authorization": "Bearer anon-tok"}, nil)
	raw, _ = io.ReadAll(resp.Body)
	out.You = nil
	_ = json.Unmarshal(raw, &out)
	if out.You["registered"] != false || out.You["app"] != "" {
		t.Errorf("unregistered /about you block = %v", out.You)
	}
}
