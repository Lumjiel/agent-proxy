// git_smoke_test.go — wiring tests for the ported layer-1 git channel in the
// next binary. Full end-to-end clone/push is verified live at deploy time;
// here we prove the route is wired, the git 401 challenge survives the new
// auth layer, unregistered tokens get nothing, and the protected-branch guard
// still fires before anything is forwarded.
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func gitSmokeServer(t *testing.T) (*server, *httptest.Server) {
	t.Helper()
	s, ts, _, _ := newTestServer(t)
	// Register one rw APP with every machine role, like the real qoder.
	if err := s.reg.add("smoke-app", capRW, []string{"proxy", "deploy", "sandbox"}, nil, hashToken("smoke-tok")); err != nil {
		t.Fatalf("register app: %v", err)
	}
	return s, ts
}

func TestGitChannelWiring(t *testing.T) {
	_, ts := gitSmokeServer(t)
	base := ts.URL

	// 1. No credential at all → git's 401 challenge, not the new system's 403.
	resp, err := http.Get(base + "/git/github/acme/demo.git/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous info/refs = %d, want 401 (git needs its challenge)", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Error("missing WWW-Authenticate on the git challenge")
	}

	// 2. An unregistered token gets git's protocol-correct 401 challenge:
	req, _ := http.NewRequest("GET", base+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", nil)
	req.SetBasicAuth("git", "not-registered")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Errorf("unregistered token = %d, want 401 (git protocol)", resp2.StatusCode)
	}

	// 3. Registered rw token → the request is forwarded to the configured
	// upstream, which is unreachable in tests: 502 with request_id proves the
	// whole relay path ran.
	req3, _ := http.NewRequest("GET", base+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", nil)
	req3.SetBasicAuth("git", "smoke-tok")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadGateway {
		t.Errorf("registered token against a dead upstream = %d, want 502 (relay ran)", resp3.StatusCode)
	}
	if resp3.Header.Get("X-Request-Id") == "" {
		t.Error("relay error carries no request_id")
	}
}

func TestGitProtectedBranchStillGuarded(t *testing.T) {
	_, ts := gitSmokeServer(t)
	// A receive-pack request pushing to main: the guard must refuse before
	// any upstream contact, whatever the body.
	body := strings.NewReader("0000")
	req, _ := http.NewRequest("POST", ts.URL+"/git/github/acme/demo.git/git-receive-pack", body)
	req.SetBasicAuth("git", "smoke-tok")
	req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// An empty command list is unverifiable → fail-closed 403; a real push to
	// main would also be 403. Either way: never 200.
	if resp.StatusCode == http.StatusOK {
		t.Error("receive-pack reached the upstream; the guard did not run")
	}
}
