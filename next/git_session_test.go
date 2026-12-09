package main

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
)

func TestGitRelayAcceptsSessionAndAuditsKind(t *testing.T) {
	s, ts := gitSmokeServer(t)

	// Mint a session from the registered root ticket.
	status, out := call(t, ts, http.MethodPost, "/auth/token", "smoke-tok", nil)
	if status != http.StatusOK {
		t.Fatalf("mint session: status %d body %v", status, out)
	}
	sess, _ := out["token"].(string)

	// The session ticket is accepted on the git relay; the dead upstream
	// answers 502, which proves the whole relay path ran with the session.
	req, _ := http.NewRequest("GET", ts.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", nil)
	req.SetBasicAuth("git", sess)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("session on git relay = %d, want 502 (relay ran)", resp.StatusCode)
	}

	raw, err := os.ReadFile(s.cfg.AuditFile)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var sawSession bool
	for _, line := range splitLines(string(raw)) {
		if line == "" {
			continue
		}
		var rec map[string]interface{}
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec["ticket"] == "session" && rec["fp"] == fingerprint(hashToken(sess)) {
			sawSession = true
		}
	}
	if !sawSession {
		t.Error("git relay audit has no ticket=session line for the minted session")
	}
}

func TestGitRelayCanaryBlocksRestrictedRootButAllowsSession(t *testing.T) {
	s, ts := gitSmokeServer(t)
	s.cfg.RootMintOnlyApps = map[string]bool{"smoke-app": true}

	// A restricted root ticket is refused at the relay.
	req, _ := http.NewRequest("GET", ts.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", nil)
	req.SetBasicAuth("git", "smoke-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("restricted root on git relay = %d, want 403", resp.StatusCode)
	}

	// A minted session still passes the canary gate.
	status, out := call(t, ts, http.MethodPost, "/auth/token", "smoke-tok", nil)
	if status != http.StatusOK {
		t.Fatalf("mint under canary: status %d body %v", status, out)
	}
	sess, _ := out["token"].(string)
	req2, _ := http.NewRequest("GET", ts.URL+"/git/github/acme/demo.git/info/refs?service=git-upload-pack", nil)
	req2.SetBasicAuth("git", sess)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode == http.StatusForbidden || resp2.StatusCode == http.StatusUnauthorized {
		t.Errorf("session blocked by canary on git relay: status %d", resp2.StatusCode)
	}
}
