package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// logKey is where the server records events for a repository this month.
func logKey(owner, repo string) string {
	return "project/" + owner + "/" + repo + "/log-" + time.Now().UTC().Format("2006-01")
}

// readLog returns the entries the server appended to a monthly log.
func readLog(t *testing.T, s *server, key string) []event {
	t.Helper()
	rec, found, err := s.state.read(stateSharedScope, key)
	if err != nil {
		t.Fatalf("read %s: %v", key, err)
	}
	if !found {
		return nil
	}
	var out []event
	if err := json.Unmarshal(rec.Value, &out); err != nil {
		t.Fatalf("log %s is not an array of events: %v (%s)", key, err, rec.Value)
	}
	return out
}

func TestMergedPRIsRecordedByTheServer(t *testing.T) {
	s, _, _, _ := newTestServer(t)

	s.observeProxyCall("app-a", "github", http.MethodPut, "/repos/lumjiel/agent-proxy/pulls/62/merge", 200, "", "")
	evs := readLog(t, s, logKey("lumjiel", "agent-proxy"))
	if len(evs) != 1 {
		t.Fatalf("log = %v, want one entry", evs)
	}
	if evs[0].Kind != evPRMerged || evs[0].Ref != "#62" || evs[0].App != "app-a" {
		t.Errorf("entry = %+v, want a pr_merged for #62 by app-a", evs[0])
	}
	if evs[0].TS == "" {
		t.Error("entry has no ts")
	}
}

func TestIssueOpenedClosedAndReopenedAreRecorded(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	key := logKey("o", "r")

	s.observeProxyCall("app-a", "github", http.MethodPost, "/repos/o/r/issues", 201, "#7", "")
	s.observeProxyCall("app-b", "gitee", http.MethodPatch, "/repos/o/r/issues/7", 200, "", "closed")
	s.observeProxyCall("app-b", "gitee", http.MethodPatch, "/repos/o/r/issues/7", 200, "", "open")

	evs := readLog(t, s, key)
	if len(evs) != 3 {
		t.Fatalf("log = %v, want three entries", evs)
	}
	if evs[0].Kind != evIssueOpened || evs[0].Ref != "#7" {
		t.Errorf("entry 0 = %+v, want issue_opened #7", evs[0])
	}
	if evs[1].Kind != evIssueClosed || evs[1].Ref != "#7" {
		t.Errorf("entry 1 = %+v, want issue_closed #7", evs[1])
	}
	if evs[2].Kind != evIssueOpened || evs[2].App != "app-b" {
		t.Errorf("entry 2 = %+v, want a reopen by app-b", evs[2])
	}
}

func TestOnlySuccessfulRepositoryCallsAreRecorded(t *testing.T) {
	s, _, _, _ := newTestServer(t)

	// A failed merge is not a merge.
	s.observeProxyCall("app-a", "github", http.MethodPut, "/repos/o/r/pulls/9/merge", 500, "", "")
	// Nor is a path that belongs to no repository.
	s.observeProxyCall("app-a", "github", http.MethodGet, "/user", 200, "", "")
	// Nor is a call that merely mentions an issue.
	s.observeProxyCall("app-a", "github", http.MethodPost, "/repos/o/r/issues/9/comments", 201, "", "")

	if evs := readLog(t, s, logKey("o", "r")); len(evs) != 0 {
		t.Errorf("log = %v, want nothing recorded", evs)
	}
}

func TestPushIsRecorded(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	s.observePush("app-a", "o", "r", "refs/heads/agent/personal-agent/61-layer3")

	evs := readLog(t, s, logKey("o", "r"))
	if len(evs) != 1 || evs[0].Kind != evBranchPushed {
		t.Fatalf("log = %v, want one branch_pushed", evs)
	}
	if evs[0].Ref != "refs/heads/agent/personal-agent/61-layer3" {
		t.Errorf("ref = %q", evs[0].Ref)
	}
}

func TestWritingAProjectKeyIsRecordedWithoutItsValue(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	if status, out := putState(t, ts, a, stateSharedScope, "project/o/r",
		map[string]interface{}{"goal": "ship layer 3", "secret_note": "do not log me"}, nil); status != http.StatusOK {
		t.Fatalf("write project file: status = %d (body %v)", status, out)
	}
	evs := readLog(t, s, logKey("o", "r"))
	if len(evs) != 1 || evs[0].Kind != evStateWritten {
		t.Fatalf("log = %v, want one state_written", evs)
	}
	if evs[0].Ref != "shared/project/o/r" {
		t.Errorf("ref = %q, want the scope and key", evs[0].Ref)
	}
	raw, _ := json.Marshal(evs[0])
	if strings.Contains(string(raw), "do not log me") {
		t.Errorf("event leaked the value: %s", raw)
	}

	// A key that belongs to no repository stays in the audit log alone.
	if status, _ := putState(t, ts, a, stateSharedScope, "apps/app-a",
		map[string]interface{}{"name": "app-a"}, nil); status != http.StatusOK {
		t.Fatal("write app profile failed")
	}
	if evs := readLog(t, s, logKey("o", "r")); len(evs) != 1 {
		t.Errorf("log = %v, want still one entry", evs)
	}
	// A private key is not a project event either.
	if status, _ := putState(t, ts, a, "app:app-a", "scratch", map[string]interface{}{"x": 1}, nil); status != http.StatusOK {
		t.Fatal("write private key failed")
	}
	if evs := readLog(t, s, logKey("o", "r")); len(evs) != 1 {
		t.Errorf("log = %v, want still one entry", evs)
	}
}

func TestLogRotatesByMonthAndKeepsTheOldMonth(t *testing.T) {
	s, _, _, _ := newTestServer(t)

	s.appendEvent("o", "r", event{TS: "2026-01-15T10:00:00Z", App: "app-a", Kind: evBranchPushed, Ref: "refs/heads/a"})
	s.appendEvent("o", "r", event{TS: "2026-02-02T10:00:00Z", App: "app-a", Kind: evBranchPushed, Ref: "refs/heads/b"})

	jan := readLog(t, s, "project/o/r/log-2026-01")
	feb := readLog(t, s, "project/o/r/log-2026-02")
	if len(jan) != 1 || jan[0].Ref != "refs/heads/a" {
		t.Errorf("january log = %v", jan)
	}
	if len(feb) != 1 || feb[0].Ref != "refs/heads/b" {
		t.Errorf("february log = %v", feb)
	}
}

func TestAnEventNeverOverwritesAValueThatIsNotALog(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	key := logKey("o", "r")

	if _, err := s.state.put(stateRecord{
		Scope: stateSharedScope, Key: key,
		Value: json.RawMessage(`{"note":"an agent parked something here"}`),
		Rev:   1, UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		UpdatedBy: stateActor{App: "app-a"},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	s.appendEvent("o", "r", event{App: "app-a", Kind: evBranchPushed, Ref: "refs/heads/x"})

	rec, found, err := s.state.read(stateSharedScope, key)
	if err != nil || !found {
		t.Fatalf("read: %v found=%v", err, found)
	}
	var v map[string]string
	if err := json.Unmarshal(rec.Value, &v); err != nil {
		t.Fatalf("the parked value was overwritten: %s", rec.Value)
	}
	if v["note"] != "an agent parked something here" {
		t.Errorf("value = %v", v)
	}
}

func TestRecordingAnEventNeverPanicsOnABadOwner(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	// No owner or repo: nothing to attach the event to, and no crash.
	s.appendEvent("", "r", event{App: "app-a", Kind: evBranchPushed})
	s.observeStateWrite("app-a", stateSharedScope, "project/only-owner")
	s.observeStateWrite("app-a", "app:app-a", "project/o/r")
	if _, found, _ := s.state.read(stateSharedScope, "project/o/r/log-"+time.Now().UTC().Format("2006-01")); found {
		t.Error("an event was recorded for a path that names no repository")
	}
}
