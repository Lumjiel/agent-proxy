package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func eventsGet(t *testing.T, ts *httptest.Server, token, query string) (int, map[string]interface{}) {
	t.Helper()
	return call(t, ts, http.MethodGet, "/events"+query, token, nil)
}

func TestEventsIsEmptyWhenNothingWasRecorded(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	status, out := eventsGet(t, ts, tok, "?owner=Lumjiel&repo=agent-proxy")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}
	if ev, _ := out["events"].([]interface{}); len(ev) != 0 {
		t.Errorf("events = %v, want an empty list", out["events"])
	}
	if out["total"] != float64(0) || out["truncated"] != false {
		t.Errorf("total/truncated = %v/%v, want 0/false", out["total"], out["truncated"])
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "no events") {
		t.Errorf("note = %q, want it to say nothing was recorded", note)
	}
	if out["month"] != time.Now().UTC().Format("200601") {
		t.Errorf("month = %v, want the current month", out["month"])
	}
}

func TestEventsReturnsWhatWasAppendedInOrder(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	s.appendEvent("Lumjiel", "agent-proxy", event{TS: "2026-12-01T10:00:00Z", App: "qoder", Kind: evIssueOpened, Ref: "#1", Summary: "opened"})
	s.appendEvent("Lumjiel", "agent-proxy", event{TS: "2026-12-02T10:00:00Z", App: "qoder", Kind: evPRMerged, Ref: "#2", Summary: "merged"})
	s.appendEvent("Lumjiel", "agent-proxy", event{TS: "2026-12-03T10:00:00Z", App: "other", Kind: evBranchPushed, Ref: "refs/heads/x", Summary: "pushed"})

	status, out := eventsGet(t, ts, tok, "?owner=Lumjiel&repo=agent-proxy&month=202612")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}
	ev, _ := out["events"].([]interface{})
	if len(ev) != 3 || out["total"] != float64(3) || out["truncated"] != false {
		t.Fatalf("events/total/truncated = %d/%v/%v, want 3/3/false", len(ev), out["total"], out["truncated"])
	}
	first, _ := ev[0].(map[string]interface{})
	last, _ := ev[2].(map[string]interface{})
	if first["kind"] != evIssueOpened || last["kind"] != evBranchPushed {
		t.Errorf("order = %v … %v, want oldest first", first["kind"], last["kind"])
	}
	if first["app"] != "qoder" || first["ref"] != "#1" || first["summary"] != "opened" {
		t.Errorf("first event = %v, want the fields as they were written", first)
	}
}

func TestEventsLimitReturnsTheMostRecent(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")
	for _, day := range []string{"01", "02", "03"} {
		s.appendEvent("o", "r", event{TS: "2026-12-" + day + "T10:00:00Z", App: "qoder", Kind: evStateWritten, Ref: day})
	}

	_, out := eventsGet(t, ts, tok, "?owner=o&repo=r&month=202612&limit=2")
	ev, _ := out["events"].([]interface{})
	if len(ev) != 2 || out["total"] != float64(3) || out["truncated"] != true {
		t.Fatalf("events/total/truncated = %d/%v/%v, want 2/3/true", len(ev), out["total"], out["truncated"])
	}
	first, _ := ev[0].(map[string]interface{})
	if first["ref"] != "02" {
		t.Errorf("first returned event = %v, want the second of three (the last two are kept)", first)
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "last 2 of 3") {
		t.Errorf("note = %q, want it to say how much was left out", note)
	}
}

// The set of event kinds is open: an entry this build has never heard of must
// come back exactly as it was written.
func TestEventsPassesUnknownKindsThrough(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	raw := json.RawMessage(`[{"ts":"2026-12-09T00:00:00Z","app":"future","kind":"something_new","extra":{"a":1}}]`)
	if _, err := s.state.put(stateRecord{
		Scope: stateSharedScope, Key: "project/o/r/log-202612", Value: raw, Rev: 1,
		UpdatedAt: "2026-12-09T00:00:00Z", UpdatedBy: stateActor{App: "server"},
	}); err != nil {
		t.Fatalf("seed the log: %v", err)
	}

	_, out := eventsGet(t, ts, tok, "?owner=o&repo=r&month=202612")
	ev, _ := out["events"].([]interface{})
	if len(ev) != 1 {
		t.Fatalf("events = %v, want one entry", out["events"])
	}
	one, _ := ev[0].(map[string]interface{})
	if one["kind"] != "something_new" {
		t.Errorf("kind = %v, want it kept", one["kind"])
	}
	if _, ok := one["extra"]; !ok {
		t.Errorf("entry = %v, want the unknown field kept", one)
	}
}

func TestEventsSaysWhenTheLogKeyHoldsSomethingElse(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	if _, err := s.state.put(stateRecord{
		Scope: stateSharedScope, Key: "project/o/r/log-202612", Value: json.RawMessage(`{"not":"an array"}`), Rev: 1,
		UpdatedAt: "2026-12-09T00:00:00Z", UpdatedBy: stateActor{App: "someone"},
	}); err != nil {
		t.Fatalf("seed the key: %v", err)
	}

	status, out := eventsGet(t, ts, tok, "?owner=o&repo=r&month=202612")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}
	if ev, _ := out["events"].([]interface{}); len(ev) != 0 {
		t.Errorf("events = %v, want empty", out["events"])
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, "not an event array") || !strings.Contains(note, "left it untouched") {
		t.Errorf("note = %q, want it to say the key holds something else and was not touched", note)
	}
	// The foreign value must still be there.
	rec, found, err := s.state.read(stateSharedScope, "project/o/r/log-202612")
	if err != nil || !found || string(rec.Value) != `{"not":"an array"}` {
		t.Errorf("the value at the log key changed: found=%v err=%v value=%s", found, err, rec.Value)
	}
}

func TestEventsValidatesItsInput(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	cases := []struct {
		name  string
		query string
		want  int
	}{
		{"no owner", "?repo=agent-proxy", http.StatusBadRequest},
		{"no repo", "?owner=Lumjiel", http.StatusBadRequest},
		{"owner with a slash", "?owner=Lum%2Fjie&repo=r", http.StatusBadRequest},
		{"month with a dash", "?owner=o&repo=r&month=2026-12", http.StatusBadRequest},
		{"limit zero", "?owner=o&repo=r&limit=0", http.StatusBadRequest},
		{"limit above the cap", "?owner=o&repo=r&limit=201", http.StatusBadRequest},
		{"limit not a number", "?owner=o&repo=r&limit=many", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if status, out := eventsGet(t, ts, tok, tc.query); status != tc.want {
				t.Errorf("status = %d, want %d (body %v)", status, tc.want, out)
			}
		})
	}

	if status, _ := eventsGet(t, ts, "", "?owner=o&repo=r"); status != http.StatusUnauthorized {
		t.Errorf("anonymous: status = %d, want 401", status)
	}
	if status, _ := call(t, ts, http.MethodPost, "/events?owner=o&repo=r", tok, nil); status != http.StatusMethodNotAllowed {
		t.Errorf("POST: status = %d, want 405", status)
	}
}

func TestEventsReadsTheMonthThatWasAsked(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")
	s.appendEvent("o", "r", event{TS: "2026-11-30T23:00:00Z", App: "qoder", Kind: evPRMerged, Ref: "#9"})

	_, nov := eventsGet(t, ts, tok, "?owner=o&repo=r&month=202611")
	if nov["total"] != float64(1) {
		t.Errorf("202611 total = %v, want 1", nov["total"])
	}
	_, dec := eventsGet(t, ts, tok, "?owner=o&repo=r&month=202612")
	if dec["total"] != float64(0) {
		t.Errorf("202612 total = %v, want 0", dec["total"])
	}
}

// Events recorded before #77 live under log-<YYYY-MM>. A month that only has
// the old key must still be readable, and the answer must say which key it
// came from.
func TestEventsStillReadsAMonthRecordedUnderTheOldKey(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	if _, err := s.state.put(stateRecord{
		Scope: stateSharedScope, Key: "project/o/r/log-2026-12",
		Value:     json.RawMessage(`[{"ts":"2026-12-08T15:23:02Z","app":"opencode","kind":"state_written"}]`),
		Rev:       1,
		UpdatedAt: "2026-12-08T15:23:02Z", UpdatedBy: stateActor{App: "server"},
	}); err != nil {
		t.Fatalf("seed the old key: %v", err)
	}

	_, out := eventsGet(t, ts, tok, "?owner=o&repo=r&month=202612")
	if out["total"] != float64(1) {
		t.Fatalf("total = %v, want the one old entry (body %v)", out["total"], out)
	}
	if out["key"] != "project/o/r/log-2026-12" {
		t.Errorf("key = %v, want the old key it actually read", out["key"])
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "log-2026-12") {
		t.Errorf("note = %q, want it to name the old key", note)
	}
}

// When both keys exist the documented one wins, and the answer points at the
// other one instead of hiding it.
func TestEventsPointsAtTheOldKeyWhenBothExist(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	s.appendEvent("o", "r", event{TS: "2026-12-09T00:00:00Z", App: "qoder", Kind: evPRMerged, Ref: "#1"})
	if _, err := s.state.put(stateRecord{
		Scope: stateSharedScope, Key: "project/o/r/log-2026-12",
		Value:     json.RawMessage(`[{"ts":"2026-12-08T15:23:02Z","app":"opencode","kind":"state_written"}]`),
		Rev:       1,
		UpdatedAt: "2026-12-08T15:23:02Z", UpdatedBy: stateActor{App: "server"},
	}); err != nil {
		t.Fatalf("seed the old key: %v", err)
	}

	_, out := eventsGet(t, ts, tok, "?owner=o&repo=r&month=202612")
	if out["key"] != "project/o/r/log-202612" {
		t.Errorf("key = %v, want the documented key", out["key"])
	}
	if out["older_key"] != "project/o/r/log-2026-12" {
		t.Errorf("older_key = %v, want the old key named", out["older_key"])
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "log-2026-12") {
		t.Errorf("note = %q, want it to mention the old key", note)
	}
}
