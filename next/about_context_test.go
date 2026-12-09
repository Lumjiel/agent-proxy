package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func aboutGet(t *testing.T, ts *httptest.Server, token, query string) (int, map[string]interface{}) {
	t.Helper()
	return call(t, ts, http.MethodGet, "/about"+query, token, nil)
}

func TestAboutCarriesTheProjectFileAndRecentEvents(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	if _, err := s.state.put(stateRecord{
		Scope: stateSharedScope, Key: "project/o/r",
		Value:     json.RawMessage(`{"goal":"ship it","next":["#89"]}`),
		Rev:       1,
		UpdatedAt: "2026-12-09T00:00:00Z", UpdatedBy: stateActor{App: "qoder"},
	}); err != nil {
		t.Fatalf("seed the project file: %v", err)
	}
	for i := 0; i < 3; i++ {
		s.appendEvent("o", "r", event{
			TS: fmt.Sprintf("2026-12-0%dT10:00:00Z", i+1), App: "qoder",
			Kind: evPRMerged, Ref: fmt.Sprintf("#%d", i+1),
		})
	}

	status, out := aboutGet(t, ts, tok, "?owner=o&repo=r")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}

	project, ok := out["project"].(map[string]interface{})
	if !ok {
		t.Fatalf("project = %v, want an object", out["project"])
	}
	value, _ := project["value"].(map[string]interface{})
	if value["goal"] != "ship it" {
		t.Errorf("project.value.goal = %v, want the file as it was stored", value["goal"])
	}
	if project["rev"] != float64(1) || project["key"] != "shared/project/o/r" {
		t.Errorf("project rev/key = %v/%v, want 1 and the scoped key", project["rev"], project["key"])
	}
	if _, ok := out["project_note"]; ok {
		t.Errorf("project_note = %v, want none when the file exists", out["project_note"])
	}

	recent, ok := out["recent_events"].(map[string]interface{})
	if !ok {
		t.Fatalf("recent_events = %v, want an object", out["recent_events"])
	}
	ev, _ := recent["events"].([]interface{})
	if len(ev) != 3 || recent["total"] != float64(3) || recent["truncated"] != false {
		t.Fatalf("events/total/truncated = %d/%v/%v, want 3/3/false", len(ev), recent["total"], recent["truncated"])
	}
	last, _ := ev[2].(map[string]interface{})
	if last["ref"] != "#3" {
		t.Errorf("last event = %v, want the newest last", last)
	}
}

func TestAboutKeepsOnlyTheLastTenEvents(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	for i := 0; i < 13; i++ {
		s.appendEvent("o", "r", event{
			TS: fmt.Sprintf("2026-12-09T10:%02d:00Z", i), App: "qoder",
			Kind: evStateWritten, Ref: fmt.Sprint(i),
		})
	}

	_, out := aboutGet(t, ts, tok, "?owner=o&repo=r")
	recent, _ := out["recent_events"].(map[string]interface{})
	ev, _ := recent["events"].([]interface{})
	if len(ev) != aboutRecentEvents {
		t.Fatalf("events = %d, want %d", len(ev), aboutRecentEvents)
	}
	if recent["total"] != float64(13) || recent["truncated"] != true {
		t.Errorf("total/truncated = %v/%v, want 13/true", recent["total"], recent["truncated"])
	}
	first, _ := ev[0].(map[string]interface{})
	if first["ref"] != "3" {
		t.Errorf("first kept event = %v, want the 4th of 13 (the last 10 are kept)", first)
	}
}

func TestAboutSaysSoWhenTheProjectFileIsMissing(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	status, out := aboutGet(t, ts, tok, "?owner=o&repo=r")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}
	if out["project"] != nil {
		t.Errorf("project = %v, want null", out["project"])
	}
	note, _ := out["project_note"].(string)
	if !strings.Contains(note, "no project file") {
		t.Errorf("project_note = %q, want it to say the file is missing", note)
	}
	recent, ok := out["recent_events"].(map[string]interface{})
	if !ok {
		t.Fatalf("recent_events = %v, want an object even with nothing recorded", out["recent_events"])
	}
	if ev, _ := recent["events"].([]interface{}); len(ev) != 0 {
		t.Errorf("events = %v, want empty", recent["events"])
	}
}

func TestAboutWithoutParametersIsUnchanged(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	status, out := aboutGet(t, ts, tok, "")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, out)
	}
	if _, ok := out["project"]; ok {
		t.Errorf("project = %v, want the key absent without owner/repo", out["project"])
	}
	if _, ok := out["recent_events"]; ok {
		t.Errorf("recent_events = %v, want the key absent without owner/repo", out["recent_events"])
	}
	if _, ok := out["you"]; !ok {
		t.Errorf("about lost its identity block")
	}
	start, _ := out["collab"].(map[string]interface{})["start_work"].([]interface{})
	if len(start) != 2 {
		t.Fatalf("collab.start_work = %v, want two lines", start)
	}
	if first, _ := start[0].(string); !strings.Contains(first, "/about?owner=") {
		t.Errorf("collab.start_work[0] = %q, want the one-call form", first)
	}
}

func TestAboutRejectsBadOwnerOrRepo(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "reader", "ro")

	for _, q := range []string{"?owner=o", "?repo=r", "?owner=o%2Fx&repo=r", "?owner=o&repo=r%2Fx", "?owner=&repo=r"} {
		if status, out := aboutGet(t, ts, tok, q); status != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400 (body %v)", q, status, out)
		}
	}
}
