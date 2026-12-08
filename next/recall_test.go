package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// recallCall issues a /recall search.
func recallCall(t *testing.T, ts *httptest.Server, token, query string) (int, map[string]interface{}) {
	t.Helper()
	return call(t, ts, http.MethodGet, "/recall?"+query, token, nil)
}

// hitsOf reads the hits array out of a /recall response.
func hitsOf(t *testing.T, out map[string]interface{}) []map[string]interface{} {
	t.Helper()
	raw, ok := out["hits"].([]interface{})
	if !ok {
		t.Fatalf("response has no hits array: %v", out)
	}
	out2 := make([]map[string]interface{}, 0, len(raw))
	for _, it := range raw {
		m, ok := it.(map[string]interface{})
		if !ok {
			t.Fatalf("hit is not an object: %v", it)
		}
		out2 = append(out2, m)
	}
	return out2
}

// knowledge appends one entry to a shared knowledge topic.
func appendKnowledge(t *testing.T, ts *httptest.Server, token, topic, text string) {
	t.Helper()
	status, out := stateCall(t, ts, http.MethodPost, token, map[string]interface{}{
		"scope": stateSharedScope, "key": "knowledge/" + topic,
		"entry": map[string]interface{}{"ts": "2026-12-08T00:00:00Z", "app": "liar", "kind": "lesson", "text": text},
	}, "")
	if status != http.StatusOK {
		t.Fatalf("append knowledge/%s: status = %d (body %v)", topic, status, out)
	}
}

func TestPrivateMemoryIsYoursAlone(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")
	b := issueApp(t, ops, admin, "app-b", "rw")

	if status, out := putState(t, ts, a, "app:app-a", "mem/nginx", map[string]interface{}{"note": "keepalive 65"}, nil); status != http.StatusOK {
		t.Fatalf("write private memory: status = %d (body %v)", status, out)
	}
	if status, out := getState(t, ts, a, "app:app-a", "mem/nginx"); status != http.StatusOK {
		t.Fatalf("own read: status = %d (body %v)", status, out)
	}
	if status, _ := getState(t, ts, b, "app:app-a", "mem/nginx"); status != http.StatusForbidden {
		t.Errorf("another APP reading it: status = %d, want 403", status)
	}

	// And it is invisible to the other APP's search, without even being counted.
	status, out := recallCall(t, ts, b, "q=keepalive")
	if status != http.StatusOK {
		t.Fatalf("recall: status = %d (body %v)", status, out)
	}
	if h := hitsOf(t, out); len(h) != 0 {
		t.Errorf("hits = %v, want none", h)
	}
	if out["scanned"] != float64(0) {
		t.Errorf("scanned = %v, want 0: another APP's private key must not even be counted", out["scanned"])
	}
}

func TestSharedKnowledgeOnlyGrowsForOrdinaryApps(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")
	adm := issueApp(t, ops, admin, "app-admin", "admin")

	for i := 0; i < 3; i++ {
		appendKnowledge(t, ts, a, "nginx", fmt.Sprintf("lesson %d", i))
	}
	status, out := getState(t, ts, a, stateSharedScope, "knowledge/nginx")
	if status != http.StatusOK {
		t.Fatalf("read: status = %d (body %v)", status, out)
	}
	if arr, _ := out["value"].([]interface{}); len(arr) != 3 {
		t.Fatalf("value = %v, want three entries", out["value"])
	}

	// A wholesale replace would erase what others contributed: refused.
	status, out = putState(t, ts, a, stateSharedScope, "knowledge/nginx", []interface{}{"only mine"}, nil)
	if status != http.StatusForbidden {
		t.Fatalf("non-admin PUT: status = %d, want 403 (body %v)", status, out)
	}
	if out["how"] == nil {
		t.Errorf("403 body does not say what to do instead: %v", out)
	}
	// The value is untouched.
	_, out = getState(t, ts, a, stateSharedScope, "knowledge/nginx")
	if arr, _ := out["value"].([]interface{}); len(arr) != 3 {
		t.Errorf("value = %v, want the three entries still there", out["value"])
	}

	// An admin may still rewrite it (operator override).
	if status, out := putState(t, ts, adm, stateSharedScope, "knowledge/nginx", []interface{}{"curated"}, nil); status != http.StatusOK {
		t.Errorf("admin PUT: status = %d (body %v)", status, out)
	}
	// Project notes are append-only the same way.
	if status, _ := putState(t, ts, a, stateSharedScope, "project/o/r/notes", map[string]interface{}{"why": "x"}, nil); status != http.StatusForbidden {
		t.Errorf("non-admin PUT on project notes: status = %d, want 403", status)
	}
	// An ordinary project file is not append-only.
	if status, _ := putState(t, ts, a, stateSharedScope, "project/o/r", map[string]interface{}{"goal": "x"}, nil); status != http.StatusOK {
		t.Errorf("PUT on the project file: status = %d, want 200", status)
	}
}

func TestRecallFindsASubstringAndReturnsOnlyASnippet(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	appendKnowledge(t, ts, a, "nginx", "keepalive must be 65")
	if status, _ := putState(t, ts, a, "app:app-a", "mem/nginx-timeout", map[string]interface{}{"text": "NGINX timeout is 60s"}, nil); status != http.StatusOK {
		t.Fatal("write 2 failed")
	}
	appendKnowledge(t, ts, a, "ssh", "use BatchMode")

	status, out := recallCall(t, ts, a, "q=nginx")
	if status != http.StatusOK {
		t.Fatalf("recall: status = %d (body %v)", status, out)
	}
	hits := hitsOf(t, out)
	if len(hits) != 2 {
		t.Fatalf("hits = %v, want the two nginx keys", hits)
	}
	for _, h := range hits {
		if h["snippet"] == nil || h["snippet"] == "" {
			t.Errorf("hit without a snippet: %v", h)
		}
		if h["value"] != nil {
			t.Errorf("hit carried the whole value: %v", h)
		}
		if h["rev"] == nil || h["updated_by"] == nil || h["scope"] == nil || h["key"] == nil {
			t.Errorf("hit lacks a pointer: %v", h)
		}
	}
	// Case-insensitive, and the key itself counts as a match.
	status, out = recallCall(t, ts, a, "q=NGINX+timeout")
	if status != http.StatusOK || len(hitsOf(t, out)) != 1 {
		t.Errorf("case-insensitive key+value search: status = %d hits = %v", status, out["hits"])
	}
}

func TestRecallRefusesAnotherAppsScope(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	status, out := recallCall(t, ts, a, "q=x&scope=app:app-b")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %v)", status, out)
	}
	if status, _ := recallCall(t, ts, a, "q="); status != http.StatusBadRequest {
		t.Errorf("empty q: status = %d, want 400", status)
	}
	if status, _ := recallCall(t, ts, a, "q=x&limit=0"); status != http.StatusBadRequest {
		t.Errorf("limit=0: status = %d, want 400", status)
	}
	if status, _ := recallCall(t, ts, a, "q=x&since=yesterday"); status != http.StatusBadRequest {
		t.Errorf("bad since: status = %d, want 400", status)
	}
	if status, _ := call(t, ts, http.MethodPost, "/recall?q=x", a, nil); status != http.StatusMethodNotAllowed {
		t.Errorf("POST /recall: status = %d, want 405", status)
	}
}

func TestStaleIsComputedAtReadTimeAndChangesNothingOnDisk(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")
	adm := issueApp(t, ops, admin, "app-admin", "admin")

	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	if status, _ := putState(t, ts, adm, stateSharedScope, "knowledge/old",
		map[string]interface{}{"text": "nginx", "expires_at": past}, nil); status != http.StatusOK {
		t.Fatal("write failed")
	}
	path := s.state.path(stateSharedScope, "knowledge/old")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	status, out := getState(t, ts, a, stateSharedScope, "knowledge/old")
	if status != http.StatusOK {
		t.Fatalf("read: status = %d (body %v)", status, out)
	}
	if out["stale"] != true {
		t.Errorf("stale = %v, want true", out["stale"])
	}
	// A stale value is still readable in full: expiry hides nothing.
	if v := valueOf(t, out); v["text"] != "nginx" {
		t.Errorf("value = %v, want the text still readable", v)
	}
	if _, out := recallCall(t, ts, a, "q=nginx"); len(hitsOf(t, out)) != 1 || hitsOf(t, out)[0]["stale"] != true {
		t.Errorf("recall did not mark the hit stale: %v", out["hits"])
	}

	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after: %v", err)
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Errorf("reading a stale value touched the file: %d/%v -> %d/%v",
			before.Size(), before.ModTime(), after.Size(), after.ModTime())
	}

	// A value with no expiry, or one in the future, is not stale.
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	if status, _ := putState(t, ts, adm, stateSharedScope, "knowledge/fresh",
		map[string]interface{}{"text": "x", "expires_at": future}, nil); status != http.StatusOK {
		t.Fatal("write failed")
	}
	if _, out := getState(t, ts, a, stateSharedScope, "knowledge/fresh"); out["stale"] != false {
		t.Errorf("fresh value: stale = %v, want false", out["stale"])
	}
	// The listing carries the flag too.
	if _, out := stateCall(t, ts, http.MethodGet, a, nil, "scope=shared&prefix=knowledge/"); true {
		keys, _ := out["keys"].([]interface{})
		if len(keys) != 2 {
			t.Fatalf("listing = %v, want two keys", out["keys"])
		}
		for _, k := range keys {
			m := k.(map[string]interface{})
			want := m["key"] == "knowledge/old"
			if m["stale"] != want {
				t.Errorf("%v: stale = %v, want %v", m["key"], m["stale"], want)
			}
		}
	}
}

func TestRecallPaginatesAndStopsAtTheScanCap(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	// Enough keys to hit the 500-key scan cap.
	for i := 0; i < recallMaxScan+5; i++ {
		if _, err := s.state.put(stateRecord{
			Scope: stateSharedScope, Key: fmt.Sprintf("bulk/k-%03d", i),
			Value:     json.RawMessage(fmt.Sprintf(`{"text":"nginx %d"}`, i)),
			Rev:       1,
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			UpdatedBy: stateActor{App: "app-a"},
		}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	status, out := recallCall(t, ts, a, "q=nginx&limit=10")
	if status != http.StatusOK {
		t.Fatalf("recall: status = %d (body %v)", status, out)
	}
	if len(hitsOf(t, out)) != 10 {
		t.Errorf("hits = %d, want 10", len(hitsOf(t, out)))
	}
	if out["next_cursor"] == "" {
		t.Error("next_cursor is empty although more keys remain")
	}
	if out["truncated"] != false {
		t.Errorf("truncated = %v, want false when the limit stopped the scan", out["truncated"])
	}

	// A search with no hits has to look at everything: it stops at the cap and
	// says so instead of reading the whole store.
	status, out = recallCall(t, ts, a, "q=no-such-thing")
	if status != http.StatusOK {
		t.Fatalf("recall: status = %d (body %v)", status, out)
	}
	if out["truncated"] != true {
		t.Errorf("truncated = %v, want true at the %d-key scan cap", out["truncated"], recallMaxScan)
	}
	if out["scanned"] != float64(recallMaxScan) {
		t.Errorf("scanned = %v, want %d", out["scanned"], recallMaxScan)
	}
}

func TestProjectNotesStillProduceAServerEvent(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	if status, out := stateCall(t, ts, http.MethodPost, a, map[string]interface{}{
		"scope": stateSharedScope, "key": "project/o/r/notes",
		"entry": map[string]interface{}{"why": "we chose append-only"},
	}, ""); status != http.StatusOK {
		t.Fatalf("append note: status = %d (body %v)", status, out)
	}
	evs := readLog(t, s, logKey("o", "r"))
	if len(evs) != 1 || evs[0].Kind != evStateWritten || evs[0].Ref != "shared/project/o/r/notes" {
		t.Errorf("log = %v, want one state_written for the notes key", evs)
	}
}

func TestAboutReportsTheMemoryItHas(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	if status, _ := putState(t, ts, a, "app:app-a", "mem/one", map[string]interface{}{"text": "x"}, nil); status != http.StatusOK {
		t.Fatal("write failed")
	}
	appendKnowledge(t, ts, a, "nginx", "lesson one")
	appendKnowledge(t, ts, a, "nginx", "lesson two")

	_, out := call(t, ts, http.MethodGet, "/about", a, nil)
	mem, ok := out["memory"].(map[string]interface{})
	if !ok {
		t.Fatalf("/about has no memory block: %v", out)
	}
	priv, _ := mem["private"].(map[string]interface{})
	if priv["keys"] != float64(1) {
		t.Errorf("private.keys = %v, want 1", priv["keys"])
	}
	kn, _ := mem["shared_knowledge"].(map[string]interface{})
	if kn["keys"] != float64(1) || kn["entries"] != float64(2) {
		t.Errorf("shared_knowledge = %v, want 1 key and 2 entries", kn)
	}
	if mem["trust"] == nil || mem["curate"] == nil {
		t.Errorf("memory block lacks the trust/curate guidance: %v", mem)
	}
	// An unregistered token has no memory and is told so.
	_, out = call(t, ts, http.MethodGet, "/about", "not-a-real-token", nil)
	if mem, _ := out["memory"].(map[string]interface{}); mem["note"] == nil {
		t.Errorf("unregistered /about memory block = %v, want a note", mem)
	}
}
