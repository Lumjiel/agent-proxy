package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// stateCall is a /state request. method GET passes scope/key/prefix as query
// parameters; the write methods pass a JSON body.
func stateCall(t *testing.T, ts *httptest.Server, method, token string, body map[string]interface{}, query string) (int, map[string]interface{}) {
	t.Helper()
	path := "/state"
	if query != "" {
		path += "?" + query
	}
	return call(t, ts, method, path, token, body)
}

func putState(t *testing.T, ts *httptest.Server, token, scope, key string, value interface{}, expectedRev *int) (int, map[string]interface{}) {
	t.Helper()
	body := map[string]interface{}{"scope": scope, "key": key, "value": value}
	if expectedRev != nil {
		body["expected_rev"] = *expectedRev
	}
	return stateCall(t, ts, http.MethodPut, token, body, "")
}

func getState(t *testing.T, ts *httptest.Server, token, scope, key string) (int, map[string]interface{}) {
	t.Helper()
	return stateCall(t, ts, http.MethodGet, token, nil, "scope="+scope+"&key="+key)
}

func valueOf(t *testing.T, out map[string]interface{}) map[string]interface{} {
	t.Helper()
	raw, err := json.Marshal(out["value"])
	if err != nil {
		t.Fatalf("marshal value: %v", err)
	}
	var v map[string]interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("value is not an object: %s", raw)
	}
	return v
}

func intPtr(n int) *int { return &n }

func TestProjectFileIsSharedAcrossApps(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")
	b := issueApp(t, ops, admin, "app-b", "rw")

	doc := map[string]interface{}{
		"schema":    1,
		"goal":      "把第 3 层做完",
		"status":    "in-progress",
		"decisions": []string{"项目档一个仓库一份"},
		"in_flight": []string{"next/events.go"},
		"next":      []string{"写测试"},
		"blockers":  []string{},
		"owner":     "app-a",
	}
	status, out := putState(t, ts, a, stateSharedScope, "project/Lumjiel/agent-proxy", doc, intPtr(0))
	if status != http.StatusOK {
		t.Fatalf("write: status = %d, want 200 (body %v)", status, out)
	}
	if out["rev"] != float64(1) {
		t.Errorf("rev = %v, want 1", out["rev"])
	}

	// Another APP starts work and reads the whole thing.
	status, out = getState(t, ts, b, stateSharedScope, "project/Lumjiel/agent-proxy")
	if status != http.StatusOK {
		t.Fatalf("read: status = %d, want 200 (body %v)", status, out)
	}
	got := valueOf(t, out)
	if got["goal"] != "把第 3 层做完" || got["owner"] != "app-a" {
		t.Errorf("app-b read %v, want app-a's project file", got)
	}
	if got["schema"] != float64(1) {
		t.Errorf("schema = %v, want 1", got["schema"])
	}
	by, _ := out["updated_by"].(map[string]interface{})
	if by["app"] != "app-a" {
		t.Errorf("updated_by = %v, want app-a (the server fills it in)", by)
	}
}

func TestStoredRecordReportsItsRealSize(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	if status, out := putState(t, ts, a, stateSharedScope, "project/o/r",
		map[string]interface{}{"goal": "x"}, nil); status != http.StatusOK {
		t.Fatalf("write: status = %d (body %v)", status, out)
	}
	rec, found, err := s.state.read(stateSharedScope, "project/o/r")
	if err != nil || !found {
		t.Fatalf("read: err=%v found=%v", err, found)
	}
	fi, err := os.Stat(s.state.path(stateSharedScope, "project/o/r"))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if rec.Bytes != int(fi.Size()) {
		t.Errorf("bytes = %d, but the file on disk is %d bytes", rec.Bytes, fi.Size())
	}
	// And the same number reaches the caller, not a zero from the stored copy.
	if status, out := getState(t, ts, a, stateSharedScope, "project/o/r"); status != http.StatusOK || out["bytes"] != float64(fi.Size()) {
		t.Errorf("GET reported bytes = %v, want %d (status %d)", out["bytes"], fi.Size(), status)
	}
}

func TestStaleExpectedRevIsAConflict(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")
	b := issueApp(t, ops, admin, "app-b", "rw")

	if status, out := putState(t, ts, a, stateSharedScope, "project/o/r", map[string]interface{}{"goal": "one"}, intPtr(0)); status != http.StatusOK {
		t.Fatalf("first write: status = %d (body %v)", status, out)
	}
	// b read rev 1 and writes with it: fine.
	if status, out := putState(t, ts, b, stateSharedScope, "project/o/r", map[string]interface{}{"goal": "two"}, intPtr(1)); status != http.StatusOK {
		t.Fatalf("second write: status = %d (body %v)", status, out)
	}
	// a still holds rev 1: refused, and told what to do.
	status, out := putState(t, ts, a, stateSharedScope, "project/o/r", map[string]interface{}{"goal": "three"}, intPtr(1))
	if status != http.StatusConflict {
		t.Fatalf("stale write: status = %d, want 409 (body %v)", status, out)
	}
	if out["current_rev"] != float64(2) {
		t.Errorf("current_rev = %v, want 2", out["current_rev"])
	}
	if how, _ := out["how"].(string); !strings.Contains(how, "merge") {
		t.Errorf("how = %q, want it to say read-merge-retry", how)
	}
	// The value was not overwritten.
	_, out = getState(t, ts, a, stateSharedScope, "project/o/r")
	if got := valueOf(t, out); got["goal"] != "two" {
		t.Errorf("goal = %v, want the winning write to survive", got["goal"])
	}
}

func TestPrivateScopeIsPrivate(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")
	b := issueApp(t, ops, admin, "app-b", "rw")

	if status, out := putState(t, ts, a, "app:app-a", "notes", map[string]interface{}{"x": 1}, nil); status != http.StatusOK {
		t.Fatalf("write own scope: status = %d (body %v)", status, out)
	}
	if status, _ := getState(t, ts, b, "app:app-a", "notes"); status != http.StatusForbidden {
		t.Errorf("reading another app's scope: status = %d, want 403", status)
	}
	if status, _ := putState(t, ts, b, "app:app-a", "notes", map[string]interface{}{"x": 2}, nil); status != http.StatusForbidden {
		t.Errorf("writing another app's scope: status = %d, want 403", status)
	}
	// The default scope is the caller's own.
	status, out := stateCall(t, ts, http.MethodPut, a, map[string]interface{}{"key": "default-scope", "value": 1}, "")
	if status != http.StatusOK || out["scope"] != "app:app-a" {
		t.Errorf("default scope = %v (status %d), want app:app-a", out["scope"], status)
	}
}

func TestReadOnlyAppCannotWrite(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	ro := issueApp(t, ops, admin, "reader", "ro")

	if status, _ := getState(t, ts, ro, stateSharedScope, "project/o/r"); status != http.StatusNotFound {
		t.Errorf("ro read of a missing key: status = %d, want 404", status)
	}
	if status, _ := putState(t, ts, ro, stateSharedScope, "project/o/r", map[string]interface{}{"goal": "x"}, nil); status != http.StatusForbidden {
		t.Errorf("ro write: status = %d, want 403", status)
	}
	if status, _ := call(t, ts, http.MethodPost, "/claim", ro, map[string]interface{}{"issue": 1}); status != http.StatusForbidden {
		t.Errorf("ro claim: status = %d, want 403", status)
	}
}

func TestUnregisteredTokenGetsNothing(t *testing.T) {
	_, ts, _, _ := newTestServer(t)
	if status, _ := getState(t, ts, "stranger", stateSharedScope, "project/o/r"); status != http.StatusUnauthorized {
		t.Errorf("/state: status = %d, want 401", status)
	}
	if status, _ := call(t, ts, http.MethodPost, "/claim", "stranger", map[string]interface{}{"issue": 1}); status != http.StatusUnauthorized {
		t.Errorf("/claim: status = %d, want 401", status)
	}
}

func TestPostAppendsAndDeleteArchives(t *testing.T) {
	s, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	if status, out := stateCall(t, ts, http.MethodPost, a, map[string]interface{}{
		"scope": stateSharedScope, "key": "tasks/t-1", "entry": map[string]interface{}{"to": "app-b", "status": "open"},
	}, ""); status != http.StatusOK {
		t.Fatalf("append: status = %d (body %v)", status, out)
	}
	if status, out := stateCall(t, ts, http.MethodPost, a, map[string]interface{}{
		"scope": stateSharedScope, "key": "tasks/t-1", "entry": map[string]interface{}{"to": "app-b", "status": "claimed"},
	}, ""); status != http.StatusOK {
		t.Fatalf("append 2: status = %d (body %v)", status, out)
	}
	_, out := getState(t, ts, a, stateSharedScope, "tasks/t-1")
	arr, _ := out["value"].([]interface{})
	if len(arr) != 2 {
		t.Fatalf("value = %v, want two entries", out["value"])
	}

	// Appending to something that is not an array is a conflict, not a wreck.
	if status, _ := putState(t, ts, a, stateSharedScope, "notes", map[string]interface{}{"a": 1}, nil); status != http.StatusOK {
		t.Fatalf("put object: status = %d", status)
	}
	if status, _ := stateCall(t, ts, http.MethodPost, a, map[string]interface{}{
		"scope": stateSharedScope, "key": "notes", "entry": 1,
	}, ""); status != http.StatusConflict {
		t.Errorf("append to an object: status = %d, want 409", status)
	}

	status, out := stateCall(t, ts, http.MethodDelete, a, map[string]interface{}{"scope": stateSharedScope, "key": "tasks/t-1"}, "")
	if status != http.StatusOK || out["archived"] != true {
		t.Fatalf("delete: status = %d (body %v)", status, out)
	}
	if status, _ := getState(t, ts, a, stateSharedScope, "tasks/t-1"); status != http.StatusNotFound {
		t.Errorf("after archive: status = %d, want 404", status)
	}
	if !strings.Contains(out["archive"].(string), ".archive/") {
		t.Errorf("archive = %v, want a path under .archive/", out["archive"])
	}
	_ = s
}

func TestListingByPrefix(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	putState(t, ts, a, stateSharedScope, "apps/app-a", map[string]interface{}{"strengths": []string{"说人话"}}, nil)
	putState(t, ts, a, stateSharedScope, "apps/app-b", map[string]interface{}{"strengths": []string{"测试环境好"}}, nil)
	putState(t, ts, a, stateSharedScope, "inbox/app-a", []string{"t-1"}, nil)

	status, out := stateCall(t, ts, http.MethodGet, a, nil, "scope=shared&prefix=apps/")
	if status != http.StatusOK {
		t.Fatalf("list: status = %d", status)
	}
	keys, _ := out["keys"].([]interface{})
	if len(keys) != 2 {
		t.Fatalf("keys = %v, want the two app profiles", out["keys"])
	}
	// Values are never listed, only summaries.
	first, _ := keys[0].(map[string]interface{})
	if _, leaked := first["value"]; leaked {
		t.Errorf("listing leaked a value: %v", first)
	}
}

func TestOperatorCanLockAnAppProfile(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	if status, _ := putState(t, ts, a, stateSharedScope, "apps/app-a",
		map[string]interface{}{"strengths": []string{"说人话"}, "can_spawn_subagents": true}, nil); status != http.StatusOK {
		t.Fatalf("self-report: status = %d", status)
	}
	// The operator overrides it and locks it.
	if status, out := putState(t, ts, admin, stateSharedScope, "apps/app-a",
		map[string]interface{}{"strengths": []string{"说人话"}, "notes": "operator override", "locked": true}, nil); status != http.StatusOK {
		t.Fatalf("operator override: status = %d (body %v)", status, out)
	}
	// The agent's next self-report is refused.
	status, out := putState(t, ts, a, stateSharedScope, "apps/app-a",
		map[string]interface{}{"strengths": []string{"我什么都行"}}, nil)
	if status != http.StatusForbidden {
		t.Fatalf("write to a locked key: status = %d, want 403 (body %v)", status, out)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "locked") {
		t.Errorf("error = %q, want it to say the key is locked", msg)
	}
	// An unlocked key stays writable.
	if status, _ := putState(t, ts, a, stateSharedScope, "apps/app-b", map[string]interface{}{"x": 1}, nil); status != http.StatusOK {
		t.Errorf("write to an unlocked key: status = %d, want 200", status)
	}
}

func TestOversizedValueIsRefused(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	big := strings.Repeat("x", stateValueMaxBytes)
	status, out := putState(t, ts, a, stateSharedScope, "project/o/r", map[string]interface{}{"goal": big}, nil)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413 (body %v)", status, out)
	}
}

func TestKeysCannotEscapeTheStore(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	for _, key := range []string{"../escape", "project/../../etc/passwd", "/leading", "trailing/", "dot/.hidden", "a//b"} {
		if status, _ := putState(t, ts, a, stateSharedScope, key, map[string]interface{}{"x": 1}, nil); status != http.StatusBadRequest {
			t.Errorf("key %q: status = %d, want 400", key, status)
		}
	}
}

func TestConcurrentClaimsElectExactlyOneWinner(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	const n = 8
	tokens := make([]string, n)
	for i := range tokens {
		tokens[i] = issueApp(t, ops, admin, "app-"+string(rune('a'+i)), "rw")
	}

	var wg sync.WaitGroup
	statuses := make([]int, n)
	holders := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			status, out := call(t, ts, http.MethodPost, "/claim", tokens[i], map[string]interface{}{"issue": 50})
			statuses[i] = status
			if status == http.StatusOK {
				holders[i], _ = out["app"].(string)
			} else {
				holders[i], _ = out["claimed_by"].(string)
			}
		}(i)
	}
	wg.Wait()

	wins, losses := 0, 0
	for i, st := range statuses {
		switch st {
		case http.StatusOK:
			wins++
			if holders[i] == "" {
				t.Errorf("winner %d has no app in the response", i)
			}
		case http.StatusConflict:
			losses++
			if holders[i] == "" {
				t.Errorf("loser %d was not told who holds the claim", i)
			}
		default:
			t.Errorf("unexpected status %d", st)
		}
	}
	if wins != 1 || losses != n-1 {
		t.Fatalf("wins = %d, losses = %d; want exactly one winner", wins, losses)
	}
}

func TestClaimIsVisibleAndStable(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")
	b := issueApp(t, ops, admin, "app-b", "rw")

	status, out := call(t, ts, http.MethodPost, "/claim", a, map[string]interface{}{"issue": 61})
	if status != http.StatusOK {
		t.Fatalf("claim: status = %d (body %v)", status, out)
	}
	if out["app"] != "app-a" || out["claimed"] != true {
		t.Errorf("claim response = %v", out)
	}

	status, out = call(t, ts, http.MethodPost, "/claim", b, map[string]interface{}{"issue": 61})
	if status != http.StatusConflict {
		t.Fatalf("second claim: status = %d, want 409", status)
	}
	if out["claimed_by"] != "app-a" {
		t.Errorf("claimed_by = %v, want app-a", out["claimed_by"])
	}

	// The claim is readable as ordinary state.
	status, out = getState(t, ts, b, stateSharedScope, "claims/61")
	if status != http.StatusOK {
		t.Fatalf("read claim: status = %d", status)
	}
	if v := valueOf(t, out); v["app"] != "app-a" {
		t.Errorf("claim record = %v, want app-a", v)
	}

	// /about lists it, so an agent can see who is on what before starting.
	_, about := call(t, ts, http.MethodGet, "/about", b, nil)
	collab, _ := about["collab"].(map[string]interface{})
	claims, _ := collab["claims"].([]interface{})
	if len(claims) != 1 {
		t.Fatalf("/about claims = %v, want one entry", collab["claims"])
	}
}

func TestClaimValidatesTheIssue(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	a := issueApp(t, ops, admin, "app-a", "rw")

	for _, issue := range []int{0, -1} {
		if status, _ := call(t, ts, http.MethodPost, "/claim", a, map[string]interface{}{"issue": issue}); status != http.StatusBadRequest {
			t.Errorf("issue %d: status = %d, want 400", issue, status)
		}
	}
}
