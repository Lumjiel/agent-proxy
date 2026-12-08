package main

// Coverage for issue #53 P2: the per-app state store. What matters is that a
// value survives a restart, that one app can never read another app's scope,
// that two sessions cannot silently overwrite each other, and that no value
// ever reaches the audit log.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func stateProxy(t *testing.T) (*httptest.Server, *config) {
	t.Helper()
	cfg := testConfig(t, map[string]string{
		"rw-tok": "rw", "ro-tok": "ro", "other-tok": "rw", "anon-tok": "rw",
	})
	cfg.SessionSecret = "test-secret"
	cfg.SessionTTL = time.Hour
	cfg.StateDir = filepath.Join(t.TempDir(), "state")
	writeSources(t, cfg,
		hashToken("rw-tok")+" claude-code-ios iPhone 17 Pro",
		hashToken("ro-tok")+" claude-code-ios iPhone 17 Pro",
		hashToken("other-tok")+" codex-cli-macos Mac Studio",
	)
	return newTestProxy(t, cfg), cfg
}

// stateCall issues one /state call and decodes the answer.
func stateCall(t *testing.T, p *httptest.Server, method, path, token, body string, headers map[string]string) (int, map[string]interface{}) {
	t.Helper()
	h := map[string]string{"Content-Type": "application/json"}
	if token != "" {
		h["Authorization"] = "Bearer " + token
	}
	for k, v := range headers {
		h[k] = v
	}
	var b []byte
	if body != "" {
		b = []byte(body)
	}
	resp := doReq(t, method, p.URL+path, h, b)
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]interface{}{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestStateRoundTripAndRevisions(t *testing.T) {
	p, _ := stateProxy(t)

	st, out := stateCall(t, p, http.MethodPut, "/state", "rw-tok", `{"key":"prefs/theme","value":{"mode":"dark"}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("PUT = %d, want 200 (%v)", st, out)
	}
	if out["rev"] != float64(1) || out["scope"] != "app:claude-code-ios" {
		t.Fatalf("first write = %v, want rev 1 in app:claude-code-ios", out)
	}
	by, _ := out["updated_by"].(map[string]interface{})
	if by["app"] != "claude-code-ios" || by["device"] != "iPhone 17 Pro" {
		t.Errorf("updated_by = %v, want the server-resolved identity", by)
	}

	st, out = stateCall(t, p, http.MethodGet, "/state?key=prefs/theme", "rw-tok", "", nil)
	if st != http.StatusOK {
		t.Fatalf("GET = %d, want 200 (%v)", st, out)
	}
	val, _ := out["value"].(map[string]interface{})
	if val["mode"] != "dark" {
		t.Errorf("value = %v, want mode=dark", out["value"])
	}

	// A write that knows the current rev succeeds and bumps it.
	st, out = stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"prefs/theme","value":{"mode":"light"},"expected_rev":1}`, nil)
	if st != http.StatusOK || out["rev"] != float64(2) {
		t.Fatalf("PUT with expected_rev 1 = %d (%v), want 200 rev 2", st, out)
	}

	// A stale rev is a conflict, never an overwrite.
	st, out = stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"prefs/theme","value":{"mode":"nope"},"expected_rev":1}`, nil)
	if st != http.StatusConflict || out["current_rev"] != float64(2) {
		t.Fatalf("stale PUT = %d (%v), want 409 current_rev 2", st, out)
	}
	// expected_rev 0 means "must not exist", so an existing key conflicts too.
	if st, _ := stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"prefs/theme","value":1,"expected_rev":0}`, nil); st != http.StatusConflict {
		t.Errorf("expected_rev 0 on an existing key = %d, want 409", st)
	}
	// And the losing write did not land.
	_, out = stateCall(t, p, http.MethodGet, "/state?key=prefs/theme", "rw-tok", "", nil)
	val, _ = out["value"].(map[string]interface{})
	if val["mode"] != "light" {
		t.Errorf("after the conflict the value = %v, want mode=light", out["value"])
	}
}

func TestStateScopesArePrivateAndSharedIsAttributed(t *testing.T) {
	p, _ := stateProxy(t)

	if st, out := stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"notes","value":"mine"}`, nil); st != http.StatusOK {
		t.Fatalf("own-scope PUT = %d (%v)", st, out)
	}
	// Another app may neither read nor write that scope.
	if st, _ := stateCall(t, p, http.MethodGet, "/state?scope=app:claude-code-ios&key=notes", "other-tok", "", nil); st != http.StatusForbidden {
		t.Errorf("cross-app read = %d, want 403", st)
	}
	if st, _ := stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"scope":"app:codex-cli-macos","key":"notes","value":"theirs"}`, nil); st != http.StatusForbidden {
		t.Errorf("cross-app write = %d, want 403", st)
	}

	// shared is open to every registered app, and says who wrote what.
	if st, out := stateCall(t, p, http.MethodPut, "/state", "other-tok",
		`{"scope":"shared","key":"handover","value":{"next":"deploy"}}`, nil); st != http.StatusOK {
		t.Fatalf("shared PUT = %d (%v)", st, out)
	}
	st, out := stateCall(t, p, http.MethodGet, "/state?scope=shared&key=handover", "rw-tok", "", nil)
	if st != http.StatusOK {
		t.Fatalf("shared read = %d (%v)", st, out)
	}
	by, _ := out["updated_by"].(map[string]interface{})
	if by["app"] != "codex-cli-macos" {
		t.Errorf("shared value attributed to %v, want codex-cli-macos", by)
	}
}

func TestStateRecordsTheVerifiedSession(t *testing.T) {
	p, _ := stateProxy(t)

	_, minted := postJSONDecode(t, p, "/session", "rw-tok", `{}`)
	id, _ := minted["session_id"].(string)
	short, _ := minted["session"].(string)

	_, out := stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"who","value":1}`, map[string]string{sessionHeader: id})
	by, _ := out["updated_by"].(map[string]interface{})
	if by["session"] != short {
		t.Errorf("updated_by.session = %v, want %q", by["session"], short)
	}

	// A forged session must not be recorded as one.
	_, out = stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"who","value":2}`, map[string]string{sessionHeader: "s1.forged.forged"})
	by, _ = out["updated_by"].(map[string]interface{})
	if by["session"] != nil && by["session"] != "" {
		t.Errorf("a forged session was recorded: %v", by)
	}
}

func TestStateAppendAndArchive(t *testing.T) {
	p, cfg := stateProxy(t)

	if st, out := stateCall(t, p, http.MethodPost, "/state", "rw-tok",
		`{"key":"journal","entry":{"did":"first"}}`, nil); st != http.StatusOK {
		t.Fatalf("first append = %d (%v)", st, out)
	}
	_, out := stateCall(t, p, http.MethodPost, "/state", "rw-tok",
		`{"key":"journal","entry":{"did":"second"}}`, nil)
	arr, _ := out["value"].([]interface{})
	if len(arr) != 2 {
		t.Fatalf("appended value = %v, want two entries", out["value"])
	}

	// Appending to a non-array is a conflict, not a silent overwrite.
	if st, _ := stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"scalar","value":7}`, nil); st != http.StatusOK {
		t.Fatal("scalar PUT failed")
	}
	if st, _ := stateCall(t, p, http.MethodPost, "/state", "rw-tok",
		`{"key":"scalar","entry":1}`, nil); st != http.StatusConflict {
		t.Errorf("append to a scalar = %d, want 409", st)
	}

	// DELETE archives: the key disappears from the index but the file stays.
	st, out := stateCall(t, p, http.MethodDelete, "/state?key=journal", "rw-tok", "", nil)
	if st != http.StatusOK || out["archived"] != true {
		t.Fatalf("DELETE = %d (%v), want 200 archived", st, out)
	}
	rel, _ := out["archive"].(string)
	if rel == "" || !strings.Contains(rel, ".archive") {
		t.Fatalf("archive path = %q, want something under .archive", rel)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, filepath.FromSlash(rel))); err != nil {
		t.Errorf("archived file is gone: %v", err)
	}
	if st, _ := stateCall(t, p, http.MethodGet, "/state?key=journal", "rw-tok", "", nil); st != http.StatusNotFound {
		t.Errorf("GET after archive = %d, want 404", st)
	}
	if st, _ := stateCall(t, p, http.MethodDelete, "/state?key=journal", "rw-tok", "", nil); st != http.StatusNotFound {
		t.Errorf("second DELETE = %d, want 404", st)
	}
	// The archive must not reappear as a live key.
	st, out = stateCall(t, p, http.MethodGet, "/state", "rw-tok", "", nil)
	if st != http.StatusOK {
		t.Fatalf("list = %d (%v)", st, out)
	}
	if out["count"] != float64(1) {
		t.Errorf("list after archive = %v, want only the scalar left", out)
	}
}

func TestStateRefusals(t *testing.T) {
	p, cfg := stateProxy(t)

	if st, out := stateCall(t, p, http.MethodGet, "/state?key=x", "anon-tok", "", nil); st != http.StatusForbidden {
		t.Errorf("unregistered token = %d (%v), want 403", st, out)
	}
	if st, _ := stateCall(t, p, http.MethodPut, "/state", "ro-tok", `{"key":"x","value":1}`, nil); st != http.StatusForbidden {
		t.Errorf("ro write = %d, want 403", st)
	}
	if st, _ := stateCall(t, p, http.MethodGet, "/state?key=x", "ro-tok", "", nil); st != http.StatusNotFound {
		t.Errorf("ro read of a missing key = %d, want 404 (ro may read)", st)
	}

	for name, key := range map[string]string{
		"climbing":    "../../etc/passwd",
		"dot segment": ".archive/x",
		"absolute":    "/etc/passwd",
		"empty seg":   "a//b",
		"spaces":      "a b",
	} {
		if st, _ := stateCall(t, p, http.MethodPut, "/state", "rw-tok",
			`{"key":`+jsonStr(key)+`,"value":1}`, nil); st != http.StatusBadRequest {
			t.Errorf("%s key = %d, want 400", name, st)
		}
	}

	big := strings.Repeat("x", stateValueMaxBytes+1024)
	if st, out := stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"big","value":`+jsonStr(big)+`}`, nil); st != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized value = %d (%v), want 413", st, out)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "app", "claude-code-ios", "big.json")); err == nil {
		t.Error("an oversized value was written to disk")
	}
}

func TestStateSurvivesARestart(t *testing.T) {
	p, cfg := stateProxy(t)

	if st, out := stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"kept","value":[]}`, nil); st != http.StatusOK {
		t.Fatalf("PUT = %d (%v)", st, out)
	}
	for i := 0; i < 2; i++ {
		if st, _ := stateCall(t, p, http.MethodPost, "/state", "rw-tok",
			`{"key":"kept","entry":{"n":1}}`, nil); st != http.StatusOK {
			t.Fatal("append failed")
		}
	}

	// A fresh config over the same directory is what a restart looks like.
	restarted := &config{StateDir: cfg.StateDir}
	st, err := restarted.stateStore()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	entries, keys, err := st.list("app:claude-code-ios", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != "kept" || entries[0].Rev != 3 {
		t.Fatalf("after restart index = %v / %+v, want kept at rev 3", keys, entries)
	}
	rec, found, err := st.read("app:claude-code-ios", "kept")
	if err != nil || !found {
		t.Fatalf("read after restart: found=%v err=%v", found, err)
	}
	var arr []map[string]int
	if err := json.Unmarshal(rec.Value, &arr); err != nil || len(arr) != 2 {
		t.Errorf("value after restart = %s, want two entries", rec.Value)
	}
}

func TestStateValuesNeverReachTheAuditLog(t *testing.T) {
	p, cfg := stateProxy(t)

	secret := "do-not-log-this-value"
	if st, out := stateCall(t, p, http.MethodPut, "/state", "rw-tok",
		`{"key":"quiet","value":`+jsonStr(secret)+`}`, nil); st != http.StatusOK {
		t.Fatalf("PUT = %d (%v)", st, out)
	}
	_, _ = stateCall(t, p, http.MethodGet, "/state?key=quiet", "rw-tok", "", nil)

	data, err := os.ReadFile(cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Errorf("the audit log contains the stored value:\n%s", data)
	}
	if !strings.Contains(string(data), "state bytes=") {
		t.Errorf("the audit log does not record the state call at all:\n%s", data)
	}
}

func TestStateScopeQuotaIsEnforced(t *testing.T) {
	// The quota is checked against the index, so the limits can be reached
	// without writing 2000 real files.
	st := &stateStore{
		dir:    filepath.Join(t.TempDir(), "state"),
		loaded: true,
		idx:    map[string]map[string]stateIndexEntry{},
		bytes:  map[string]int64{},
	}
	scope := "app:claude-code-ios"
	full := map[string]stateIndexEntry{}
	for i := 0; i < stateScopeMaxKeys; i++ {
		full[fmt.Sprintf("k%04d", i)] = stateIndexEntry{Rev: 1, Bytes: 1}
	}
	st.idx[scope] = full
	st.bytes[scope] = int64(stateScopeMaxKeys)

	_, err := st.put(stateRecord{Scope: scope, Key: "one-more", Value: json.RawMessage(`1`), Rev: 1})
	var se *stateErr
	if !errors.As(err, &se) || se.status != http.StatusInsufficientStorage {
		t.Fatalf("key quota error = %v, want 507", err)
	}
	// Replacing an existing key is still allowed when the key count is full.
	if _, err := st.put(stateRecord{Scope: scope, Key: "k0000", Value: json.RawMessage(`2`), Rev: 2}); err != nil {
		t.Errorf("replacing an existing key at the key limit = %v, want success", err)
	}

	// The byte quota refuses a value that would push the scope over the limit.
	st.idx[scope] = map[string]stateIndexEntry{"big": {Rev: 1, Bytes: 1}}
	st.bytes[scope] = stateScopeMaxBytes - 10
	_, err = st.put(stateRecord{Scope: scope, Key: "other", Value: json.RawMessage(`"0123456789abcdef"`), Rev: 1})
	if !errors.As(err, &se) || se.status != http.StatusInsufficientStorage {
		t.Fatalf("byte quota error = %v, want 507", err)
	}
}

func jsonStr(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// postJSONDecode is postJSON plus a decoded body, for the session mint the
// attribution test needs.
func postJSONDecode(t *testing.T, p *httptest.Server, path, token, body string) (int, map[string]interface{}) {
	t.Helper()
	resp := postJSON(t, p, path, token, nil, body)
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]interface{}{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}
