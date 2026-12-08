package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return p
}

func TestParseRegistryRejectsBadLinesWithLineNumbers(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"too few fields", "# header\n" + goodHash + " app\n", "line 2"},
		{"short hash", "abc app rw\n", "line 1: token hash"},
		{"non-hex hash", strings.Repeat("z", 64) + " app rw\n", "line 1: token hash"},
		{"bad app", goodHash + " App_Name rw\n", "line 1: app must be"},
		{"bad capability", goodHash + " app root\n", "line 1: capability must be"},
		{"bad role", goodHash + " app rw Deploy_All\n", "line 1: \"Deploy_All\" is neither a role"},
		{"unknown role", goodHash + " app rw root\n", "line 1: unknown role \"root\""},
		{"duplicate app", goodHash + " app rw\n" + strings.Repeat("a", 64) + " app rw\n", "line 2: app \"app\" is already registered on line 1"},
		{"duplicate hash", goodHash + " app rw\n" + goodHash + " other rw\n", "line 2: this token hash is already registered"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseRegistry([]byte(tc.content))
			if err == nil {
				t.Fatalf("parseRegistry(%q) = nil, want an error", tc.content)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestParseRegistrySkipsBlanksAndCommentsAndDedupesRoles(t *testing.T) {
	content := "# comment\n\n" + goodHash + " personal-agent rw deploy proxy deploy\n"
	entries, err := parseRegistry([]byte(content))
	if err != nil {
		t.Fatalf("parseRegistry: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	e := entries[0]
	if e.App != "personal-agent" || e.Cap != capRW {
		t.Errorf("identity = %+v, want personal-agent/rw", e.identity)
	}
	if len(e.Roles) != 2 || e.Roles[0] != "deploy" || e.Roles[1] != "proxy" {
		t.Errorf("roles = %v, want [deploy proxy]", e.Roles)
	}
}

func TestMissingRegistryIsAnEmptyRegistry(t *testing.T) {
	r, err := loadRegistry(filepath.Join(t.TempDir(), "absent.registry"))
	if err != nil {
		t.Fatalf("loadRegistry on a missing file: %v", err)
	}
	if apps := r.apps(); len(apps) != 0 {
		t.Errorf("apps = %v, want empty", apps)
	}
}

func TestAddWritesTheFileAndTheTokenWorks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apps.registry")
	r, err := loadRegistry(path)
	if err != nil {
		t.Fatalf("loadRegistry: %v", err)
	}
	tok := "plain-token"
	if err := r.add("personal-agent", capRW, []string{"deploy"}, nil, hashToken(tok)); err != nil {
		t.Fatalf("add: %v", err)
	}
	id, ok := r.lookup(hashToken(tok))
	if !ok || id.App != "personal-agent" || id.Cap != capRW || !id.hasRole("deploy") {
		t.Fatalf("lookup = %+v, %v", id, ok)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read registry: %v", err)
	}
	if strings.Contains(string(raw), tok) {
		t.Error("the registry file holds the token plaintext; it must hold only the hash")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat registry: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("registry mode = %v, want 0600", perm)
	}

	// A fresh load must see the same table: the file is the source of truth.
	again, err := loadRegistry(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if _, ok := again.entry("personal-agent"); !ok {
		t.Error("a re-read registry lost personal-agent")
	}
}

func TestAddRefusesDuplicatesWithoutTouchingTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apps.registry")
	r, _ := loadRegistry(path)
	if err := r.add("app-one", capRO, nil, nil, hashToken("t1")); err != nil {
		t.Fatalf("add: %v", err)
	}
	before, _ := os.ReadFile(path)

	if err := r.add("app-one", capRW, nil, nil, hashToken("t2")); err == nil {
		t.Error("a second token for the same app was accepted")
	}
	if err := r.add("app-two", capRW, nil, nil, hashToken("t1")); err == nil {
		t.Error("a duplicate token hash was accepted")
	}
	if err := r.add("Bad_App", capRW, nil, nil, hashToken("t3")); err == nil {
		t.Error("an invalid app name was accepted")
	}
	if err := r.add("app-three", "root", nil, nil, hashToken("t3")); err == nil {
		t.Error("an invalid capability was accepted")
	}
	if err := r.add("app-three", capRW, []string{"Bad_Role"}, nil, hashToken("t3")); err == nil {
		t.Error("an invalid role was accepted")
	}

	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("a refused add still rewrote the registry file")
	}
}

func TestRemoveStopsTheTokenImmediately(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apps.registry")
	r, _ := loadRegistry(path)
	hash := hashToken("t1")
	if err := r.add("app-one", capRW, nil, nil, hash); err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, err := r.remove("app-one"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, ok := r.lookup(hash); ok {
		t.Error("the revoked token still resolves")
	}
	if _, err := r.remove("app-one"); err == nil {
		t.Error("removing an unknown app returned no error")
	}
}

func TestReloadKeepsTheRunningTableOnAParseError(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "apps.registry", goodHash+" app-one rw\n")
	r, err := loadRegistry(path)
	if err != nil {
		t.Fatalf("loadRegistry: %v", err)
	}
	writeFile(t, dir, "apps.registry", "this is not a registry line\n")

	if err := r.reload(); err == nil {
		t.Fatal("reload accepted a broken file")
	}
	if _, ok := r.entry("app-one"); !ok {
		t.Error("a failed reload dropped the running table; a typo must not lock everyone out")
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return a
}
