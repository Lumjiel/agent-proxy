package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTables(t *testing.T, machines, roles string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	mp := filepath.Join(dir, "machines")
	rp := filepath.Join(dir, "machine-roles")
	if err := os.WriteFile(mp, []byte(machines), 0o600); err != nil {
		t.Fatalf("write machines: %v", err)
	}
	if err := os.WriteFile(rp, []byte(roles), 0o600); err != nil {
		t.Fatalf("write roles: %v", err)
	}
	return mp, rp
}

const goodMachines = `# alias addr port user
nj-1 10.0.0.1 22 deployer
sh 10.0.0.2 22 deployer
kr-1 10.0.0.3 22 proxyops
lapr1 10.0.0.4 22 proxyops
gy-1 10.0.0.5 22 agent
`

const goodRoles = `nj-1 deploy
sh deploy
kr-1 proxy
lapr1 proxy
gy-1 sandbox
`

func TestHostsLoadBindsEachMachineToOneRole(t *testing.T) {
	mp, rp := writeTables(t, goodMachines, goodRoles)
	h, err := loadHosts(mp, rp)
	if err != nil {
		t.Fatalf("loadHosts: %v", err)
	}
	want := map[string]string{"nj-1": "deploy", "sh": "deploy", "kr-1": "proxy", "lapr1": "proxy", "gy-1": "sandbox"}
	for alias, role := range want {
		m, ok := h.get(alias)
		if !ok {
			t.Fatalf("machine %s missing", alias)
		}
		if m.Role != role {
			t.Errorf("%s role = %q, want %q", alias, m.Role, role)
		}
	}
	if len(h.list()) != 5 {
		t.Errorf("list() = %d machines, want 5", len(h.list()))
	}
}

func TestHostsRejectBadTablesWithLineNumbers(t *testing.T) {
	cases := []struct {
		name     string
		machines string
		roles    string
		want     string
	}{
		{"unknown machine", goodMachines, "zz-9 deploy\n", "line 1: unknown machine \"zz-9\""},
		{"two roles for one machine", goodMachines, "gy-1 sandbox\ngy-1 deploy\n", "line 2: machine \"gy-1\" already has role"},
		{"invalid role", goodMachines, "gy-1 root\n", "line 1: role must be one of proxy, deploy, sandbox"},
		{"role line shape", goodMachines, "gy-1 sandbox extra\n", "line 1: want \"<alias> <role>\""},
		{"machine line shape", "gy-1 10.0.0.5\n", "", "line 1: want \"<alias> <addr> <port> <user>\""},
		{"bad port", "gy-1 10.0.0.5 99999 agent\n", "", "line 1: invalid port"},
		{"duplicate alias", "gy-1 10.0.0.5 22 agent\ngy-1 10.0.0.6 22 agent\n", "", "line 2: alias \"gy-1\" is already defined"},
		{"bad alias", "Gy_1 10.0.0.5 22 agent\n", "", "line 1: alias must be"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mp, rp := writeTables(t, tc.machines, tc.roles)
			_, err := loadHosts(mp, rp)
			if err == nil {
				t.Fatal("loadHosts accepted a broken table")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestMissingTablesMeanNoMachines(t *testing.T) {
	dir := t.TempDir()
	h, err := loadHosts(filepath.Join(dir, "machines"), filepath.Join(dir, "machine-roles"))
	if err != nil {
		t.Fatalf("loadHosts on missing files: %v", err)
	}
	if len(h.list()) != 0 {
		t.Errorf("list() = %v, want empty", h.list())
	}
}

func TestReloadKeepsTheRunningTablesOnError(t *testing.T) {
	mp, rp := writeTables(t, goodMachines, goodRoles)
	h, err := loadHosts(mp, rp)
	if err != nil {
		t.Fatalf("loadHosts: %v", err)
	}
	// Narrowing a role must take effect on reload...
	if err := os.WriteFile(rp, []byte("gy-1 deploy\n"), 0o600); err != nil {
		t.Fatalf("rewrite roles: %v", err)
	}
	if err := h.reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if m, _ := h.get("gy-1"); m.Role != "deploy" {
		t.Errorf("gy-1 role after reload = %q, want deploy", m.Role)
	}
	// ...but a typo must not empty the table.
	if err := os.WriteFile(rp, []byte("gy-1 root\n"), 0o600); err != nil {
		t.Fatalf("rewrite roles: %v", err)
	}
	if err := h.reload(); err == nil {
		t.Fatal("reload accepted an invalid role")
	}
	if m, ok := h.get("gy-1"); !ok || m.Role != "deploy" {
		t.Errorf("a failed reload changed the running table: %+v", m)
	}
}
