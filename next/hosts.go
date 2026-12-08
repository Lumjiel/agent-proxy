// hosts.go — the two tables of layer 2 (issue #60).
//
//	machines:      <alias> <addr> <port> <user>   how to reach a machine
//	machine-roles: <alias> <role>                 which role a machine plays
//
// The binding is deliberately three separate facts:
//
//	APP ──has──> roles ──may touch──> machines
//	roles ──decide──> permissions (enforced on the machine, not here)
//
// A token never names a machine, so handing an APP a new machine is an edit
// to machine-roles, and taking one away is a SIGHUP. Both tables are
// validated whole at load: an unknown alias, an alias with two roles or a
// role outside the vocabulary is a startup failure that names the line.
package main

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// The role vocabulary of layer 2. A machine has exactly one of them.
const (
	roleProxy   = "proxy"   // overseas proxy machines
	roleDeploy  = "deploy"  // service deployment machines
	roleSandbox = "sandbox" // development / experiment machine
)

// knownRoles is the closed vocabulary. It is closed on purpose: a typo in a
// role would otherwise grant nothing while looking like it grants something.
var knownRoles = map[string]bool{roleProxy: true, roleDeploy: true, roleSandbox: true}

var hostAliasRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
var hostAddrRe = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

// machine is how the proxy reaches one host over SSH. The real boundary is
// the forced command on the far side (scripts/agent-ops.sh); this is only
// addressing.
type machine struct {
	Alias string
	Addr  string
	Port  string
	User  string
	Role  string
}

// hosts is the live view of both tables. Lookups take the read lock; reload
// swaps whole maps, and on any error the previous view stays in place.
type hosts struct {
	machinesPath string
	rolesPath    string

	mu     sync.RWMutex
	byName map[string]machine
	names  []string
}

func newHosts(machinesPath, rolesPath string) *hosts {
	return &hosts{machinesPath: machinesPath, rolesPath: rolesPath, byName: map[string]machine{}}
}

func loadHosts(machinesPath, rolesPath string) (*hosts, error) {
	h := newHosts(machinesPath, rolesPath)
	if err := h.reload(); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *hosts) reload() error {
	machines, err := parseMachinesFile(h.machinesPath)
	if err != nil {
		return err
	}
	roles, err := parseRolesFile(h.rolesPath, machines)
	if err != nil {
		return err
	}
	byName := make(map[string]machine, len(machines))
	names := make([]string, 0, len(machines))
	for alias, m := range machines {
		m.Role = roles[alias]
		byName[alias] = m
		names = append(names, alias)
	}
	sort.Strings(names)
	h.mu.Lock()
	h.byName, h.names = byName, names
	h.mu.Unlock()
	return nil
}

func (h *hosts) get(alias string) (machine, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	m, ok := h.byName[alias]
	return m, ok
}

// list returns every machine with its role, sorted by alias. It is what
// /about shows and what a 403 quotes, so an agent can see what it may touch.
func (h *hosts) list() []machine {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]machine, 0, len(h.names))
	for _, a := range h.names {
		out = append(out, h.byName[a])
	}
	return out
}

// parseMachinesFile reads "<alias> <addr> <port> <user>". A missing file is
// an empty table: a fresh install simply has no reachable machines yet.
func parseMachinesFile(path string) (map[string]machine, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]machine{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read machines file: %w", err)
	}
	out := map[string]machine{}
	for i, raw := range strings.Split(string(data), "\n") {
		lineNo := i + 1
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 4 {
			return nil, fmt.Errorf("%s line %d: want \"<alias> <addr> <port> <user>\"", path, lineNo)
		}
		alias, addr, port, user := f[0], f[1], f[2], f[3]
		if !hostAliasRe.MatchString(alias) {
			return nil, fmt.Errorf("%s line %d: alias must be lowercase letters, digits and hyphens (got %q)", path, lineNo, alias)
		}
		if !hostAddrRe.MatchString(addr) || !hostAddrRe.MatchString(user) {
			return nil, fmt.Errorf("%s line %d: invalid address or user", path, lineNo)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("%s line %d: invalid port %q", path, lineNo, port)
		}
		if _, dup := out[alias]; dup {
			return nil, fmt.Errorf("%s line %d: alias %q is already defined", path, lineNo, alias)
		}
		out[alias] = machine{Alias: alias, Addr: addr, Port: port, User: user}
	}
	return out, nil
}

// parseRolesFile reads "<alias> <role>". Every alias must exist in the
// machines table, every role must be in the vocabulary, and no alias may
// appear twice — one machine, one role.
func parseRolesFile(path string, machines map[string]machine) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read machine-roles file: %w", err)
	}
	out := map[string]string{}
	for i, raw := range strings.Split(string(data), "\n") {
		lineNo := i + 1
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("%s line %d: want \"<alias> <role>\"", path, lineNo)
		}
		alias, role := f[0], f[1]
		if _, ok := machines[alias]; !ok {
			return nil, fmt.Errorf("%s line %d: unknown machine %q (it is not in the machines table)", path, lineNo, alias)
		}
		if !knownRoles[role] {
			return nil, fmt.Errorf("%s line %d: role must be one of proxy, deploy, sandbox (got %q)", path, lineNo, role)
		}
		if prev, dup := out[alias]; dup {
			return nil, fmt.Errorf("%s line %d: machine %q already has role %q on an earlier line; one machine has one role", path, lineNo, alias, prev)
		}
		out[alias] = role
	}
	return out, nil
}
