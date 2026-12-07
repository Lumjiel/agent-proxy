package main

// Server ops access (issue #31, middle-ground design). The proxy only
// authenticates, resolves a host alias, and passes a small positional
// payload to ssh; the real boundary lives on each server, where the ops
// SSH key is forced to run agent-ops.sh via authorized_keys command=.
// Adding a capability means editing that script, never this file.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	opsAliasRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,30}$`)
	opsHostRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	hashRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// deploy refs: a commit sha (40 or 64 hex) or literally "main". No
	// free-form branch names, no "origin/xxx" variants (issue #39 §1).
	opsRefRe = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64}|main)$`)
)

func isHashHex(s string) bool { return hashRe.MatchString(s) }

// opsHost is one target machine. Only registered aliases can be reached.
type opsHost struct {
	Addr string // host or IP
	Port string // ssh port
	User string // ssh user (root for the试点; forced command limits it)
}

// reloadOpsHosts reads OPS_HOSTS_FILE: "alias host port user", one per line.
// Missing file means no targets (ops endpoints then answer 400).
func (c *config) reloadOpsHosts() error {
	if c.OpsHostsFile == "" {
		return nil
	}
	data, err := os.ReadFile(c.OpsHostsFile)
	if os.IsNotExist(err) {
		c.opsHostsMu.Lock()
		c.opsHosts = map[string]opsHost{}
		c.opsHostsMu.Unlock()
		return nil
	}
	if err != nil {
		return fmt.Errorf("read OPS_HOSTS_FILE: %w", err)
	}
	set := map[string]opsHost{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 4 {
			return fmt.Errorf("OPS_HOSTS_FILE line %d: want 'alias host port user'", i+1)
		}
		alias, host, port, user := f[0], f[1], f[2], f[3]
		if !opsAliasRe.MatchString(alias) || !opsHostRe.MatchString(host) || !opsHostRe.MatchString(user) {
			return fmt.Errorf("OPS_HOSTS_FILE line %d: invalid alias/host/user", i+1)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("OPS_HOSTS_FILE line %d: invalid port", i+1)
		}
		set[alias] = opsHost{Addr: host, Port: port, User: user}
	}
	c.opsHostsMu.Lock()
	c.opsHosts = set
	c.opsHostsMu.Unlock()
	return nil
}

func (c *config) opsHostOf(alias string) (opsHost, bool) {
	c.opsHostsMu.RLock()
	defer c.opsHostsMu.RUnlock()
	h, ok := c.opsHosts[alias]
	return h, ok
}

// boundHost returns the host an ops token is bound to, if any.
func (c *config) boundHost(hash string) string {
	c.TokenCacheMu.RLock()
	defer c.TokenCacheMu.RUnlock()
	return c.OpsTokenHost[hash]
}

// opsAudit writes one JSON line on the proxy side. Fields mirror what the
// server script logs; request_id is the join key between the two.
func (c *config) opsAudit(rid, source, fp, host, action string, params map[string]interface{}, exitCode int, ms int64, output string) {
	rec := map[string]interface{}{
		"ts": time.Now().UTC().Format(time.RFC3339), "rid": rid,
		"source_app": source, "token_fp": fp, "host": host, "action": action,
		"params": params, "exit_code": exitCode, "duration_ms": ms,
	}
	// Fire-and-forget actions (deploy/restart) have no HTTP response to
	// carry their outcome, so the audit line IS the result record: keep a
	// short output digest (server-side deploy lines, error messages).
	if output != "" {
		output = strings.TrimSpace(output)
		if len(output) > 500 {
			output = output[:500] + "...[truncated]"
		}
		rec["output"] = output
	}
	b, _ := json.Marshal(rec)
	// Reuse the existing audit file handle; it is opened 0600 and mutex-held.
	c.AuditMu.Lock()
	_, _ = c.AuditFile.Write(append(b, '\n'))
	c.AuditMu.Unlock()
}

// opsRequest is the shared shape for both ops endpoints. Parameters are
// deliberately typed: no free-form command string ever enters the proxy.
type opsRequest struct {
	Host    string `json:"host"`
	Lines   int    `json:"lines"`
	Service string `json:"service"`
	Ref     string `json:"ref"` // deploy only: 40/64-hex sha or "main"
}

// handleOps is the common implementation. action is one of "logs"/"test".
func (s *server) handleOps(w http.ResponseWriter, r *http.Request, action string) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, hash, scope, ok := s.authenticateHash(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	if scope != scopeOPS {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 403, "scope-denied")
		writeScopeErr(w, rid, scope, "server ops needs an ops-scoped token")
		return
	}
	var req opsRequest
	if status, err := s.readJSONBody(r, &req); err != nil {
		writeErrID(w, rid, status, err.Error())
		return
	}
	alias := strings.ToLower(strings.TrimSpace(req.Host))
	if !opsAliasRe.MatchString(alias) {
		writeErrID(w, rid, http.StatusBadRequest, "host must be a registered alias")
		return
	}
	target, found := s.cfg.opsHostOf(alias)
	if !found {
		writeErrID(w, rid, http.StatusBadRequest, "unknown host alias: "+alias)
		return
	}
	if bound := s.cfg.boundHost(hash); bound != "" && bound != alias {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 403, "host-bound-denied")
		writeErrID(w, rid, http.StatusForbidden, "this ops token is bound to host "+bound)
		return
	}
	// Resolve the registered app before building the payload: the server
	// script records this source in its own JSONL log (same request_id).
	src, _ := s.cfg.sourceForRequest(hash)
	source := ""
	if src.App != "" {
		source = src.App
	}
	params := map[string]interface{}{}
	var payload string
	switch action {
	case "logs":
		service := strings.TrimSpace(req.Service)
		if !opsHostRe.MatchString(service) {
			writeErrID(w, rid, http.StatusBadRequest, "service must be a unit name")
			return
		}
		if req.Lines < 1 || req.Lines > 500 {
			writeErrID(w, rid, http.StatusBadRequest, "lines must be 1-500")
			return
		}
		params["lines"], params["service"] = req.Lines, service
		payload = fmt.Sprintf("logs %d %s %s %s", req.Lines, service, rid, opsSource(source))
	case "test":
		service := strings.TrimSpace(req.Service)
		if !opsHostRe.MatchString(service) {
			writeErrID(w, rid, http.StatusBadRequest, "service must be a unit name")
			return
		}
		params["service"] = service
		payload = fmt.Sprintf("test %s %s %s", service, rid, opsSource(source))
	case "restart":
		service := strings.TrimSpace(req.Service)
		if !opsHostRe.MatchString(service) {
			writeErrID(w, rid, http.StatusBadRequest, "service must be a unit name")
			return
		}
		params["service"] = service
		payload = fmt.Sprintf("restart %s %s %s", service, rid, opsSource(source))
	case "deploy":
		ref := strings.ToLower(strings.TrimSpace(req.Ref))
		if !opsRefRe.MatchString(ref) {
			writeErrID(w, rid, http.StatusBadRequest,
				"ref must be a 40/64-hex commit sha or \"main\"; arbitrary branch names are refused so only merged, CI-tested code reaches the server")
			return
		}
		params["ref"] = ref
		payload = fmt.Sprintf("deploy %s %s %s", ref, rid, opsSource(source))
	default:
		writeErrID(w, rid, http.StatusBadRequest, "unknown ops action")
		return
	}

	start := time.Now()
	args := []string{
		"-i", s.cfg.OpsKeyPath,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=8",
		"-p", target.Port,
		target.User + "@" + target.Addr,
		payload,
	}
	sshBin := s.cfg.OpsSSHPath
	if sshBin == "" {
		sshBin = "ssh"
	}

	// restart and deploy are fire-and-forget: they restart the very process
	// answering this request (when the target is the proxy host), so a
	// synchronous response can never survive the action — the client saw a
	// stale-connection retry hit the NEW process, which may not even have
	// /ops. Return 202 at once; the ssh session runs independently (sshd is
	// not affected by the restart) and the script's log line, joinable by
	// request_id, is the authoritative record. The client polls /health.
	if action == "restart" || action == "deploy" {
		go func() {
			cmd := exec.Command(sshBin, args...)
			var out, errOut bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errOut
			exit := 0
			if err := cmd.Run(); err != nil {
				if ee, ok := err.(*exec.ExitError); ok {
					exit = ee.ExitCode()
				} else {
					exit = -1
				}
			}
			s.cfg.opsAudit(rid, source, fp, alias, action, params, exit, int64(time.Since(start).Milliseconds()), out.String()+errOut.String())
			if exit != 0 {
				s.cfg.notify(alert{
					Event: "ops_failed", Verdict: "failed",
					TokenFP: fp, SourceApp: source,
					Text: oneLine(fmt.Sprintf("ops %s on %s failed (exit %d): %s %s", action, alias, exit, out.String(), errOut.String()), 4000),
					key:  "ops_failed|" + alias + "|" + rid,
				})
			}
		}()
		writeJSON(w, http.StatusAccepted, map[string]interface{}{
			"ok": true, "accepted": true, "request_id": rid, "host": alias, "action": action,
			"note": "running in the background; poll GET /health (deploy changes the version field) and match this request_id in the ops logs on both sides",
		})
		return
	}

	cmd := exec.Command(sshBin, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	ms := time.Since(start).Milliseconds()
	exit := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		} else {
			exit = -1
		}
	}
	s.cfg.opsAudit(rid, source, fp, alias, action, params, exit, ms, out.String()+errOut.String())

	// Cap output: a runaway unit must not blow the response (or the log).
	output := out.String() + errOut.String()
	if len(output) > 64*1024 {
		output = output[:64*1024] + "\n...[truncated]"
	}
	status := http.StatusOK
	if exit != 0 {
		status = http.StatusBadGateway
	}
	writeJSON(w, status, map[string]interface{}{
		"ok": exit == 0, "exit_code": exit, "output": output,
		"request_id": rid, "host": alias,
	})
	_ = io.Discard
}

// opsSource keeps a safe single-token value for the server script log.
func opsSource(src string) string {
	if src == "" {
		return "unknown"
	}
	return src
}

func (s *server) handleOpsLogs(w http.ResponseWriter, r *http.Request) { s.handleOps(w, r, "logs") }
func (s *server) handleOpsTest(w http.ResponseWriter, r *http.Request) { s.handleOps(w, r, "test") }
func (s *server) handleOpsRestart(w http.ResponseWriter, r *http.Request) {
	s.handleOps(w, r, "restart")
}
func (s *server) handleOpsDeploy(w http.ResponseWriter, r *http.Request) { s.handleOps(w, r, "deploy") }

// opsHostNames lists registered aliases for /about (sorted, stable).
func (c *config) opsHostNames() []string {
	c.opsHostsMu.RLock()
	defer c.opsHostsMu.RUnlock()
	var names []string
	for a := range c.opsHosts {
		names = append(names, a)
	}
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	return names
}
