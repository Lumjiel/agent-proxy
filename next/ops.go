// ops.go — POST /ops/exec: run one command on one machine (issue #60).
//
// The proxy does three things and nothing else: check that the APP's roles
// cover the machine's role, hand the command to the machine's forced-command
// script over SSH, and write an audit line that includes the command text.
// There is no action whitelist and no command blacklist here — the boundary
// is the system user and its sudo scope on the target machine.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// maxTimeout is the ceiling for one exec. Anything longer is the agent's
	// own job to background with nohup/tmux.
	maxTimeout = 600 * time.Second
	// defaultTimeout applies when the request omits one.
	defaultTimeout = 120 * time.Second
	// maxOutput caps stdout and stderr separately; beyond it the response
	// says truncated: true.
	maxOutput = 1 << 20
)

// execGrace is how long the proxy waits past the requested timeout before it
// kills its own ssh process group. The target's `timeout` normally fires
// first; this is the backstop for a hung connection. A var so tests can
// shorten it.
var execGrace = 20 * time.Second

type execRequest struct {
	Host    string `json:"host"`
	Cmd     string `json:"cmd"`
	Timeout int    `json:"timeout"` // seconds; 0 = default
}

func (s *server) handleOpsExec(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())

	var req execRequest
	if status, err := s.readJSONBody(r, &req); err != nil {
		s.audit(rid, id.App, r.Method, r.URL.Path, status, "bad body")
		writeErrID(w, rid, status, err.Error())
		return
	}
	alias := strings.TrimSpace(req.Host)
	m, ok := s.hosts.get(alias)
	if !ok {
		s.auditOps(rid, id.App, alias, req.Cmd, http.StatusNotFound, -1, 0, 0, false, "unknown host")
		writeErrID(w, rid, http.StatusNotFound, "unknown machine "+alias+"; GET /about lists the machines this build knows")
		return
	}
	if m.Role == "" {
		s.auditOps(rid, id.App, alias, req.Cmd, http.StatusForbidden, -1, 0, 0, false, "machine has no role")
		writeErrID(w, rid, http.StatusForbidden,
			"machine "+alias+" has no role assigned yet, so nothing may run on it; the operator assigns one in machine-roles")
		return
	}
	if !id.hasRole(m.Role) {
		s.auditOps(rid, id.App, alias, req.Cmd, http.StatusForbidden, -1, 0, 0, false, "role mismatch: app has "+strings.Join(id.Roles, ",")+", machine is "+m.Role)
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"error":      "your roles do not cover this machine",
			"app":        id.App,
			"your_roles": rolesOrEmpty(id.Roles),
			"host":       alias,
			"host_role":  m.Role,
			"how":        "ask the operator to add the " + m.Role + " role to this APP, or use a machine whose role you already have",
			"request_id": rid,
		})
		return
	}
	cmdText := strings.TrimSpace(req.Cmd)
	if cmdText == "" {
		s.auditOps(rid, id.App, alias, req.Cmd, http.StatusBadRequest, -1, 0, 0, false, "empty cmd")
		writeErrID(w, rid, http.StatusBadRequest, "cmd is required")
		return
	}
	timeout := defaultTimeout
	if req.Timeout > 0 {
		timeout = time.Duration(req.Timeout) * time.Second
	}
	if timeout > maxTimeout {
		s.auditOps(rid, id.App, alias, cmdText, http.StatusBadRequest, -1, 0, 0, false, "timeout above the cap")
		writeErrID(w, rid, http.StatusBadRequest,
			"timeout must be at most 600 seconds; start longer work in the background (nohup, tmux) and poll for the result")
		return
	}

	start := time.Now()
	stdout, stderr, exit, timedOut, err := s.runOn(m, cmdText, timeout, rid, id.App)
	ms := time.Since(start).Milliseconds()
	if err != nil && exit == -1 {
		s.auditOps(rid, id.App, alias, cmdText, http.StatusBadGateway, -1, ms, 0, false, "ssh failed: "+oneLine(err.Error(), 300))
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"error":      "could not reach " + alias,
			"detail":     oneLine(err.Error(), 300),
			"request_id": rid,
		})
		return
	}
	s.auditOps(rid, id.App, alias, cmdText, http.StatusOK, exit, ms, len(stdout)+len(stderr), timedOut, "")

	resp := map[string]interface{}{
		"host":        alias,
		"role":        m.Role,
		"exit_code":   exit,
		"stdout":      stdout,
		"stderr":      stderr,
		"duration_ms": ms,
		"truncated":   truncated(stdout) || truncated(stderr),
		"timed_out":   timedOut,
		"request_id":  rid,
	}
	if timedOut && exit == -1 {
		// The target never answered in time, so there is no output and no
		// remote exit code: say exactly what happened.
		resp["note"] = fmt.Sprintf("timed out after %ds; the ssh process group was killed, so nothing of the command is left running", int(timeout.Seconds()))
	}
	writeJSON(w, http.StatusOK, resp)
}

func truncated(s string) bool { return strings.HasSuffix(s, "\n...[truncated]") }

// runOn executes one command on one machine through the forced-command script.
//
// The command travels base64-encoded as a single positional argument, so the
// target's `set -- $SSH_ORIGINAL_COMMAND` cannot split or reinterpret it. The
// target decodes it and runs it under `timeout`, which kills the whole remote
// process group; the proxy's own deadline is only a backstop.
func (s *server) runOn(m machine, cmdText string, timeout time.Duration, rid, app string) (stdout, stderr string, exit int, timedOut bool, err error) {
	payload := "exec " + rid + " " + app + " " +
		strconv.Itoa(int(timeout.Seconds())) + " " +
		base64.StdEncoding.EncodeToString([]byte(cmdText))
	return s.runPayload(m, payload, timeout)
}

// runPayload hands one already-built payload line to the machine's
// forced-command script over SSH and returns what came back. The payload is
// the target's own vocabulary (`exec …`, `deploy …`); this side only
// addresses the machine and enforces a deadline.
func (s *server) runPayload(m machine, payload string, timeout time.Duration) (stdout, stderr string, exit int, timedOut bool, err error) {
	sshBin := s.cfg.SSHPath
	if sshBin == "" {
		sshBin = "ssh"
	}
	args := []string{
		"-i", s.cfg.SSHKeyPath,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=8",
		"-p", m.Port,
		m.User + "@" + m.Addr,
		payload,
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout+execGrace)
	defer cancel()
	cmd := exec.CommandContext(ctx, sshBin, args...)
	// Own process group, so a backstop kill takes the whole ssh tree with it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// No stdin: an interactive command must fail fast rather than hang.
	cmd.Stdin = nil
	var out, errOut capped
	out.limit, errOut.limit = maxOutput, maxOutput
	cmd.Stdout, cmd.Stderr = &out, &errOut

	if err := cmd.Start(); err != nil {
		return "", "", -1, false, err
	}
	// Kill the group from a watcher rather than after Wait: a backgrounded
	// child keeps the output pipes open, so Wait would otherwise block until
	// that child finished on its own.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		case <-done:
		}
	}()

	runErr := cmd.Wait()
	close(done)
	exit = 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exit = ee.ExitCode()
		} else {
			exit = -1
			err = runErr
		}
	}
	if ctx.Err() != nil {
		// The local deadline fired. This is a timeout, not an unreachable
		// host, so it is reported as one.
		timedOut = true
		exit = -1
		err = nil
	}
	// The target's `timeout` reports 124 when it killed the command.
	if exit == 124 {
		timedOut = true
	}
	return out.String(), errOut.String(), exit, timedOut, err
}

// capped is an io.Writer that keeps at most limit bytes and then records that
// it dropped the rest.
type capped struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len() >= c.limit {
		c.truncated = true
		return len(p), nil
	}
	room := c.limit - c.buf.Len()
	if len(p) > room {
		c.buf.Write(p[:room])
		c.truncated = true
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}

func (c *capped) String() string {
	if c.truncated {
		return c.buf.String() + "\n...[truncated]"
	}
	return c.buf.String()
}

// auditOps writes the ops-specific audit line for /ops/exec. The command text
// is recorded verbatim: it is the only place the operator can see what
// actually ran.
func (s *server) auditOps(rid, app, host, cmdText string, status, exit int, ms int64, outBytes int, timedOut bool, note string) {
	s.auditOpsAt(rid, app, "/ops/exec", host, cmdText, status, exit, ms, outBytes, timedOut, note)
}

// auditOpsAt is auditOps for any ops endpoint: path says which one, and
// cmdText is whatever that endpoint actually sent (a command for /ops/exec,
// "project@ref" for /ops/deploy).
func (s *server) auditOpsAt(rid, app, path, host, cmdText string, status, exit int, ms int64, outBytes int, timedOut bool, note string) {
	rec := map[string]interface{}{
		"rid":          rid,
		"app":          app,
		"method":       "POST",
		"path":         path,
		"status":       http.StatusOK,
		"host":         host,
		"cmd":          cmdText,
		"exit_code":    exit,
		"duration_ms":  ms,
		"output_bytes": outBytes,
		"timed_out":    timedOut,
	}
	if note != "" {
		rec["note"] = note
	}
	s.log.write(rec)
}
