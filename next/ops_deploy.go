// ops_deploy.go — POST /ops/deploy: deploy one project on one machine (issue #72).
//
// /ops/exec runs a command; this runs a *deployment*, and the difference is
// where the safety lives. The proxy does not build, swap or restart anything
// itself: it checks that the APP's roles cover the machine and hands the
// target's forced-command script one `deploy <project> <ref> <rid> <app>`
// line. Everything that makes a deployment safe — only merged refs, a
// preflight on a spare port, a backup, an atomic swap, a health check, a
// version check and an automatic rollback — happens inside that single
// host-side command, driven by the project's own recipe.
//
// Why one command and not a sequence of /ops/exec calls: a deployment that
// restarts the very service the caller is talking through would lose its
// caller halfway. One host-side command survives that, and rolls itself back
// without needing anyone to answer.
package main

import (
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	// deployTimeout is the default for one deploy: a clone plus a build plus
	// a preflight plus a restart. Anything longer is a build problem.
	deployTimeout = 300 * time.Second
)

var (
	// A project name becomes a file name on the host
	// (/etc/agent-ops/deploy/<project>.recipe), so it is deliberately narrow.
	deployProjectRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,29}$`)
	// A ref is a sha or a branch name; nothing that could be read as an
	// option or a path.
	deployRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

type deployRequest struct {
	Host    string `json:"host"`
	Project string `json:"project"`
	Ref     string `json:"ref"`
	Timeout int    `json:"timeout"` // seconds; 0 = default
}

func (s *server) handleOpsDeploy(w http.ResponseWriter, r *http.Request) {
	rid, _ := r.Context().Value(ridKey{}).(string)
	id, _ := identityFrom(r.Context())

	var req deployRequest
	if status, err := s.readJSONBody(r, &req); err != nil {
		s.auditOpsAt(rid, id.App, "/ops/deploy", req.Host, "", status, -1, 0, 0, false, "bad body")
		writeErrID(w, rid, status, err.Error())
		return
	}
	alias := strings.TrimSpace(req.Host)
	project := strings.TrimSpace(req.Project)
	ref := strings.TrimSpace(req.Ref)
	what := project + "@" + ref

	m, ok := s.hosts.get(alias)
	if !ok {
		s.auditOpsAt(rid, id.App, "/ops/deploy", alias, what, http.StatusNotFound, -1, 0, 0, false, "unknown host")
		writeErrID(w, rid, http.StatusNotFound, "unknown machine "+alias+"; GET /about lists the machines this build knows")
		return
	}
	if m.Role == "" {
		s.auditOpsAt(rid, id.App, "/ops/deploy", alias, what, http.StatusForbidden, -1, 0, 0, false, "machine has no role")
		writeErrID(w, rid, http.StatusForbidden,
			"machine "+alias+" has no role assigned yet, so nothing may run on it; the operator assigns one in machine-roles")
		return
	}
	if !id.hasRole(m.Role) {
		s.auditOpsAt(rid, id.App, "/ops/deploy", alias, what, http.StatusForbidden, -1, 0, 0, false,
			"role mismatch: app has "+strings.Join(id.Roles, ",")+", machine is "+m.Role)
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
	if !deployProjectRe.MatchString(project) {
		s.auditOpsAt(rid, id.App, "/ops/deploy", alias, what, http.StatusBadRequest, -1, 0, 0, false, "bad project")
		writeErrID(w, rid, http.StatusBadRequest,
			"project must be lowercase letters, digits and hyphens, starting with a letter; it names the recipe /etc/agent-ops/deploy/<project>.recipe on the machine")
		return
	}
	if !deployRefRe.MatchString(ref) {
		s.auditOpsAt(rid, id.App, "/ops/deploy", alias, what, http.StatusBadRequest, -1, 0, 0, false, "bad ref")
		writeErrID(w, rid, http.StatusBadRequest,
			"ref must be a commit sha or a branch name (letters, digits, dot, underscore, hyphen); the machine refuses anything that is not already merged")
		return
	}
	timeout := deployTimeout
	if req.Timeout > 0 {
		timeout = time.Duration(req.Timeout) * time.Second
	}
	if timeout > maxTimeout {
		s.auditOpsAt(rid, id.App, "/ops/deploy", alias, what, http.StatusBadRequest, -1, 0, 0, false, "timeout above the cap")
		writeErrID(w, rid, http.StatusBadRequest,
			"timeout must be at most 600 seconds; a deploy that needs longer is a build problem, not a timeout problem")
		return
	}

	payload := "deploy " + project + " " + ref + " " + rid + " " + id.App
	start := time.Now()
	stdout, stderr, exit, timedOut, err := s.runPayload(m, payload, timeout)
	ms := time.Since(start).Milliseconds()
	if err != nil && exit == -1 && !timedOut {
		s.auditOpsAt(rid, id.App, "/ops/deploy", alias, what, http.StatusBadGateway, -1, ms, 0, false, "ssh failed: "+oneLine(err.Error(), 300))
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"error":      "could not reach " + alias,
			"detail":     oneLine(err.Error(), 300),
			"request_id": rid,
		})
		return
	}
	s.auditOpsAt(rid, id.App, "/ops/deploy", alias, what, http.StatusOK, exit, ms, len(stdout)+len(stderr), timedOut, "")

	resp := map[string]interface{}{
		"host":        alias,
		"role":        m.Role,
		"project":     project,
		"ref":         ref,
		"exit_code":   exit,
		"stdout":      stdout,
		"stderr":      stderr,
		"duration_ms": ms,
		"truncated":   truncated(stdout) || truncated(stderr),
		"timed_out":   timedOut,
		"request_id":  rid,
	}
	if exit != 0 {
		// What the caller may conclude depends on how it failed, and saying
		// the wrong thing here is worse than saying nothing: a deploy that
		// restarts this very service drops the ssh connection, so exit 255
		// says nothing at all about the outcome.
		switch {
		case strings.Contains(stderr, "rolled back:"):
			resp["note"] = "the machine rolled this deploy back by itself and restored the previous file; read stderr, do not repair the service by hand"
		case exit == 255 || timedOut:
			resp["note"] = "the connection to the machine dropped while the service was restarting, so this answer says nothing about the outcome; the deploy keeps running on the machine and restores the previous file itself if it fails — check GET /health for the version, or the machine's /var/log/agent-ops.log, before doing anything"
		default:
			resp["note"] = "the machine refused this deploy before touching the service (see stderr); nothing was changed"
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
