// main.go — wiring: config, registry, admin token, routes, SIGHUP (issue #59).
//
// This binary is the replacement for the current agent-proxy, not a companion:
// same port, same path, no coexistence. It implements layer 0 (identity),
// layer 1 (code space: the git channel and /proxy), layer 2 (server space),
// layer 3 (collaboration) and layer 4 (memory); unknown paths answer 404 with
// "not implemented in this build" instead of pretending to be a gateway.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// apiVersion is the protocol generation this build speaks. It is returned on
// every response so a caller can tell which build it is talking to without
// parsing /about.
const apiVersion = "2"

type server struct {
	cfg       *config
	reg       *registry
	hosts     *hosts
	state     *stateStore
	log       *auditLog
	guard     *authGuard
	adminHash string
	sessions  *sessionStore
	revoked   *revokedSet
	console   *consoleStore
}

// mainRoutes serves the everyday surface. The dangerous endpoints are not
// here at all: /ops, /admin and /ui live on their own listener (issue #60), so
// a mistake in one nginx server block cannot expose them.
func (s *server) mainRoutes() http.Handler {
	return s.guarded(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Agent-Proxy-Api", apiVersion)
		if r.URL.Path == "/git" || strings.HasPrefix(r.URL.Path, "/git/") {
			s.handleGit(w, r) // own auth: git's 401 challenge cannot pass a 403 wrapper
			return
		}
		switch r.URL.Path {
		case "/":
			// A browser gets the overview page; anything else keeps the JSON
			// answer it had before, so no agent wakes up to a web page.
			if wantsHTML(r) {
				s.handleOverview(w, r)
				return
			}
			s.handleUnknown(w, r)
		case "/health":
			s.handleHealth(w, r)
		case "/about":
			s.handleAbout(w, r)
		case "/agents.md":
			s.handleGuide(w, r)
		case "/client/ap", "/client/git-credential", "/client/install":
			s.handleClient(w, r)
		case "/hooks/pre-push":
			s.requireIdentity(s.handlePrePushHook)(w, r)
		case "/state":
			s.requireIdentity(s.handleState)(w, r)
		case "/events":
			s.requireIdentity(s.handleEvents)(w, r)
		case "/recall":
			s.requireIdentity(s.handleRecall)(w, r)
		case "/claim":
			s.requireIdentity(s.handleClaim)(w, r)
		case "/claim/release":
			s.requireIdentity(s.handleClaimRelease)(w, r)
		case "/read":
			s.requireIdentity(s.handleRead)(w, r)
		case "/commit":
			s.requireIdentity(s.handleCommit)(w, r)
		case "/append":
			s.requireIdentity(s.handleAppend)(w, r)
		case "/auth/token":
			s.requireIdentity(s.handleAuthToken)(w, r)
		case "/auth/token/rotate":
			s.requireIdentity(s.handleRotate)(w, r)
		case "/batch-read":
			s.requireIdentity(s.handleBatchRead)(w, r)
		case "/proxy":
			s.requireIdentity(s.handleProxy)(w, r)
		case "/ops/exec":
			// Also on the main listener: the ops listener (8081, loopback)
			// is the hardened path, but this deployment fronts the proxy
			// with one nginx server block, and machine authority is the
			// role check inside the handler anyway. Loopback ops listener
			// stays for a future ops.ap subdomain.
			s.requireIdentity(s.handleOpsExec)(w, r)
		case "/ops/deploy":
			// Same reasoning as /ops/exec: authority is the role check, and
			// a deploy has to be reachable where the agents already are.
			s.requireIdentity(s.handleOpsDeploy)(w, r)
		default:
			s.handleUnknown(w, r)
		}
	}))
}

// opsRoutes serves the dangerous surface: command execution, token
// administration and the (not yet built) operator console.
func (s *server) opsRoutes() http.Handler {
	return s.guarded(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Agent-Proxy-Api", apiVersion)
		switch {
		case r.URL.Path == "/ops/exec":
			// Machine-level authority comes from roles (checked inside), so a
			// registered APP with any capability may try; the role check decides.
			s.requireIdentity(s.handleOpsExec)(w, r)
		case r.URL.Path == "/ops/deploy":
			s.requireIdentity(s.handleOpsDeploy)(w, r)
		case r.URL.Path == "/admin/token/issue":
			s.requireCapability(capAdmin, s.handleTokenIssue)(w, r)
		case r.URL.Path == "/admin/token/revoke":
			s.requireCapability(capAdmin, s.handleTokenRevoke)(w, r)
		case r.URL.Path == "/admin/session/revoke":
			s.requireCapability(capAdmin, s.handleSessionRevoke)(w, r)
		case r.URL.Path == "/admin/project/init":
			s.requireCapability(capAdmin, s.handleProjectInit)(w, r)
		case r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/"):
			// The console carries its own admin-token session, so it does not
			// go through requireIdentity: an APP token is not what opens it.
			s.handleConsole(w, r)
		default:
			s.handleUnknown(w, r)
		}
	}))
}

// guarded is the front door for both listeners: a source address that has
// burned its rejected-credential budget is refused before anything else runs
// (issue #60 §6). /health and /about included — a throttled address gets no
// information at all.
func (s *server) guarded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.guard != nil {
			if src := clientIP(r, s.cfg.TrustXFF); s.guard.blocked(src) {
				rid := newRequestID()
				s.audit(rid, "", r.Method, r.URL.Path, http.StatusTooManyRequests, "rate-limited src="+src)
				writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
					"error":      "too many rejected credentials from this address",
					"why":        "repeated rejections look like guessing; this address is throttled for a short window",
					"request_id": rid,
				})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// handleUnknown answers a path this listener does not serve. It still goes
// through requireIdentity, so an unregistered token — or a registered one
// calling from outside its allowlist — gets nothing, not even a route listing.
func (s *server) handleUnknown(w http.ResponseWriter, r *http.Request) {
	s.requireIdentity(func(w http.ResponseWriter, r *http.Request) {
		id, _ := identityFrom(r.Context())
		rid, _ := r.Context().Value(ridKey{}).(string)
		s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusNotFound, "unknown path")
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error":      "not implemented in this build",
			"why":        "this build covers layers 0-4; sessions were dropped by operator decision (identity ends at the app layer)",
			"how":        "GET /about lists what exists today",
			"request_id": rid,
		})
	})(w, r)
}

func newServer(cfg *config, adminHash string) (*server, error) {
	reg, err := loadRegistry(cfg.RegistryFile)
	if err != nil {
		return nil, err
	}
	hs, err := loadHosts(cfg.MachinesFile, cfg.MachineRoles)
	if err != nil {
		return nil, err
	}
	stateDir := cfg.StateDir
	if stateDir == "" {
		stateDir = filepath.Join(cfg.DataDir, "state")
	}
	st, err := newStateStore(stateDir)
	if err != nil {
		return nil, err
	}
	al, err := openAudit(cfg.AuditFile)
	if err != nil {
		return nil, err
	}
	return &server{
		cfg:       cfg,
		reg:       reg,
		hosts:     hs,
		state:     st,
		log:       al,
		guard:     newAuthGuard(cfg.AuthFailWindow, cfg.AuthFailMax, cfg.AlertURL, cfg.AlertCooldown),
		adminHash: adminHash,
		sessions:  newSessionStore(),
		revoked:   newRevokedSet(),
		console:   newConsoleStore(),
	}, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	adminHash, adminPlaintext, err := bootstrapAdmin(cfg.AdminTokenFile)
	if err != nil {
		return err
	}
	s, err := newServer(cfg, adminHash)
	if err != nil {
		return err
	}
	defer s.log.close()

	log.SetFlags(log.LstdFlags | log.LUTC)
	log.Printf("agent-proxy %s: main %s, ops %s (apps=%d, machines=%d)",
		version, cfg.ListenAddr, cfg.OpsListenAddr, len(s.reg.apps()), len(s.hosts.list()))
	if adminPlaintext != "" {
		// Printed once, to the server's own stderr — never to a client.
		log.Printf("ADMIN TOKEN (shown once, store it now): %s", adminPlaintext)
	}

	// SIGHUP re-reads the registry and both machine tables, so an operator can
	// hand-edit them without a restart — narrowing a role is an emergency
	// brake, so it must not wait for a deploy. A parse error is reported and
	// the running table is kept: a typo must not lock every agent out.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := s.reg.reload(); err != nil {
				log.Printf("SIGHUP: registry NOT reloaded: %v", err)
				continue
			}
			if err := s.hosts.reload(); err != nil {
				log.Printf("SIGHUP: machine tables NOT reloaded: %v", err)
				continue
			}
			log.Printf("SIGHUP: reloaded (apps=%d, machines=%d)", len(s.reg.apps()), len(s.hosts.list()))
		}
	}()

	mainSrv := &http.Server{Addr: cfg.ListenAddr, Handler: s.mainRoutes(), ReadHeaderTimeout: 10 * time.Second}
	opsSrv := &http.Server{Addr: cfg.OpsListenAddr, Handler: s.opsRoutes(), ReadHeaderTimeout: 10 * time.Second}

	// Socket activation: when systemd holds the main socket
	// (agent-proxy.socket), LISTEN_FDS carries it as fd 3 and restarting the
	// service never drops a connection. The ops socket has no activation unit
	// and binds normally.
	mainLn, mainAddr := mainListener(cfg.ListenAddr)
	log.Printf("main listener: %s (%s)", mainAddr,
		map[bool]string{true: "systemd socket activation", false: "direct bind"}[mainLn != nil])

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	errC := make(chan error, 2)
	go func() {
		var serveErr error
		if mainLn != nil {
			serveErr = mainSrv.Serve(mainLn)
		} else {
			serveErr = mainSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errC <- fmt.Errorf("%s: %w", mainAddr, serveErr)
		}
	}()
	go func() {
		if err := opsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errC <- fmt.Errorf("%s: %w", cfg.OpsListenAddr, err)
		}
	}()

	select {
	case err := <-errC:
		return err
	case <-stop:
		log.Print("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = opsSrv.Shutdown(ctx)
		return mainSrv.Shutdown(ctx)
	}
}

// mainListener returns the systemd-passed listener when LISTEN_FDS >= 1
// (socket activation keeps restarts drop-free), else returns nil so the
// caller binds the address itself.
func mainListener(addr string) (net.Listener, string) {
	n, _ := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if n >= 1 {
		f := os.NewFile(3, "systemd-main-socket")
		if ln, err := net.FileListener(f); err == nil {
			return ln, addr
		}
	}
	return nil, addr
}
