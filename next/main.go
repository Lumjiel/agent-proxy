// main.go — wiring: config, registry, admin token, routes, SIGHUP (issue #59).
//
// This binary is the replacement for the current agent-proxy, not a companion:
// same port, same path, no coexistence. It implements layer 0 (identity),
// layer 2 (server space), layer 3 (collaboration) and layer 4 (memory);
// layer 1 lands in a later build, which is why unknown paths answer 404 with
// "not implemented in this build" instead of pretending to be a gateway.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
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
		case "/health":
			s.handleHealth(w, r)
		case "/about":
			s.handleAbout(w, r)
		case "/state":
			s.requireIdentity(s.handleState)(w, r)
		case "/recall":
			s.requireIdentity(s.handleRecall)(w, r)
		case "/claim":
			s.requireIdentity(s.handleClaim)(w, r)
		case "/read":
			s.requireIdentity(s.handleRead)(w, r)
		case "/commit":
			s.requireIdentity(s.handleCommit)(w, r)
		case "/append":
			s.requireIdentity(s.handleAppend)(w, r)
		case "/batch-read":
			s.requireIdentity(s.handleBatchRead)(w, r)
		case "/proxy":
			s.requireIdentity(s.handleProxy)(w, r)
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
		case r.URL.Path == "/admin/token/issue":
			s.requireCapability(capAdmin, s.handleTokenIssue)(w, r)
		case r.URL.Path == "/admin/token/revoke":
			s.requireCapability(capAdmin, s.handleTokenRevoke)(w, r)
		case r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/"):
			s.requireIdentity(s.handleUI)(w, r)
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
			"why":        "this build ships layers 0, 2, 3 and 4; layer 1 lands in a later build",
			"see":        "GET /about lists what exists today",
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

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	errc := make(chan error, 2)
	for _, srv := range []*http.Server{mainSrv, opsSrv} {
		go func(srv *http.Server) {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("%s: %w", srv.Addr, err)
			}
		}(srv)
	}

	select {
	case err := <-errc:
		return err
	case <-stop:
		log.Print("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = opsSrv.Shutdown(ctx)
		return mainSrv.Shutdown(ctx)
	}
}
