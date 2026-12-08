// main.go — wiring: config, registry, admin token, routes, SIGHUP (issue #59).
//
// This binary is the replacement for the current agent-proxy, not a companion:
// same port, same path, no coexistence. It implements layer 0 (identity)
// only; layers 1-4 land in later builds, which is why unknown paths answer 404
// with "not implemented in this build" instead of pretending to be a gateway.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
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
	log       *auditLog
	adminHash string
}

// routes is a plain switch rather than http.ServeMux: the set of paths is
// tiny, and an explicit table keeps the "unknown path" answer in one place.
func (s *server) routes() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Agent-Proxy-Api", apiVersion)
		switch r.URL.Path {
		case "/health":
			s.handleHealth(w, r)
		case "/about":
			s.handleAbout(w, r)
		case "/admin/token/issue":
			s.requireCapability(capAdmin, s.handleTokenIssue)(w, r)
		case "/admin/token/revoke":
			s.requireCapability(capAdmin, s.handleTokenRevoke)(w, r)
		default:
			if r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/") {
				s.requireIdentity(s.handleUI)(w, r)
				return
			}
			s.handleUnknown(w, r)
		}
	})
}

// handleUnknown answers a path this build does not serve. An unregistered
// token is refused first: it gets nothing, not even a route listing.
func (s *server) handleUnknown(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.authenticate(r)
	if !ok {
		s.requireIdentity(func(http.ResponseWriter, *http.Request) {})(w, r)
		return
	}
	rid := newRequestID()
	s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusNotFound, "unknown path")
	writeJSON(w, http.StatusNotFound, map[string]string{
		"error":      "not implemented in this build",
		"why":        "this build ships layer 0 (identity) only",
		"see":        "GET /about lists what exists today",
		"request_id": rid,
	})
}

func newServer(cfg *config, adminHash string) (*server, error) {
	reg, err := loadRegistry(cfg.RegistryFile)
	if err != nil {
		return nil, err
	}
	al, err := openAudit(cfg.AuditFile)
	if err != nil {
		return nil, err
	}
	return &server{cfg: cfg, reg: reg, log: al, adminHash: adminHash}, nil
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
	log.Printf("agent-proxy %s listening on %s (apps=%d, registry=%s)",
		version, cfg.ListenAddr, len(s.reg.apps()), cfg.RegistryFile)
	if adminPlaintext != "" {
		// Printed once, to the server's own stderr — never to a client.
		log.Printf("ADMIN TOKEN (shown once, store it now): %s", adminPlaintext)
	}

	// SIGHUP re-reads the registry so an operator can hand-edit it without a
	// restart. A parse error is reported and the running table is kept: a typo
	// must not lock every agent out.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := s.reg.reload(); err != nil {
				log.Printf("SIGHUP: registry NOT reloaded: %v", err)
				continue
			}
			log.Printf("SIGHUP: registry reloaded (apps=%d)", len(s.reg.apps()))
		}
	}()

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	errc := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()

	select {
	case err := <-errc:
		return err
	case <-stop:
		log.Print("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(ctx)
	}
}
