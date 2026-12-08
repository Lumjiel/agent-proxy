// agent-proxy: credential broker for AI agents.
// The agent never sees the real GitHub/Gitee token. It sends a short server
// token; this service validates it, injects the real token, and forwards.
//
// Build:  go build -o agent-proxy .
// Run:    ./agent-proxy
//
// Environment variables:
//   TOKEN_HASH_FILE  path to a file with one SHA-256 hash per line (recommended;
//                    edit the file to revoke a token instantly, no restart)
//   PROXY_TOKEN_HASHES  comma-separated SHA-256 hashes (fallback if no file)
//   GITHUB_TOKEN     real GitHub PAT (never sent to the agent)
//   GITEE_TOKEN      real Gitee access token (never sent to the agent)
//   GITHUB_API_BASE  default https://api.github.com
//   GITEE_API_BASE   default https://gitee.com/api/v5
//   GITHUB_GIT_BASE  git host for the /git relay, default https://github.com
//   GITEE_GIT_BASE   git host for the /git relay, default https://gitee.com
//   GITEE_USERNAME   optional: skips the Gitee account lookup used for git auth
//   LISTEN_ADDR      default :8080
//   AUDIT_LOG        default ./audit.log
//   MAX_BODY_MB      default 10
//   UPSTREAM_TIMEOUT_SEC  default 30
//   ALERT_WEBHOOK_URL optional: pushes, rejected-token bursts and a refused
//                    upstream credential are posted here (see README.md)
//   SESSION_SECRET   required: HMAC key that signs the session ids minted by
//                    POST /session (issue #53). The server refuses to start
//                    without it.
//   SESSION_TTL_HOURS  session lifetime, default 24
//   STATE_DIR        where /state keeps per-app and shared values, default ./state
//   (the full list, incl. TLS/retry/proxy/alert settings, is in README.md)
//
// Generate a token hash:  echo -n "your-token" | sha256sum
// (Windows PowerShell:    [System.BitConverter]::ToString(
//     [System.Security.Cryptography.SHA256]::HashData(
//       [Text.Encoding]::UTF8.GetBytes("your-token"))).Replace("-","").ToLower())

package main

import (
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

// version is stamped at build time so a running binary can say which commit
// it was built from (./build.sh does it):
//
//	go build -ldflags "-X main.version=$(git describe --tags --always --dirty)" .
var version = "dev"

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	defer cfg.AuditFile.Close()

	s := &server{cfg: cfg}
	handler := newHandler(s)

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for range ch {
			if err := cfg.reloadTokens(); err != nil {
				log.Printf("reload tokens failed: %v", err)
				continue
			}
			cfg.TokenCacheMu.RLock()
			n := len(cfg.TokenCache)
			cfg.TokenCacheMu.RUnlock()
			log.Printf("tokens reloaded, count=%d", n)
		}
	}()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// systemd socket activation: when started via agent-proxy.socket, the
	// listening socket is owned by systemd and survives service restarts, so
	// deploys no longer open a ~2s window of connection-refused 502s behind
	// nginx (observed live on 2026-12-05).
	ln, err := listener()
	if err != nil {
		log.Fatalf("listen error: %v", err)
	}
	log.Printf("agent-proxy %s listening on %s (tokens=%d, gitee=%v, github=%v)",
		version, cfg.ListenAddr, len(cfg.TokenCache), cfg.GiteeToken != "", cfg.GitHubToken != "")
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}

// newHandler wires the routes and the middleware stack. Tests build the same
// stack, so what they exercise is exactly what production serves.
func newHandler(s *server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/session", s.handleSession)
	mux.HandleFunc("/state", s.handleState)
	mux.HandleFunc("/ops/logs", s.handleOpsLogs)
	mux.HandleFunc("/ops/test", s.handleOpsTest)
	mux.HandleFunc("/ops/restart", s.handleOpsRestart)
	mux.HandleFunc("/ops/deploy", s.handleOpsDeploy)
	mux.HandleFunc("/git/", s.handleGit)
	mux.HandleFunc("/about", s.handleAbout)
	mux.HandleFunc("/manifest", s.handleManifest)
	mux.HandleFunc("/proxy", s.handleProxy)
	mux.HandleFunc("/commit", s.handleCommit)
	mux.HandleFunc("/append", s.handleAppend)
	mux.HandleFunc("/read", s.handleRead)
	mux.HandleFunc("/batch-read", s.handleBatchRead)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "call GET /about for the full guide, or /manifest for parameter schemas")
	})

	// Issue #19: version the API. Additive-only policy — new endpoints get
	// new paths, existing params grow optional fields only.
	// proxyModeMiddleware injects ?proxy=auto|direct|on into the request
	// context so each call can pick its upstream route (round 4).
	// idemMiddleware makes a retried /commit or /append replay the first
	// answer instead of writing twice.
	// sessionMiddleware resolves X-Agent-Session (issue #53) so stamping and
	// audit can name the session; it never refuses a call.
	return apiVersionHeader(scopeIsolation(s, sessionMiddleware(s, proxyModeMiddleware(idemMiddleware(newIdemStore(), mux)))))
}

// listener returns the systemd-passed socket when socket activation is in
// play, otherwise a plain TCP listener on cfg.ListenAddr.
func listener() (net.Listener, error) {
	if os.Getenv("LISTEN_FDS") != "" && os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) {
		f := os.NewFile(3, "systemd-listener")
		ln, err := net.FileListener(f)
		if err != nil {
			return nil, err
		}
		log.Printf("using systemd socket activation (fd 3)")
		return ln, nil
	}
	return net.Listen("tcp", cfgListenAddr())
}

func cfgListenAddr() string { return envOr("LISTEN_ADDR", defaultListen) }
