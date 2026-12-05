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
//   LISTEN_ADDR      default :8080
//   AUDIT_LOG        default ./audit.log
//   MAX_BODY_MB      default 10
//   UPSTREAM_TIMEOUT_SEC  default 30
//
// Generate a token hash:  echo -n "your-token" | sha256sum
// (Windows PowerShell:    [System.BitConverter]::ToString(
//     [System.Security.Cryptography.SHA256]::HashData(
//       [Text.Encoding]::UTF8.GetBytes("your-token"))).Replace("-","").ToLower())

package main

import (
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	defer cfg.AuditFile.Close()

	s := &server{cfg: cfg}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/manifest", s.handleManifest)
	mux.HandleFunc("/proxy", s.handleProxy)
	mux.HandleFunc("/commit", s.handleCommit)
	mux.HandleFunc("/append", s.handleAppend)
	mux.HandleFunc("/read", s.handleRead)
	mux.HandleFunc("/changes", s.handleChanges)
	mux.HandleFunc("/search", s.handleSearch)
	mux.HandleFunc("/batch-read", s.handleBatchRead)
	mux.HandleFunc("/batch-commit", s.handleBatchCommit)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/hooks/", s.handleHook)
	mux.HandleFunc("/events", s.handleEvents)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "use /manifest to discover capabilities; known: /health /read /batch-read /commit /batch-commit /append /proxy /changes /search /events /metrics /hooks/{platform}")
	})

	// Issue #19: version the API. Additive-only policy — new endpoints get
	// new paths, existing params grow optional fields only.
	handler := apiVersionHeader(s.metricsMiddleware(mux))

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for range ch {
			if err := cfg.reloadTokens(); err != nil {
				log.Printf("reload tokens failed: %v", err)
				continue
			}
			log.Printf("tokens reloaded, count=%d", len(cfg.TokenCache))
		}
	}()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("agent-proxy listening on %s (tokens=%d, gitee=%v, github=%v)",
		cfg.ListenAddr, len(cfg.TokenCache), cfg.GiteeToken != "", cfg.GitHubToken != "")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}
