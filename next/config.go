// config.go — environment and the admin token bootstrap (issue #59).
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListen    = "127.0.0.1:8080"
	defaultOpsListen = "127.0.0.1:8081"
	defaultData      = "./data"
	defaultMaxMB     = 10
)

type config struct {
	ListenAddr     string
	OpsListenAddr  string // dangerous endpoints (/ops, /admin, /ui); loopback only
	DataDir        string
	RegistryFile   string
	AdminTokenFile string
	AuditFile      string
	StateDir       string
	MachinesFile   string
	MachineRoles   string
	SSHKeyPath     string
	SSHPath        string // ssh binary; empty = "ssh" on PATH (tests inject a fake)
	MaxBody        int64
	TrustXFF       bool // believe X-Forwarded-For (only when nginx sets it)

	// Rejected-credential throttle and alerting (issue #60 §6).
	AuthFailMax    int
	AuthFailWindow time.Duration
	AlertURL       string
	AlertCooldown  time.Duration
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s: %q", key, v)
	}
	return n, nil
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	}
	return fallback
}

func loadConfig() (*config, error) {
	dataDir := envOr("DATA_DIR", defaultData)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create DATA_DIR: %w", err)
	}
	maxMB := defaultMaxMB
	if v := os.Getenv("MAX_BODY_MB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid MAX_BODY_MB: %q", v)
		}
		maxMB = n
	}
	authMax, err := envInt("AUTH_FAIL_MAX", 10)
	if err != nil {
		return nil, err
	}
	authWindow, err := envInt("AUTH_FAIL_WINDOW_SEC", 60)
	if err != nil {
		return nil, err
	}
	alertCooldown, err := envInt("ALERT_COOLDOWN_SEC", 300)
	if err != nil {
		return nil, err
	}

	return &config{
		ListenAddr:     envOr("LISTEN_ADDR", defaultListen),
		OpsListenAddr:  envOr("OPS_LISTEN_ADDR", defaultOpsListen),
		TrustXFF:       envBool("TRUST_XFF", false),
		DataDir:        dataDir,
		RegistryFile:   envOr("REGISTRY_FILE", filepath.Join(dataDir, "apps.registry")),
		AdminTokenFile: envOr("ADMIN_TOKEN_FILE", filepath.Join(dataDir, "admin.token")),
		AuditFile:      envOr("AUDIT_LOG", filepath.Join(dataDir, "audit.log")),
		StateDir:       envOr("STATE_DIR", filepath.Join(dataDir, "state")),
		MachinesFile:   envOr("MACHINES_FILE", filepath.Join(dataDir, "machines")),
		MachineRoles:   envOr("MACHINE_ROLES_FILE", filepath.Join(dataDir, "machine-roles")),
		SSHKeyPath:     envOr("OPS_KEY_FILE", "./ops_key"),
		SSHPath:        os.Getenv("OPS_SSH_PATH"),
		MaxBody:        int64(maxMB) * 1024 * 1024,

		AuthFailMax:    authMax,
		AuthFailWindow: time.Duration(authWindow) * time.Second,
		AlertURL:       strings.TrimSpace(os.Getenv("ALERT_WEBHOOK_URL")),
		AlertCooldown:  time.Duration(alertCooldown) * time.Second,
	}, nil
}

// bootstrapAdmin returns the admin token's hash, and — only when it had to
// mint one — the plaintext, which is shown exactly once. Losing it is
// recoverable: delete the file and restart, and a new one is generated.
func bootstrapAdmin(path string) (hash, plaintext string, err error) {
	data, err := os.ReadFile(path)
	if err == nil {
		h := strings.ToLower(strings.TrimSpace(string(data)))
		if len(h) != 64 || !isHex(h) {
			return "", "", fmt.Errorf("%s does not hold a 64-hex token hash; delete it to mint a new admin token", path)
		}
		return h, "", nil
	}
	if !os.IsNotExist(err) {
		return "", "", fmt.Errorf("read admin token file: %w", err)
	}
	tok, err := newToken()
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(path, []byte(hashToken(tok)+"\n"), 0o600); err != nil {
		return "", "", fmt.Errorf("write admin token file: %w", err)
	}
	return hashToken(tok), tok, nil
}
