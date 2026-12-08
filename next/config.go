// config.go — environment and the admin token bootstrap (issue #59).
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	defaultListen = "127.0.0.1:8080"
	defaultData   = "./data"
	defaultMaxMB  = 10
)

type config struct {
	ListenAddr     string
	DataDir        string
	RegistryFile   string
	AdminTokenFile string
	AuditFile      string
	MaxBody        int64
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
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
	return &config{
		ListenAddr:     envOr("LISTEN_ADDR", defaultListen),
		DataDir:        dataDir,
		RegistryFile:   envOr("REGISTRY_FILE", filepath.Join(dataDir, "apps.registry")),
		AdminTokenFile: envOr("ADMIN_TOKEN_FILE", filepath.Join(dataDir, "admin.token")),
		AuditFile:      envOr("AUDIT_LOG", filepath.Join(dataDir, "audit.log")),
		MaxBody:        int64(maxMB) * 1024 * 1024,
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
