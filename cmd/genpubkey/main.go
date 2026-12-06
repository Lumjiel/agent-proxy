// genpubkey issues one unguessable capability key for /pub. The key is a pure
// credential: its holder can download ANY private repo visible to the
// server's GitHub token, naming the repo in the URL. Optionally restrict it
// to one owner/repo.
//
// Usage:
//
//	go run ./cmd/genpubkey [label] [owner] [repo]
//
// Examples:
//
//	go run ./cmd/genpubkey phone-agent-01                 # any repo (recommended)
//	go run ./cmd/genpubkey skills-bot Lumjiel agents-skills  # restricted to one repo
//
// The key is generated with crypto/rand and printed ONCE. Only its SHA-256
// hash is stored in pub_keys.txt — the plaintext key exists only in the URL
// you give to that one agent. Revoke by deleting the matching line and
// sending SIGHUP to the service.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

func main() {
	label, owner, repo := "", "", ""
	if len(os.Args) > 1 {
		label = os.Args[1]
	}
	if len(os.Args) > 2 {
		owner = os.Args[2]
	}
	if len(os.Args) > 3 {
		repo = os.Args[3]
	}

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		fmt.Fprintln(os.Stderr, "rand:", err)
		os.Exit(1)
	}
	key := hex.EncodeToString(buf)
	sum := sha256.Sum256([]byte(key))
	hash := hex.EncodeToString(sum[:])

	fmt.Println("=== append this line to pub_keys.txt ===")
	if owner != "" && repo != "" {
		fmt.Printf("%s|%s|%s|||\n", hash, owner, repo)
	} else {
		fmt.Printf("%s   # %s\n", hash, label)
	}
	fmt.Println("=== capability URL (give to ONE agent; shown once) ===")
	fmt.Printf("base: https://ap.lumjiel.top/pub/c/%s/<repo>[/<ref>].tar.gz\n", key)
	fmt.Printf("e.g.: https://ap.lumjiel.top/pub/c/%s/agents-skills/main.tar.gz?prefix=device\n", key)
	fmt.Println("=== revoke ===")
	fmt.Println("delete the line above from pub_keys.txt, then: kill -HUP $(pidof agent-proxy)")
}
