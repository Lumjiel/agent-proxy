// genpubkey issues one unguessable capability key for /pub and prints both
// the line to append to pub_keys.txt and the URL to hand to one agent.
//
// Usage:
//
//	go run ./cmd/genpubkey <owner> <repo> [ref] [path_prefix] [label]
//
// Example:
//
//	go run ./cmd/genpubkey Lumjiel agents-skills main device phone-agent-01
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
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: genpubkey <owner> <repo> [ref] [path_prefix] [label]")
		os.Exit(2)
	}
	owner, repo := os.Args[1], os.Args[2]
	ref, prefix, label := "main", "", ""
	if len(os.Args) > 3 {
		ref = os.Args[3]
	}
	if len(os.Args) > 4 {
		prefix = os.Args[4]
	}
	if len(os.Args) > 5 {
		label = os.Args[5]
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
	fmt.Printf("%s|%s|%s|%s|%s|%s\n", hash, owner, repo, ref, prefix, label)
	fmt.Println("=== capability URL (give to ONE agent; shown once) ===")
	fmt.Printf("https://ap.lumjiel.top/pub/c/%s/skills.tar.gz\n", key)
	fmt.Println("=== revoke ===")
	fmt.Println("delete the line above from pub_keys.txt, then: kill -HUP $(pidof agent-proxy)")
}
