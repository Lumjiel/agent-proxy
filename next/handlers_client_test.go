// handlers_client_test.go — the client scripts are public, read-only, and byte
// for byte the embedded sources.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	clientassets "agent-proxy"
)

func TestClientScriptsArePublicAndEmbedded(t *testing.T) {
	_, ts, _, _ := newTestServer(t)

	want := map[string]struct {
		body string
		want string
	}{
		"/client/ap":             {clientassets.Ap, "#!/usr/bin/env python3"},
		"/client/git-credential": {clientassets.GitCredential, "#!/bin/sh"},
		"/client/install":        {clientassets.Install, "#!/bin/sh"},
	}

	for path, tc := range want {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("get %s: %v", path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s status = %d, want 200", path, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("%s content-type = %q, want text/plain", path, ct)
		}
		if disp := resp.Header.Get("Content-Disposition"); disp != "inline" {
			t.Errorf("%s Content-Disposition = %q, want inline", path, disp)
		}
		if string(raw) != tc.body {
			t.Errorf("%s body differs from embedded source", path)
		}
		if cl := resp.Header.Get("Content-Length"); cl != strconv.Itoa(len(raw)) {
			t.Errorf("%s Content-Length = %q, want %d", path, cl, len(raw))
		}
		sum := sha256.Sum256(raw)
		if sha := resp.Header.Get("X-Content-SHA256"); sha != hex.EncodeToString(sum[:]) {
			t.Errorf("%s X-Content-SHA256 = %q, want %q", path, sha, hex.EncodeToString(sum[:]))
		}
		if !strings.HasPrefix(string(raw), tc.want) {
			t.Errorf("%s has no shebang %q", path, tc.want)
		}
	}
}

func TestClientScriptsAreReadOnly(t *testing.T) {
	_, ts, _, _ := newTestServer(t)

	for _, path := range []string{"/client/ap", "/client/git-credential", "/client/install"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader("x"))
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("POST %s status = %d, want 405", path, resp.StatusCode)
		}
	}
}

func TestAboutListsClientEndpoints(t *testing.T) {
	_, ts, _, _ := newTestServer(t)

	resp, err := http.Get(ts.URL + "/about")
	if err != nil {
		t.Fatalf("get /about: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	body := string(raw)
	for _, want := range []string{"/client/ap", "/client/git-credential", "/client/install"} {
		if !strings.Contains(body, want) {
			t.Errorf("/about has no %s", want)
		}
	}
}
