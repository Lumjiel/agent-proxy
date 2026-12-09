package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// rawGet fetches a path and returns the body as text: the hook is a script,
// not JSON, so the shared call() helper cannot read it.
func rawGet(t *testing.T, ts *httptest.Server, method, path, token string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), resp.Header
}

func TestPrePushHookCarriesTheCallersApp(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "wire-app", "rw")

	status, body, hdr := rawGet(t, ts, http.MethodGet, "/hooks/pre-push", tok)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if !strings.Contains(body, "APP='wire-app'") {
		t.Errorf("hook does not carry the caller's app:\n%s", body)
	}
	if !strings.HasPrefix(body, "#!/bin/sh") {
		t.Errorf("hook does not start with a shebang:\n%s", body[:40])
	}
	if ct := hdr.Get("Content-Type"); !strings.Contains(ct, "shellscript") {
		t.Errorf("Content-Type = %q, want a shell script type", ct)
	}
	if cc := hdr.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store: a cached hook could carry another APP's name", cc)
	}
}

func TestPrePushHookIgnoresAnyRequestedApp(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "wire-app", "rw")

	_, body, _ := rawGet(t, ts, http.MethodGet, "/hooks/pre-push?app=other-app", tok)
	if strings.Contains(body, "other-app") {
		t.Errorf("a query parameter changed the app in the hook:\n%s", body)
	}
	if !strings.Contains(body, "APP='wire-app'") {
		t.Errorf("hook lost the caller's app:\n%s", body)
	}
}

func TestPrePushHookNeedsATokenAndIsReadOnly(t *testing.T) {
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "wire-app", "rw")

	if status, _, _ := rawGet(t, ts, http.MethodGet, "/hooks/pre-push", ""); status != http.StatusUnauthorized {
		t.Errorf("anonymous: status = %d, want 401", status)
	}
	if status, _, _ := rawGet(t, ts, http.MethodGet, "/hooks/pre-push", "stranger"); status != http.StatusUnauthorized {
		t.Errorf("unregistered token: status = %d, want 401", status)
	}
	if status, _, _ := rawGet(t, ts, http.MethodPost, "/hooks/pre-push", tok); status != http.StatusMethodNotAllowed {
		t.Errorf("POST: status = %d, want 405", status)
	}
	if status, body, _ := rawGet(t, ts, http.MethodHead, "/hooks/pre-push", tok); status != http.StatusOK || body != "" {
		t.Errorf("HEAD: status = %d, body %q; want 200 and no body", status, body)
	}
}

// gitRepo builds a throwaway repository and returns its directory plus a
// helper that commits with the given message.
func gitRepo(t *testing.T) (string, func(msg string) string) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q", "-b", "main")
	commit := func(msg string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte(msg), 0o644); err != nil {
			t.Fatalf("write file: %v", err)
		}
		run("add", "f.txt")
		run("commit", "-q", "-m", msg)
		return run("rev-parse", "HEAD")
	}
	return dir, commit
}

// runHook runs the generated hook the way git does: refs on stdin, exit code
// decides whether the push happens.
func runHook(t *testing.T, dir, hook, stdin string) (int, string) {
	t.Helper()
	cmd := exec.Command(hook)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !asExitError(err, &ee) {
			t.Fatalf("run hook: %v\n%s", err, out)
		}
		code = ee.ExitCode()
	}
	return code, string(out)
}

func asExitError(err error, target **exec.ExitError) bool {
	ee, ok := err.(*exec.ExitError)
	if ok {
		*target = ee
	}
	return ok
}

const zeroSHA = "0000000000000000000000000000000000000000"

// The hook has to actually work: this runs the script the server handed out
// against a real repository, the way git would.
func TestPrePushHookRefusesAndAllowsTheRightCommits(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	_, ts, ops, admin := newTestServer(t)
	tok := issueApp(t, ops, admin, "wire-app", "rw")
	_, hookBody, _ := rawGet(t, ts, http.MethodGet, "/hooks/pre-push", tok)

	dir, commit := gitRepo(t)
	hook := filepath.Join(dir, "pre-push")
	if err := os.WriteFile(hook, []byte(hookBody), 0o755); err != nil {
		t.Fatalf("install hook: %v", err)
	}

	good := commit("ok\n\nSource-App: wire-app\nIssue: #7\n")
	noTrailers := commit("bare")
	wrongApp := commit("wrong\n\nSource-App: other-app\nIssue: #7\n")
	noIssue := commit("no issue\n\nSource-App: wire-app\n")
	good2 := commit("ok again\n\nSource-App: wire-app\nIssue: #8\n")

	cases := []struct {
		name     string
		stdin    string
		wantCode int
		wantText string
	}{
		{
			name:     "a commit without trailers is refused",
			stdin:    "refs/heads/main " + noTrailers + " refs/heads/main " + good + "\n",
			wantCode: 1,
			wantText: "no 'Source-App: wire-app' trailer",
		},
		{
			name:     "another app's trailer is refused",
			stdin:    "refs/heads/main " + wrongApp + " refs/heads/main " + noTrailers + "\n",
			wantCode: 1,
			wantText: "you are wire-app",
		},
		{
			name:     "a missing Issue trailer is refused",
			stdin:    "refs/heads/main " + noIssue + " refs/heads/main " + wrongApp + "\n",
			wantCode: 1,
			wantText: "no 'Issue: #<n>' trailer",
		},
		{
			name:     "trailers on every new commit pass",
			stdin:    "refs/heads/main " + good2 + " refs/heads/main " + noIssue + "\n",
			wantCode: 0,
		},
		{
			name:     "deleting a ref pushes nothing",
			stdin:    "(delete) " + zeroSHA + " refs/heads/main " + good2 + "\n",
			wantCode: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out := runHook(t, dir, hook, tc.stdin)
			if code != tc.wantCode {
				t.Errorf("exit = %d, want %d (output %q)", code, tc.wantCode, out)
			}
			if tc.wantText != "" && !strings.Contains(out, tc.wantText) {
				t.Errorf("output = %q, want it to mention %q", out, tc.wantText)
			}
		})
	}

	// A brand new branch has no remote sha: everything not on a remote is
	// checked, so a bare commit anywhere in that history still refuses.
	code, out := runHook(t, dir, hook, "refs/heads/new "+good2+" refs/heads/new "+zeroSHA+"\n")
	if code != 1 {
		t.Errorf("new branch with a bare commit in its history: exit = %d, want 1 (output %q)", code, out)
	}
}
