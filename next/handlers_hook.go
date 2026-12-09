// handlers_hook.go — GET /hooks/pre-push: the pre-push hook, generated for
// the APP that asks (issue #75).
//
// The gate needs every commit to carry `Source-App: <app>` and `Issue: #<n>`.
// Today those trailers are typed by hand, and a wrong app name only shows up
// after the push, as a red check that talks about labels. This endpoint hands
// out a hook with the caller's own app name already in it, so the one thing
// that cannot be looked up locally is not something anyone has to remember.
//
// The app name comes from the token and from nowhere else: no query
// parameter, no header, no body. A hook that could be asked for another app's
// name would be a hook that lets a push pass with someone else's attribution.
//
// The hook is a convenience, not a boundary: `git push --no-verify` skips it,
// and the cloud gate stays the authority. What it buys is failing before the
// push instead of after.
package main

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
)

// hookAppRe is the same shape the gate accepts for a source:<app> label:
// lowercase words joined by single hyphens. An app name that does not fit
// cannot be written into a shell script safely, so it is refused.
var hookAppRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// prePushHook is the script, with %s where the app name goes (three times:
// the trailer it demands, the message it prints, and the install hint).
const prePushHook = `#!/bin/sh
# agent-proxy pre-push hook for the APP "%[1]s".
# Served by GET /hooks/pre-push; the app name comes from the token that asked
# for it, so it cannot be wrong.
#
# Install (once per clone):
#   curl -fsS -H "Authorization: Bearer $AGENT_PROXY_TOKEN" \
#     https://ap.lumjiel.top/hooks/pre-push > .git/hooks/pre-push
#   chmod +x .git/hooks/pre-push
#
# It refuses a push whose commits do not carry the two trailers the cloud gate
# needs. It checks nothing else: ` + "`git push --no-verify`" + ` skips it, and the gate
# on the server remains the authority.
set -u

APP='%[1]s'
ZERO='0000000000000000000000000000000000000000'
bad=0

while read -r local_ref local_sha remote_ref remote_sha; do
  [ -n "${local_sha:-}" ] || continue
  # Deleting a ref pushes no commits.
  [ "$local_sha" = "$ZERO" ] && continue
  if [ "$remote_sha" = "$ZERO" ]; then
    # A new branch: everything that is not already on a remote.
    commits=$(git rev-list "$local_sha" --not --remotes)
  else
    commits=$(git rev-list "$remote_sha..$local_sha")
  fi
  for sha in $commits; do
    short=$(git rev-parse --short "$sha")
    body=$(git log -1 --format=%%B "$sha")
    if ! printf '%%s\n' "$body" | grep -Eq "^Source-App: *${APP} *$"; then
      echo "pre-push: $short has no 'Source-App: ${APP}' trailer — you are ${APP}" >&2
      bad=1
    fi
    if ! printf '%%s\n' "$body" | grep -Eq '^Issue: *#[0-9]+ *$'; then
      echo "pre-push: $short has no 'Issue: #<n>' trailer" >&2
      bad=1
    fi
  done
done

if [ "$bad" != 0 ]; then
  echo "push refused by the agent-proxy hook for ${APP}." >&2
  echo "fix it with 'git commit --amend' (add the trailers at the end, after a blank line)," >&2
  echo "or write the commit through POST /commit and let the server stamp them." >&2
  exit 1
fi
exit 0
`

func (s *server) handlePrePushHook(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeErrID(w, rid, http.StatusMethodNotAllowed, "the hook is read-only: use GET")
		return
	}
	id, found := identityFrom(r.Context())
	if !found {
		writeErrID(w, rid, http.StatusForbidden,
			"the hook is generated for one APP, so it needs that APP's token; an anonymous caller gets no hook")
		return
	}
	if !hookAppRe.MatchString(id.App) {
		writeErrID(w, rid, http.StatusInternalServerError,
			"this APP's name does not fit a source:<app> label, so no hook can be generated for it; ask the operator to rename the APP")
		return
	}
	body := fmt.Sprintf(prePushHook, id.App)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="pre-push"`)
	// It is specific to one APP and to this build: never let a cache hand
	// another APP a hook with the wrong name in it.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, body)
}
