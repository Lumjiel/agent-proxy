#!/usr/bin/env bash
# verify-server.sh — acceptance run for the git relay, executed on the server
# where the real platform tokens live.
#
#   AP_LOCAL_URL=http://127.0.0.1:8080 PROXY_TOKEN=<rw proxy token> ./scripts/verify-server.sh \
#       --github <owner>/<repo> [--gitee <owner>/<repo>] \
#       [--public https://your-host] [--pr]
#
# It clones and pushes a throwaway branch through the relay and times every
# step; nothing it creates is left behind. --pr additionally opens and closes
# a real pull request on each platform, which stays visible in the repository's
# history, so it is opt-in. The proxy token travels in a one-line credential
# helper: never on a command line, never in .git/config, never printed.
set -euo pipefail

# The variables carry a prefix on purpose: PUBLIC is a built-in environment
# variable on Windows and must never be mistaken for an address.
AP_LOCAL_URL=${AP_LOCAL_URL:-http://127.0.0.1:8080}
AP_PUBLIC_URL=${AP_PUBLIC_URL:-}
WITH_PR=0
GH=""
GE=""
while [ $# -gt 0 ]; do
	case "$1" in
	--github) GH=$2; shift 2 ;;
	--gitee) GE=$2; shift 2 ;;
	--public) AP_PUBLIC_URL=$2; shift 2 ;;
	--pr) WITH_PR=1; shift ;;
	-h | --help) sed -n '2,13p' "$0"; exit 0 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ -n "$GH" ] || [ -n "$GE" ] || { echo "give at least one of --github / --gitee" >&2; exit 2; }
: "${PROXY_TOKEN:?set PROXY_TOKEN to a proxy token with rw scope}"
export PROXY_TOKEN
command -v git >/dev/null || { echo "git is required" >&2; exit 2; }

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "  [PASS] $*"; }
bad() { FAIL=$((FAIL + 1)); echo "  [FAIL] $*"; }

# run <cmd...> prints the elapsed milliseconds and exits with the command's status
run() {
	local s e rc
	s=$(date +%s%N)
	"$@" >/dev/null 2>&1
	rc=$?
	e=$(date +%s%N)
	echo $(((e - s) / 1000000))
	return $rc
}

# git against the relay; the token is supplied by a one-line credential helper
gitp() {
	GIT_TERMINAL_PROMPT=0 git -c credential.helper= \
		-c 'credential.helper=!f() { echo username=agent-proxy; echo "password=$PROXY_TOKEN"; }; f' "$@"
}
ident() { git -c user.name=agent-proxy-verify -c user.email=verify@localhost "$@"; }

# api <method> <platform> <path> <json-body>: one call through /proxy
api() {
	curl -sS -m 60 "$AP_LOCAL_URL/proxy" -H "Authorization: Bearer $PROXY_TOKEN" \
		-H 'Content-Type: application/json' \
		--data "{\"platform\":\"$2\",\"method\":\"$1\",\"path\":\"$3\",\"body\":$4}"
}

default_branch() { # <remote-url>
	gitp ls-remote --symref "$1" HEAD 2>/dev/null | awk '$1 == "ref:" { sub("refs/heads/", "", $2); print $2 }'
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
SCRATCH="ap-verify-$(date +%s)-$$"

# push_scratch <platform> <owner>/<repo> <dir>: clone, one commit on a new branch, push it
push_scratch() {
	local plat=$1 repo=$2 dir=$3
	rm -rf "$dir"
	gitp clone -q --depth 1 "$AP_LOCAL_URL/git/$plat/$repo.git" "$dir" || return 1
	git -C "$dir" checkout -q -b "$SCRATCH"
	for f in a.txt b.txt c.txt; do
		echo "$f $(date +%s%N)" >"$dir/$f"
	done
	git -C "$dir" add -A
	ident -C "$dir" commit -q -m "agent-proxy verify $SCRATCH"
	gitp -C "$dir" push -q origin "$SCRATCH"
}

# verify_platform <platform> <owner>/<repo> <label> <base-url>
verify_platform() {
	local plat=$1 repo=$2 label=$3 base=$4 url dir dir2 ms tip
	url="$base/git/$plat/$repo.git"
	dir="$WORK/$label-a"
	echo
	echo "== $label: $plat $repo =="

	ms=$(run gitp clone -q --depth 1 "$url" "$dir") && ok "clone --depth 1 (${ms} ms)" || { bad "clone --depth 1"; return 1; }
	tip=$(git -C "$dir" rev-parse HEAD)
	echo "         HEAD ${tip:0:10}"

	git -C "$dir" checkout -q -b "$SCRATCH"
	for f in a.txt b.txt c.txt; do
		echo "$f $(date +%s%N)" >"$dir/$f"
	done
	git -C "$dir" add -A
	ident -C "$dir" commit -q -m "agent-proxy verify $SCRATCH"
	ms=$(run gitp -C "$dir" push -q origin "$SCRATCH") && ok "push: three files, one commit, new branch (${ms} ms)" || { bad "push"; return 1; }
	tip=$(git -C "$dir" rev-parse HEAD)

	dir2="$WORK/$label-b"
	ms=$(run gitp clone -q --depth 1 --branch "$SCRATCH" "$url" "$dir2") && ok "clone of the pushed branch (${ms} ms)" || { bad "clone of the pushed branch"; return 1; }
	if [ "$(git -C "$dir2" rev-parse HEAD)" = "$tip" ]; then
		ok "the pushed commit arrived intact"
	else
		bad "the pushed commit differs between the two copies"
	fi

	# The relay filters nothing on purpose: force-push and deletion must go through.
	ident -C "$dir" commit -q --amend -m "agent-proxy verify $SCRATCH (rewritten)"
	ms=$(run gitp -C "$dir" push -q --force origin "$SCRATCH") && ok "force push (${ms} ms)" || bad "force push"
	ms=$(run gitp -C "$dir" push -q origin --delete "$SCRATCH") && ok "delete branch (${ms} ms)" || bad "delete branch"
	if gitp ls-remote -q "$url" | grep -q "refs/heads/$SCRATCH"; then
		bad "branch $SCRATCH still exists"
	else
		ok "branch $SCRATCH is gone"
	fi

	dir3="$WORK/$label-full"
	ms=$(run gitp clone -q "$url" "$dir3") && ok "full clone: $(du -sh "$dir3/.git" | cut -f1) of history (${ms} ms)" || bad "full clone"
}

# verify_pr <platform> <owner>/<repo>: open and close a real pull request through /proxy
verify_pr() {
	local plat=$1 repo=$2 base number
	base=$(default_branch "$AP_LOCAL_URL/git/$plat/$repo.git")
	[ -n "$base" ] || { bad "$plat: could not determine the default branch"; return 1; }
	push_scratch "$plat" "$repo" "$WORK/$plat-pr" || { bad "$plat: preparing the pull-request branch"; return 1; }
	number=$(api POST "$plat" "/repos/$repo/pulls" \
		"{\"title\":\"agent-proxy verify $SCRATCH\",\"head\":\"$SCRATCH\",\"base\":\"$base\"}" |
		grep -o '"number": *[0-9]*' | head -1 | grep -o '[0-9]*$')
	if [ -n "$number" ]; then
		ok "$plat: pull request #$number opened via /proxy"
	else
		bad "$plat: opening a pull request via /proxy"
	fi
	if [ -n "$number" ] && api PATCH "$plat" "/repos/$repo/pulls/$number" '{"state":"closed"}' |
		grep -q '"state": *"closed"'; then
		ok "$plat: pull request #$number closed via /proxy"
	else
		bad "$plat: closing pull request #${number:-?} via /proxy"
	fi
	if gitp -C "$WORK/$plat-pr" push -q origin --delete "$SCRATCH"; then
		ok "$plat: branch $SCRATCH deleted"
	else
		bad "$plat: deleting branch $SCRATCH"
	fi
}

echo "== service at $AP_LOCAL_URL =="
if health=$(curl -s -m 10 "$AP_LOCAL_URL/health"); then
	ok "/health $health"
else
		bad "/health unreachable at $AP_LOCAL_URL"
fi
for path in /metrics /events /changes /search /pub/c/x/y.tar.gz; do
	code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$AP_LOCAL_URL$path" || true)
	if [ "$code" = 404 ]; then ok "$path is gone (404)"; else bad "$path answered ${code:-nothing}, expected 404"; fi
done

[ -n "$GH" ] && { verify_platform github "$GH" local "$AP_LOCAL_URL" || true; }
[ -n "$GE" ] && { verify_platform gitee "$GE" local "$AP_LOCAL_URL" || true; }

if [ -n "$AP_PUBLIC_URL" ]; then
	echo
	echo "== through nginx: $AP_PUBLIC_URL =="
	[ -n "$GH" ] && { verify_platform github "$GH" public "$AP_PUBLIC_URL" || true; }
fi

if [ "$WITH_PR" = 1 ]; then
	echo
	echo "== pull requests via /proxy =="
	[ -n "$GH" ] && { verify_pr github "$GH" || true; }
	[ -n "$GE" ] && { verify_pr gitee "$GE" || true; }
fi

echo
echo "== $PASS passed, $FAIL failed =="
if [ "$FAIL" -gt 0 ]; then exit 1; fi
