#!/usr/bin/env bash
# protocol-gate-test.sh — drive scripts/protocol-gate.sh against a fake GitHub
# API, so the label rules can be checked without a platform token (issue #79).
#
#   ./scripts/protocol-gate-test.sh
#
# It builds a throwaway git repository, serves /repos/<repo>/issues/<n> from a
# local HTTP server, and runs the gate with GITHUB_API_URL pointing at it. No
# network, no credentials.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
gate="$here/protocol-gate.sh"
work="$(mktemp -d)"
srv=""
trap '[ -n "$srv" ] && kill "$srv" 2>/dev/null || true; rm -rf "$work"' EXIT

# --- a repository with one good commit on top of a base ---------------------
repo="$work/repo"
mkdir -p "$repo"
git -C "$repo" init -q -b main
git -C "$repo" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m base
base="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -F - <<'MSG'
a change

Source-App: qoder
Issue: #7
MSG
head="$(git -C "$repo" rev-parse HEAD)"

# --- a fake API that answers issue #7 with whatever labels the case wrote ---
labels_file="$work/labels"
printf '[]' >"$labels_file"
cat >"$work/api.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

labels_file = sys.argv[1]


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith("/issues/7"):
            labels = json.load(open(labels_file))
            body = json.dumps({"number": 7, "labels": [{"name": n} for n in labels]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *args):
        pass


httpd = HTTPServer(("127.0.0.1", 0), H)
print(httpd.server_port, flush=True)
httpd.serve_forever()
PY
python3 "$work/api.py" "$labels_file" >"$work/port" &
srv=$!
for _ in $(seq 1 100); do
  [ -s "$work/port" ] && break
  sleep 0.1
done
[ -s "$work/port" ] || { echo "the fake API did not start" >&2; exit 1; }
api="http://127.0.0.1:$(head -n 1 "$work/port")"

passed=0
failed=0
check() { # $1 = name, $2 = wanted exit code, $3 = text the output must contain, $4 = labels
  printf '%s' "$4" >"$labels_file"
  local out status=0
  out="$( cd "$repo" && REPO=o/r GITHUB_TOKEN=fake GITHUB_API_URL="$api" "$gate" "$base" "$head" 2>&1 )" || status=$?
  if [ "$status" != "$2" ]; then
    printf 'FAIL %s: exit %s, want %s\n%s\n' "$1" "$status" "$2" "$out"
    failed=$((failed + 1))
    return
  fi
  if [ -n "$3" ] && ! printf '%s' "$out" | grep -qF -- "$3"; then
    printf 'FAIL %s: output does not mention %s\n%s\n' "$1" "$3" "$out"
    failed=$((failed + 1))
    return
  fi
  printf 'ok   %s\n' "$1"
  passed=$((passed + 1))
}

check "a fully labelled issue passes" 0 "全部合规" \
  '["source:qoder","layer-3","type:feature"]'
check "no layer label fails" 1 "没带层标签" \
  '["source:qoder","type:feature"]'
check "two layer labels fail" 1 "带了 2 个层标签" \
  '["source:qoder","layer-2","layer-3","type:feature"]'
check "no type label fails" 1 "没带类型标签" \
  '["source:qoder","layer-3"]'
check "two type labels fail" 1 "带了 2 个类型标签" \
  '["source:qoder","layer-3","type:feature","type:fix"]'
check "a misspelled label counts as missing" 1 "没带层标签" \
  '["source:qoder","layer:3","type:bug"]'
check "hold still refuses everything" 1 "hold" \
  '["source:qoder","layer-3","type:feature","hold"]'
check "a wrong source still fails" 1 "source:qoder" \
  '["source:other","layer-3","type:feature"]'

printf '\n%d passed, %d failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
