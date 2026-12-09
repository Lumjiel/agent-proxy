#!/usr/bin/env bash
# Build the deploy binary with the version stamped in (which commit, dirty or
# not) so a running server can say what it is: GET /health → "version".
#
# Usage: ./build.sh        (from anywhere; builds for linux amd64 + this host)
set -euo pipefail
cd "$(dirname "$0")"

version="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
ldflags="-s -w -X main.version=${version}"
echo "building agent-proxy ${version}"

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "${ldflags}" -o agent-proxy-linux ./next
if [ "$(go env GOOS)" = windows ]; then host_out=agent-proxy.exe; else host_out=agent-proxy; fi
CGO_ENABLED=0 go build -trimpath -ldflags "${ldflags}" -o "${host_out}" ./next

ls -l agent-proxy-linux "${host_out}"
