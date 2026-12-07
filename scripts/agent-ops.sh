#!/bin/sh
# agent-ops.sh — the ONLY command the ops SSH key may run on this host.
# Invoked via authorized_keys command="..."; the client's original command
# arrives in $SSH_ORIGINAL_COMMAND as: action [arg ...] request_id
# No eval, no shell string concatenation — positional parameters only.
set -u

LOG=/var/log/agent-ops.log
SOURCE="unknown"
LOG_EXTRA=""

log() {
  # $1 = exit code. One JSON line; request_id lets both sides correlate.
  # LOG_EXTRA lets deploy append ",from":"x","to":"y" before the closing brace.
  printf '{"ts":"%s","rid":"%s","source":"%s","action":"%s","exit":%s%s}\n' \
    "$(date -u +%FT%TZ)" "${RID:-unknown}" "$SOURCE" "${ACTION:-unknown}" "$1" "$LOG_EXTRA" >> "$LOG" 2>/dev/null || true
}

die() { echo "$1" >&2; log 2; exit 2; }

# deployable <service> sets the deploy constants for a whitelisted unit.
# deploy writes code and restarts processes, so it is limited to units listed
# here; adding a unit means adding one case branch with its real paths.
DEPLOY_REPO=""; DEPLOY_BIN=""; DEPLOY_HEALTH=""
deployable() {
  case "$1" in
    agent-proxy)
      DEPLOY_REPO=/opt/agent-proxy
      DEPLOY_BIN=/opt/agent-proxy/agent-proxy
      DEPLOY_HEALTH=http://127.0.0.1:8080/health
      return 0 ;;
    *)
      return 1 ;;
  esac
}

# health_version prints the running version from /health (empty on failure).
health_version() {
  resp=$(curl -fsS -m 3 "$DEPLOY_HEALTH" 2>/dev/null) || return 1
  printf '%s' "$resp" | sed -n 's/.*"version" *: *"\([^"]*\)".*/\1/p'
}

# health_wait polls /health for up to $1 seconds; with $2 it also requires the
# version to match. Prints the version it saw; non-zero exit on failure.
health_wait() {
  i=0
  while [ "$i" -lt "$1" ]; do
    v=$(health_version) || { i=$((i + 1)); sleep 1; continue; }
    if [ -z "$2" ] || [ "$v" = "$2" ]; then
      printf '%s' "$v"
      return 0
    fi
    i=$((i + 1)); sleep 1
  done
  return 1
}

set -- $SSH_ORIGINAL_COMMAND
ACTION="${1:-}"
shift || true

case "$ACTION" in
  logs)
    # usage: logs <lines 1-500> <service> <request_id>
    LINES="${1:-}"; SERVICE="${2:-}"; RID="${3:-unknown}"; SOURCE="${4:-unknown}"
    case "$LINES" in
      ''|*[!0-9]*) die "lines must be an integer 1-500" ;;
    esac
    [ "$LINES" -ge 1 ] && [ "$LINES" -le 500 ] || die "lines must be 1-500"
    case "$SERVICE" in
      ''|*[!A-Za-z0-9@._-]*) die "bad service name" ;;
    esac
    journalctl -u "$SERVICE" -n "$LINES" --no-pager -q || die "journalctl failed for $SERVICE"
    log 0
    ;;
  test)
    # usage: test <service> <request_id> — read-only health check
    SERVICE="${1:-}"; RID="${2:-unknown}"; SOURCE="${3:-unknown}"
    case "$SERVICE" in
      ''|*[!A-Za-z0-9@._-]*) die "bad service name" ;;
    esac
    systemctl is-active "$SERVICE" || true
    systemctl show -p MainPID --value "$SERVICE" || true
    log 0
    ;;
  restart)
    # usage: restart <service> <request_id> <source> — restart, no code change
    SERVICE="${1:-}"; RID="${2:-unknown}"; SOURCE="${3:-unknown}"
    case "$SERVICE" in
      ''|*[!A-Za-z0-9@._-]*) die "bad service name" ;;
    esac
    echo "restarting $SERVICE ..."
    systemctl restart "$SERVICE" || die "systemctl restart $SERVICE failed"
    sleep 1
    systemctl is-active "$SERVICE" || true
    systemctl show -p MainPID --value "$SERVICE" || true
    log 0
    ;;
  deploy)
    # usage: deploy <service> <ref> <request_id> <source>
    SERVICE="${1:-}"; REF="${2:-}"; RID="${3:-unknown}"; SOURCE="${4:-unknown}"
    deployable "$SERVICE" || die "service '$SERVICE' is not deployable (whitelist: agent-proxy)"

    # 1) ref shape: a commit sha or a tag-like name only. '/' is outside the
    #    allowed set, so origin/xxx and refs/xxx variants cannot even be typed;
    #    the ancestry check below is the real gate.
    case "$REF" in
      ''|-*|.|..|*[!0-9A-Za-z._-]*|*..*) die "bad ref '$REF': pass a commit sha on main or a tag" ;;
    esac
    # 2) read the current state before touching anything.
    prev=$(health_version) || die "cannot read $DEPLOY_HEALTH; refusing to deploy blind"
    [ -n "$prev" ] || die "could not parse version from $DEPLOY_HEALTH; refusing to deploy blind"
    # 3) fetch, then resolve: branch names are refused outright, and whatever
    #    remains must be an ancestor of origin/main — unmerged code never ships.
    git -C "$DEPLOY_REPO" fetch origin main --tags --prune >/dev/null 2>&1 \
      || die "git fetch failed in $DEPLOY_REPO"
    git -C "$DEPLOY_REPO" show-ref --verify --quiet "refs/heads/$REF" \
      && die "'$REF' is a branch name; pass the commit sha or a tag instead"
    sha=$(git -C "$DEPLOY_REPO" rev-parse --verify --quiet "${REF}^{commit}") \
      || die "ref '$REF' not found after fetch"
    git -C "$DEPLOY_REPO" merge-base --is-ancestor "$sha" origin/main \
      || die "commit $sha (ref '$REF') is not on main; only commits already merged into main can deploy"
    short=$(git -C "$DEPLOY_REPO" rev-parse --short "$sha")

    # 4) build out of tree into $DEPLOY_BIN.new. The running binary is never
    #    touched until the atomic mv, so a killed build changes nothing.
    command -v go >/dev/null 2>&1 || die "go not found on PATH; install Go to deploy"
    NEW="$DEPLOY_BIN.new"
    WT=$(mktemp -d "${TMPDIR:-/tmp}/agent-ops-deploy.XXXXXX")
    cleanup() {
      git -C "$DEPLOY_REPO" worktree remove --force "$WT" >/dev/null 2>&1 || true
      rm -rf "$WT" >/dev/null 2>&1 || true
    }
    trap 'cleanup; exit 2' HUP INT TERM
    git -C "$DEPLOY_REPO" worktree add --detach "$WT" "$sha" >/dev/null 2>&1 \
      || die "git worktree add failed for $short"
    echo "building $short ..."
    if ! (cd "$WT" && CGO_ENABLED=0 go build -trimpath \
          -ldflags "-s -w -X main.version=$short" -o "$NEW" .); then
      rm -f "$NEW"
      cleanup
      die "build failed for $short; running service untouched (still $prev)"
    fi
    chmod 0755 "$NEW"
    cleanup

    # 5) atomic swap + restart + health gate; any failure rolls back.
    cp "$DEPLOY_BIN" "$DEPLOY_BIN.prev" || die "cannot back up $DEPLOY_BIN"
    mv "$NEW" "$DEPLOY_BIN" || die "atomic replace failed; old binary intact"
    LOG_EXTRA=",\"from\":\"$prev\",\"to\":\"$short\""
    echo "swapped in $short (was $prev), restarting $SERVICE ..."
    if ! systemctl restart "$SERVICE"; then
      cp "$DEPLOY_BIN.prev" "$DEPLOY_BIN"
      systemctl restart "$SERVICE" || true
      die "restart failed after swap; rolled back to $prev"
    fi
    if ! newv=$(health_wait 30 "$short"); then
      cp "$DEPLOY_BIN.prev" "$DEPLOY_BIN"
      systemctl restart "$SERVICE" || true
      rolled=$(health_version 2>/dev/null) || rolled=unknown
      die "health check failed for $short (saw '$rolled'); rolled back to $prev"
    fi
    echo "deploy ok: $prev -> $newv"
    log 0
    ;;
  *)
    die "unknown action: $ACTION (allowed: logs, test, deploy, restart)"
    ;;
esac
