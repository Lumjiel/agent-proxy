#!/bin/sh
# agent-ops.sh — the ONLY command the ops SSH key may run on this host.
# Invoked via authorized_keys command="..."; the client's original command
# arrives in $SSH_ORIGINAL_COMMAND as: action [arg ...] request_id
# No eval, no shell string concatenation — positional parameters only.
set -u

LOG=/var/log/agent-ops.log
SOURCE="unknown"

log() {
  # $1 = exit code. One JSON line; request_id lets both sides correlate.
  printf '{"ts":"%s","rid":"%s","source":"%s","action":"%s","exit":%s}\n' \
    "$(date -u +%FT%TZ)" "${RID:-unknown}" "$SOURCE" "${ACTION:-unknown}" "$1" >> "$LOG" 2>/dev/null || true
}

die() { echo "$1" >&2; log 2; exit 2; }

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
    # usage: restart <service> <request_id> [source] — no code changes
    SERVICE="${1:-}"; RID="${2:-unknown}"; SOURCE="${3:-unknown}"
    case "$SERVICE" in
      ''|*[!A-Za-z0-9@._-]*) die "bad service name" ;;
    esac
    systemctl restart "$SERVICE" || die "restart failed for $SERVICE"
    systemctl is-active "$SERVICE" >/dev/null || die "service $SERVICE not active after restart"
    log 0
    ;;
  deploy)
    # usage: deploy <ref> <request_id> [source]
    # Only refs that exist in the origin repo: a sha on main (or any fetched
    # object) — never a free-form branch name from the wire. Build fails or
    # health check fails -> the previous binary is restored automatically.
    REF="${1:-}"; RID="${2:-unknown}"; SOURCE="${3:-unknown}"
    case "$REF" in
      ''|*[!A-Za-z0-9._-]*) die "bad ref" ;;
    esac
    APP_DIR=/opt/agent-proxy-src
    BIN=/opt/agent-proxy/agent-proxy
    NEW="$BIN.new"
    BAK="$BIN.bak-deploy"
    export PATH=$PATH:/usr/local/go/bin
    cd "$APP_DIR" || die "source dir missing"
    OLD_VER=$(systemctl show -p ExecMainVersion --value agent-proxy 2>/dev/null || echo unknown)
    # GitHub is slow from this network without a proxy (issue #22): reuse
    # the same local sing-box the agent-proxy process uses.
    https_proxy=http://127.0.0.1:7890 git fetch -q origin main || die "git fetch failed"
    if [ "$REF" = "main" ]; then REF=origin/main; fi
    # The ref must resolve to a fetched object; also require it to be an
    # ancestor of origin/main so only merged, CI-tested code can deploy.
    if ! git cat-file -e "$REF" 2>/dev/null; then
      die "ref $REF does not exist in the origin repo"
    fi
    if [ "$REF" != "$(git rev-parse origin/main)" ] && ! git merge-base --is-ancestor "$REF" origin/main; then
      die "ref $REF is not on main; deploy only merged (CI-tested) commits"
    fi
    git checkout -q --detach "$REF" || die "checkout $REF failed"
    echo "building $(git rev-parse --short HEAD)..." >&2
    go build -trimpath -ldflags "-X main.version=$(git rev-parse --short HEAD)" -o "$NEW" . || die "build failed"
    # Swap and restart; if the service does not come back healthy, restore.
    cp -p "$BIN" "$BAK"
    mv -f "$NEW" "$BIN"
    systemctl restart agent-proxy || { cp -p "$BAK" "$BIN"; systemctl restart agent-proxy; die "restart failed, rolled back"; }
    # Health check: poll /health for up to 10s, require HTTP 200.
    OK=0
    i=0
    while [ $i -lt 10 ]; do
      sleep 1
      if curl -sf -m 2 http://127.0.0.1:8787/health >/dev/null 2>&1; then OK=1; break; fi
      i=$((i+1))
    done
    if [ "$OK" != "1" ]; then
      cp -p "$BAK" "$BIN"
      systemctl restart agent-proxy
      sleep 2
      die "health check failed, rolled back to $OLD_VER"
    fi
    NEW_VER=$(curl -sf -m 2 http://127.0.0.1:8787/health | grep -o '"version":"[^"]*"' | cut -d'"' -f4)
    printf '{"ts":"%s","rid":"%s","source":"%s","action":"deploy","rolled_back_from":null,"old_version":"%s","new_version":"%s","exit":0}\n' \
      "$(date -u +%FT%TZ)" "$RID" "$SOURCE" "$OLD_VER" "$NEW_VER" >> "$LOG"
    echo "deployed: $OLD_VER -> $NEW_VER"
    ;;
  *)
    die "unknown action: $ACTION (allowed: logs, test, restart, deploy)"
    ;;
esac
