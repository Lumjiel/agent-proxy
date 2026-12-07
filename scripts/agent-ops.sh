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
  *)
    die "unknown action: $ACTION (allowed: logs, test)"
    ;;
esac
