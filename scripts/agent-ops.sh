#!/bin/sh
# agent-ops.sh — the ONLY command the ops SSH key may run on this host.
# Invoked via authorized_keys command="..."; the client's original command
# arrives in $SSH_ORIGINAL_COMMAND as: action [arg ...]
# No eval, no shell string concatenation — positional parameters only.
#
# deploy is recipe-driven (issue #72): the safety rails live in this file, the
# project's recipe lives in /etc/agent-ops/deploy/<project>.recipe. Nothing
# here names a project, a directory or a service, so the same script serves
# every project on this host.
set -u

LOG=/var/log/agent-ops.log
RECIPE_DIR=/etc/agent-ops/deploy
SRC_ROOT=/var/cache/agent-ops/src
SOURCE="unknown"

log() {
  # $1 = exit code. One JSON line; request_id lets both sides correlate.
  printf '{"ts":"%s","rid":"%s","source":"%s","action":"%s","exit":%s}\n' \
    "$(date -u +%FT%TZ)" "${RID:-unknown}" "$SOURCE" "${ACTION:-unknown}" "$1" >> "$LOG" 2>/dev/null || true
}

die() { echo "$1" >&2; log 2; exit 2; }

# ---------------------------------------------------------------------------
# deploy: recipe-driven, with the rails fixed in this file.
# ---------------------------------------------------------------------------

# load_recipe reads /etc/agent-ops/deploy/<project>.recipe. Only the keys
# below are accepted; an unknown key is a failure, never a silent ignore. The
# file is parsed, never sourced.
load_recipe() {
  R_SRC_URL=''; R_SRC_BRANCH='main'; R_BUILD_DIR='.'
  R_BUILD_CMD=''; R_INSTALL_PATH=''; R_SERVICE=''; R_HEALTH_PORT=''
  R_HEALTH_PATH='/health'; R_VERSION_FIELD='version'; R_ENV_FILE=''
  R_PREFLIGHT_PORT=''; R_PREFLIGHT_ENV=''; R_GIT_CREDENTIALS=''; R_HTTPS_PROXY=''
  file="$RECIPE_DIR/$PROJECT.recipe"
  [ -f "$file" ] || die "no recipe for $PROJECT: $file"
  line=''
  while IFS= read -r line || [ -n "$line" ]; do
    line=$(printf '%s' "$line" | tr -d '\r')
    case "$line" in
      ''|'#'*) continue ;;
    esac
    case "$line" in
      *=*) ;;
      *) die "recipe line is not KEY=VALUE: $line" ;;
    esac
    key=${line%%=*}
    val=${line#*=}
    case "$key" in
      SRC_URL) R_SRC_URL=$val ;;
      SRC_BRANCH) R_SRC_BRANCH=$val ;;
      BUILD_DIR) R_BUILD_DIR=$val ;;
      BUILD_CMD) R_BUILD_CMD=$val ;;
      INSTALL_PATH) R_INSTALL_PATH=$val ;;
      SERVICE) R_SERVICE=$val ;;
      HEALTH_PORT) R_HEALTH_PORT=$val ;;
      HEALTH_PATH) R_HEALTH_PATH=$val ;;
      VERSION_FIELD) R_VERSION_FIELD=$val ;;
      ENV_FILE) R_ENV_FILE=$val ;;
      PREFLIGHT_PORT) R_PREFLIGHT_PORT=$val ;;
      PREFLIGHT_ENV) R_PREFLIGHT_ENV=$val ;;
      GIT_CREDENTIALS) R_GIT_CREDENTIALS=$val ;;
      HTTPS_PROXY) R_HTTPS_PROXY=$val ;;
      *) die "unknown recipe key: $key" ;;
    esac
  done < "$file"
}

require_recipe() {
  [ -n "$R_SRC_URL" ] || die "recipe lacks SRC_URL"
  [ -n "$R_BUILD_CMD" ] || die "recipe lacks BUILD_CMD"
  [ -n "$R_INSTALL_PATH" ] || die "recipe lacks INSTALL_PATH"
  [ -n "$R_SERVICE" ] || die "recipe lacks SERVICE"
  [ -n "$R_HEALTH_PORT" ] || die "recipe lacks HEALTH_PORT"
  case "$R_SRC_URL" in
    https://*) ;;
    *) die "SRC_URL must be https" ;;
  esac
  case "$R_SRC_BRANCH" in
    ''|*[!A-Za-z0-9._/-]*) die "bad SRC_BRANCH" ;;
  esac
  case "$R_BUILD_DIR" in
    /*|*..*) die "BUILD_DIR must be a relative path inside the checkout" ;;
  esac
  case "$R_INSTALL_PATH" in
    /*) ;;
    *) die "INSTALL_PATH must be absolute" ;;
  esac
  case "$R_INSTALL_PATH" in
    *[!A-Za-z0-9._/-]*) die "INSTALL_PATH has unsafe characters" ;;
  esac
  case "$R_SERVICE" in
    ''|*[!A-Za-z0-9@._-]*) die "bad SERVICE name" ;;
  esac
  case "$R_HEALTH_PORT" in
    ''|*[!0-9]*) die "HEALTH_PORT must be an integer" ;;
  esac
  [ "$R_HEALTH_PORT" -ge 1 ] && [ "$R_HEALTH_PORT" -le 65535 ] || die "HEALTH_PORT out of range"
  case "$R_HEALTH_PATH" in
    /*) ;;
    *) die "HEALTH_PATH must start with /" ;;
  esac
  case "$R_VERSION_FIELD" in
    *[!A-Za-z0-9_]*) die "bad VERSION_FIELD" ;;
  esac
  if [ -n "$R_PREFLIGHT_PORT" ]; then
    case "$R_PREFLIGHT_PORT" in
      ''|*[!0-9]*) die "PREFLIGHT_PORT must be an integer" ;;
    esac
    [ "$R_PREFLIGHT_PORT" -ge 1024 ] && [ "$R_PREFLIGHT_PORT" -le 65535 ] || die "PREFLIGHT_PORT out of range"
  fi
  if [ -n "$R_PREFLIGHT_ENV" ]; then
    bad=$(printf '%s' "$R_PREFLIGHT_ENV" | tr -d 'A-Za-z0-9=._/: -')
    [ -z "$bad" ] || die "PREFLIGHT_ENV has unsafe characters: $bad"
  fi
  [ -z "$R_GIT_CREDENTIALS" ] || [ -f "$R_GIT_CREDENTIALS" ] || die "GIT_CREDENTIALS file not found: $R_GIT_CREDENTIALS"
  [ -z "$R_ENV_FILE" ] || [ -f "$R_ENV_FILE" ] || die "ENV_FILE not found: $R_ENV_FILE"
}

# git_q runs git with the recipe's credential file, so a token never appears
# on a command line.
git_q() {
  if [ -n "$R_GIT_CREDENTIALS" ]; then
    git -c "credential.helper=store --file=$R_GIT_CREDENTIALS" "$@"
  else
    git "$@"
  fi
}

# health_url is the live service's health address. The port is always
# loopback: a deploy never reaches out of this host to decide whether it
# worked.
health_url() {
  printf 'http://127.0.0.1:%s%s' "$R_HEALTH_PORT" "$R_HEALTH_PATH"
}

# version_of reads one string field out of the health JSON.
version_of() {
  curl -sf -m 3 "$1" 2>/dev/null | tr ',' '\n' | grep "\"$R_VERSION_FIELD\"" | head -n 1 | cut -d'"' -f4
}

wait_health() {
  url="$1"; limit="$2"; i=0
  while [ "$i" -lt "$limit" ]; do
    sleep 1
    if curl -sf -m 2 "$url" >/dev/null 2>&1; then
      return 0
    fi
    i=$((i+1))
  done
  return 1
}

# prepare_source owns the checkout: it is a cache under /var/cache, created on
# demand, so nobody has to maintain a source directory by hand. Only a ref
# that is already on the branch may be deployed.
prepare_source() {
  SRC_DIR="$SRC_ROOT/$PROJECT"
  mkdir -p "$SRC_ROOT" || die "cannot create $SRC_ROOT"
  if [ -n "$R_HTTPS_PROXY" ]; then
    export https_proxy="$R_HTTPS_PROXY"
  fi
  if [ ! -d "$SRC_DIR/.git" ]; then
    rm -rf "$SRC_DIR"
    git_q clone -q --branch "$R_SRC_BRANCH" "$R_SRC_URL" "$SRC_DIR" || die "clone failed"
  else
    git_q -C "$SRC_DIR" fetch -q origin "$R_SRC_BRANCH" || die "git fetch failed"
  fi
  if [ "$REF" = "$R_SRC_BRANCH" ]; then
    REF="origin/$R_SRC_BRANCH"
  fi
  if ! git -C "$SRC_DIR" cat-file -e "$REF^{commit}" 2>/dev/null; then
    die "ref $REF does not exist in the origin repo"
  fi
  if [ "$REF" != "origin/$R_SRC_BRANCH" ] && ! git -C "$SRC_DIR" merge-base --is-ancestor "$REF" "origin/$R_SRC_BRANCH"; then
    die "ref $REF is not on $R_SRC_BRANCH; deploy only merged (CI-tested) commits"
  fi
  git -C "$SRC_DIR" checkout -q --detach "$REF" || die "checkout $REF failed"
  SHORT=$(git -C "$SRC_DIR" rev-parse --short HEAD)
}

# build_artifact runs the recipe's BUILD_CMD. The command must write the
# artifact to $OPS_OUT; a build that writes nothing is a failure, not a
# silently empty deploy.
build_artifact() {
  WORK=$(mktemp -d /var/tmp/ops-deploy.XXXXXX) || die "cannot create a work dir"
  OUT="$WORK/artifact"
  export OPS_OUT="$OUT" OPS_REF="$SHORT" OPS_SRC="$SRC_DIR"
  export PATH="$PATH:/usr/local/go/bin"
  echo "building $PROJECT $SHORT ..." >&2
  if ! ( cd "$SRC_DIR/$R_BUILD_DIR" && sh -c "$R_BUILD_CMD" ); then
    rm -rf "$WORK"
    die "build failed"
  fi
  if [ ! -s "$OUT" ]; then
    rm -rf "$WORK"
    die "build produced no artifact at \$OPS_OUT"
  fi
}

# preflight starts the NEW artifact on a spare port with the recipe's
# overrides and requires it to answer its health check. Nothing on the live
# service has been touched when this runs.
preflight() {
  [ -n "$R_PREFLIGHT_PORT" ] || return 0
  mkdir -p "$WORK/preflight" || die "cannot create the preflight dir"
  if [ -n "$R_ENV_FILE" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$R_ENV_FILE" || die "cannot load ENV_FILE"
    set +a
  fi
  # shellcheck disable=SC2086
  setsid env $R_PREFLIGHT_ENV "$OUT" >"$WORK/preflight.log" 2>&1 &
  PFPID=$!
  if ! wait_health "http://127.0.0.1:$R_PREFLIGHT_PORT$R_HEALTH_PATH" 20; then
    kill -TERM -"$PFPID" 2>/dev/null || kill -TERM "$PFPID" 2>/dev/null || true
    tail -n 20 "$WORK/preflight.log" >&2 2>/dev/null || true
    rm -rf "$WORK"
    die "preflight on port $R_PREFLIGHT_PORT failed; nothing was changed"
  fi
  kill -TERM -"$PFPID" 2>/dev/null || kill -TERM "$PFPID" 2>/dev/null || true
  sleep 1
  kill -KILL -"$PFPID" 2>/dev/null || true
  echo "preflight ok on port $R_PREFLIGHT_PORT" >&2
}

# rollback puts the previous file back, restarts, records what happened and
# exits non-zero. It is the only way out of a failed deploy.
rollback() {
  reason="$1"
  cp -p "$BAK" "$R_INSTALL_PATH" 2>/dev/null || true
  systemctl restart "$R_SERVICE" >/dev/null 2>&1 || true
  sleep 2
  printf '{"ts":"%s","rid":"%s","source":"%s","action":"deploy","project":"%s","ref":"%s","rolled_back_from":"%s","old_version":"%s","new_version":"%s","exit":2}\n' \
    "$(date -u +%FT%TZ)" "$RID" "$SOURCE" "$PROJECT" "${SHORT:-unknown}" "${SHORT:-unknown}" "${OLD_VER:-unknown}" "${NEW_VER:-unknown}" >> "$LOG" 2>/dev/null || true
  rm -rf "${WORK:-}" 2>/dev/null || true
  echo "rolled back: $reason" >&2
  exit 2
}

deploy_project() {
  load_recipe
  require_recipe
  OLD_VER=$(version_of "$(health_url)")
  prepare_source
  build_artifact
  preflight
  BAK="$R_INSTALL_PATH.bak-deploy"
  [ -f "$R_INSTALL_PATH" ] || die "INSTALL_PATH does not exist yet: $R_INSTALL_PATH"
  cp -p "$R_INSTALL_PATH" "$BAK" || die "backup failed"
  install -m 700 "$OUT" "$R_INSTALL_PATH.new" || die "install failed"
  mv -f "$R_INSTALL_PATH.new" "$R_INSTALL_PATH" || die "swap failed"
  systemctl restart "$R_SERVICE" || rollback "restart failed"
  wait_health "$(health_url)" 20 || rollback "health check failed"
  NEW_VER=$(version_of "$(health_url)")
  if [ -n "$R_VERSION_FIELD" ] && [ "$NEW_VER" != "$SHORT" ]; then
    rollback "version mismatch: deployed $SHORT but the service reports ${NEW_VER:-nothing}"
  fi
  printf '{"ts":"%s","rid":"%s","source":"%s","action":"deploy","project":"%s","ref":"%s","rolled_back_from":null,"old_version":"%s","new_version":"%s","exit":0}\n' \
    "$(date -u +%FT%TZ)" "$RID" "$SOURCE" "$PROJECT" "$SHORT" "${OLD_VER:-unknown}" "$NEW_VER" >> "$LOG" 2>/dev/null || true
  rm -rf "$WORK"
  echo "deployed $PROJECT: ${OLD_VER:-unknown} -> $NEW_VER"
}

# ---------------------------------------------------------------------------
# actions
# ---------------------------------------------------------------------------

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
    # usage: deploy <project> <ref> <request_id> [source]
    # The whole deployment runs inside this ONE host-side command: fetch,
    # build, preflight on a spare port, backup, atomic swap, restart, health
    # check, version check, automatic rollback. A caller that loses its
    # connection mid-way cannot leave the service half-updated, and a service
    # that deploys itself keeps a way back.
    PROJECT="${1:-}"; REF="${2:-}"; RID="${3:-unknown}"; SOURCE="${4:-unknown}"
    case "$PROJECT" in
      ''|[!a-z]*|*[!a-z0-9-]*) die "bad project name (lowercase letters, digits, hyphens)" ;;
    esac
    [ "${#PROJECT}" -le 30 ] || die "project name too long"
    case "$REF" in
      ''|*[!A-Za-z0-9._-]*) die "bad ref" ;;
    esac
    [ "${#REF}" -le 64 ] || die "ref too long"
    deploy_project
    ;;
  exec)
    # usage: exec <request_id> <source> <timeout_seconds> <base64-command>
    # One command per call. The command arrives base64-encoded as a single
    # positional argument, so `set -- $SSH_ORIGINAL_COMMAND` above cannot
    # split or reinterpret it; it is decoded here and handed to sh as ONE
    # argument — no eval, no string building.
    RID="${1:-unknown}"; SOURCE="${2:-unknown}"; TMO="${3:-120}"; B64="${4:-}"
    case "$TMO" in
      ''|*[!0-9]*) die "timeout must be an integer" ;;
    esac
    [ "$TMO" -ge 1 ] && [ "$TMO" -le 600 ] || die "timeout must be 1-600 seconds"
    [ -n "$B64" ] || die "missing command"
    CMD=$(printf '%s' "$B64" | base64 -d 2>/dev/null) || die "command is not valid base64"
    [ -n "$CMD" ] || die "empty command"
    # `timeout` puts the command in its own process group and kills the whole
    # group when the deadline passes, so nothing is left behind. What the
    # command may actually do is decided by this host's user and sudo rules.
    timeout -k 5 "$TMO" sh -c "$CMD"
    RC=$?
    log "$RC"
    exit "$RC"
    ;;
  *)
    die "unknown action: $ACTION (allowed: exec, logs, test, restart, deploy)"
    ;;
esac
