#!/usr/bin/env bash
# protocol-gate.sh — the merge gate for the collaboration protocol (issue #37).
#
#   REPO=owner/repo GITHUB_TOKEN=... ./scripts/protocol-gate.sh <base-sha> <head-sha>
#
# Every commit the PR adds must satisfy three things, or the gate fails with a
# message that says which commit broke which rule:
#
#   1. the message ends with a `Source-App: <app>` trailer, <app> shaped like
#      `claude-code-ios` (lowercase words, single hyphens);
#   2. it carries an `Issue: #<n>` trailer, and that issue is labelled
#      `source:<app>` for the same app;
#   3. that issue is also labelled `approved` — alignment happens before code.
#
# Only commits in <base>..<head> are inspected: history is never rewritten or
# backfilled (#30 §6). Merge commits are skipped; their content was already
# checked on the branch that produced them.
#
# Runs locally too: with GITHUB_TOKEN unset it skips the label lookups and says
# so, so the trailer half can be checked before pushing.
set -euo pipefail

base="${1:?usage: protocol-gate.sh <base-sha> <head-sha>}"
head="${2:?usage: protocol-gate.sh <base-sha> <head-sha>}"
repo="${REPO:?REPO must be owner/repo}"
api="${GITHUB_API_URL:-https://api.github.com}"

# appRe mirrors sourceAppRe in sources.go: what may become a source:<app> label.
appRe='^[a-z0-9]+(-[a-z0-9]+)*$'

labels_of() { # $1 = issue number → prints one label per line
  local n="$1"
  if [ -z "${GITHUB_TOKEN:-}" ]; then
    return 0
  fi
  curl -sS --max-time 20 -H "Authorization: Bearer ${GITHUB_TOKEN}" \
    -H "Accept: application/vnd.github+json" \
    "${api}/repos/${repo}/issues/${n}" \
    | tr ',' '\n' | sed -n 's/.*"name": *"\([^"]*\)".*/\1/p'
}

failures=0
fail() { # $1 = short sha, $2 = what is wrong, $3 = how to fix it
  printf '::error title=protocol gate::%s — %s\n' "$1" "$2"
  printf '  修法：%s\n' "$3"
  failures=$((failures + 1))
}

count=0
while IFS= read -r sha; do
  [ -n "$sha" ] || continue
  count=$((count + 1))
  short="$(git rev-parse --short "$sha")"
  subject="$(git log -1 --format=%s "$sha")"
  trailers="$(git log -1 --format=%B "$sha" | git interpret-trailers --parse)"

  app="$(printf '%s\n' "$trailers" | sed -n 's/^Source-App: *//p' | tail -1)"
  issue="$(printf '%s\n' "$trailers" | sed -n 's/^Issue: *//p' | tail -1)"

  if [ -z "$app" ]; then
    fail "$short" "$subject：缺少 Source-App trailer" \
      "在提交信息末尾空一行写 'Source-App: <app>'（app 形如 claude-code-ios）；经 /commit 写入时服务端会自动补"
    continue
  fi
  if ! printf '%s' "$app" | grep -Eq "$appRe"; then
    fail "$short" "Source-App: '$app' 不合规（要求小写单词、单连字符）" \
      "改成 'Source-App: <app>'，app 取值见 /about 里登记的 source 列表"
    continue
  fi
  if [ -z "$issue" ]; then
    fail "$short" "$subject：缺少 Issue: #<n> trailer" \
      "在 trailer 区写 'Issue: #<n>' 指向对齐用的那条 issue；/commit 请求体里的 issue 字段会被服务端写成这个 trailer"
    continue
  fi
  n="${issue#\#}"
  if ! printf '%s' "$n" | grep -Eq '^[0-9]+$'; then
    fail "$short" "Issue: '$issue' 不是 '#<n>'" "写成 'Issue: #37' 这种形式"
    continue
  fi

  if [ -z "${GITHUB_TOKEN:-}" ]; then
    printf '· %s %s → %s, %s（未设 GITHUB_TOKEN，跳过标签校验）\n' "$short" "$subject" "$app" "$issue"
    continue
  fi
  labels="$(labels_of "$n")"
  if [ -z "$labels" ]; then
    fail "$short" "issue #$n 读不到或不存在" "确认 Issue: #$n 指向本仓库一条真实 issue"
    continue
  fi
  if ! printf '%s\n' "$labels" | grep -qx "source:${app}"; then
    fail "$short" "issue #$n 没带 source:${app} 标签（它带的 source 标签：$(printf '%s\n' "$labels" | grep '^source:' | paste -sd, - || true)）" \
      "用本条通话的同一 APP 去重开或改 issue，让服务端按 token 自动打 source:${app}；不要手改标签冒充"
    continue
  fi
  if ! printf '%s\n' "$labels" | grep -qx 'approved'; then
    fail "$short" "issue #$n 未获批（缺 approved 标签）" \
      "等操作者在 issue 上打 approved 再推；未获批阶段只提问、不改代码"
    continue
  fi
  printf '· %s %s → %s, %s ✓\n' "$short" "$subject" "$app" "$issue"
done < <(git rev-list --no-merges "${base}..${head}")

if [ "$count" -eq 0 ]; then
  echo "protocol gate: 本 PR 没有新增 commit（可能只有合并提交），通过"
  exit 0
fi
if [ "$failures" -gt 0 ]; then
  printf 'protocol gate: %d 条 commit 里有 %d 处不合规，见上方 ::error:: 行\n' "$count" "$failures"
  exit 1
fi
printf 'protocol gate: %d 条 commit 全部合规\n' "$count"
