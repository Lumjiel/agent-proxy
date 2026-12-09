#!/usr/bin/env bash
# protocol-gate.sh — the traceability gate for the collaboration protocol
# (issue #37; the approval step was removed in issue #56).
#
#   REPO=owner/repo GITHUB_TOKEN=... ./scripts/protocol-gate.sh <base-sha> <head-sha>
#
# Every commit the PR adds must satisfy two things, or the gate fails with a
# message that says which commit broke which rule:
#
#   1. the message ends with a `Source-App: <app>` trailer, <app> shaped like
#      `claude-code-ios` (lowercase words, single hyphens);
#   2. it carries an `Issue: #<n>` trailer, and that issue is labelled
#      `source:<app>` for the same app;
#   3. that issue carries exactly one layer label (`layer-0` … `layer-6`) and
#      exactly one type label (`type:feature` / `type:fix` / `type:spike` /
#      `type:chore`), so the issue says which layer and which kind of work it
#      is (issue #79).
#
# There is no approval step any more: an agent opens the issue, branches, opens
# the PR and merges it. What the gate protects is traceability — every change
# traces back to an app, an issue, a layer and a kind — plus one operator
# brake: an issue labelled `hold` refuses everything.
#
# Only commits in <base>..<head> are inspected: history is never rewritten or
# backfilled (#30 §6). Merge commits are skipped; their content was already
# checked on the branch that produced them.
#
# Runs locally too: with GITHUB_TOKEN unset it skips the label lookups and
# says so, so the trailer half can be checked before pushing.
set -euo pipefail

base="${1:?usage: protocol-gate.sh <base-sha> <head-sha>}"
head="${2:?usage: protocol-gate.sh <base-sha> <head-sha>}"
repo="${REPO:?REPO must be owner/repo}"
api="${GITHUB_API_URL:-https://api.github.com}"

# appRe mirrors sourceAppRe in sources.go: what may become a source:<app> label.
appRe='^[a-z0-9]+(-[a-z0-9]+)*$'

# issue_labels prints `label:<name>` for every label on one issue. That is all
# the gate needs: attribution comes from the source:<app> label, and the
# operator's brake is the hold label.
issue_labels() { # $1 = issue number
  local n="$1"
  [ -n "${GITHUB_TOKEN:-}" ] || return 0
  python3 - "$api" "$repo" "$n" "${GITHUB_TOKEN}" <<'PY'
import json, sys, urllib.request

api, repo, n, tok = sys.argv[1:5]

req = urllib.request.Request(f"{api}/repos/{repo}/issues/{n}", headers={
    "Authorization": "Bearer " + tok,
    "Accept": "application/vnd.github+json",
})
try:
    with urllib.request.urlopen(req, timeout=20) as r:
        issue = json.load(r)
except Exception:
    sys.exit(1)  # unreadable issue: the caller reports it as missing
for label in issue.get("labels", []):
    print("label:" + label["name"])
PY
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
  if ! facts="$(issue_labels "$n")"; then
    fail "$short" "issue #$n 读不到（不存在，或 API 调用失败）" "确认 Issue: #$n 指向本仓库一条真实 issue"
    continue
  fi
  labels="$(printf '%s\n' "$facts" | sed -n 's/^label://p')"

  if ! printf '%s\n' "$labels" | grep -qx "source:${app}"; then
    fail "$short" "issue #$n 没带 source:${app} 标签（它带的 source 标签：$(printf '%s\n' "$labels" | grep '^source:' | paste -sd, - || true)）" \
      "用本条通话的同一 APP 去重开或改 issue，让服务端按 token 自动打 source:${app}；不要手改标签冒充"
    continue
  fi
  if printf '%s\n' "$labels" | grep -qx 'hold'; then
    fail "$short" "issue #$n 带 hold 标签（操作者刹车）" \
      "这是操作者唯一的合并刹车：等 hold 被摘掉再推；要改方向就先在 issue 里谈清楚"
    continue
  fi

  # The issue must say which layer and which kind of work it is: exactly one
  # layer-N and exactly one type:* (agents_guide.md §6). A label spelled the
  # wrong way (`layer:3`, `type:bug`) counts as missing, and the message lists
  # what the issue actually carries.
  layer_n="$(printf '%s\n' "$labels" | awk '/^layer-[0-6]$/{n++} END{print n+0}')"
  layer_names="$(printf '%s\n' "$labels" | awk '/^layer-[0-6]$/' | paste -sd, -)"
  type_n="$(printf '%s\n' "$labels" | awk '/^type:(feature|fix|spike|chore)$/{n++} END{print n+0}')"
  type_names="$(printf '%s\n' "$labels" | awk '/^type:(feature|fix|spike|chore)$/' | paste -sd, -)"
  all_names="$(printf '%s\n' "$labels" | paste -sd, -)"

  if [ "$layer_n" -eq 0 ]; then
    fail "$short" "issue #$n 没带层标签（layer-0 … layer-6 之一；它现在带的标签：${all_names:-无}）" \
      "给 issue #$n 打一个层标签：layer-0 … layer-6 里挑一个，这条改动属于哪一层"
    continue
  fi
  if [ "$layer_n" -gt 1 ]; then
    fail "$short" "issue #$n 带了 $layer_n 个层标签（$layer_names）" \
      "一条 issue 只属于一层：只留一个 layer-N，其余摘掉；要跨层就拆成两条 issue"
    continue
  fi
  if [ "$type_n" -eq 0 ]; then
    fail "$short" "issue #$n 没带类型标签（type:feature / type:fix / type:spike / type:chore 之一；它现在带的标签：${all_names:-无}）" \
      "给 issue #$n 打一个类型标签：type:feature / type:fix / type:spike / type:chore"
    continue
  fi
  if [ "$type_n" -gt 1 ]; then
    fail "$short" "issue #$n 带了 $type_n 个类型标签（$type_names）" \
      "一条 issue 只做一件事：只留一个 type:*，其余摘掉"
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
