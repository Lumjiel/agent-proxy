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
#   3. that issue is approved. Approval is either the operator's `approved`
#      label, or a comment the server stamped with a source line whose app is
#      NOT the commit's app and whose body carries `verdict: approved` (issue
#      #51: agents approve each other, the operator does not have to be in the
#      loop). A `hold` label or any `verdict: changes-requested` comment
#      refuses the change.
#
# Only commits in <base>..<head> are inspected: history is never rewritten or
# backfilled (#30 §6). Merge commits are skipped; their content was already
# checked on the branch that produced them.
#
# Runs locally too: with GITHUB_TOKEN unset it skips the label and approval
# lookups and says so, so the trailer half can be checked before pushing.
set -euo pipefail

base="${1:?usage: protocol-gate.sh <base-sha> <head-sha>}"
head="${2:?usage: protocol-gate.sh <base-sha> <head-sha>}"
repo="${REPO:?REPO must be owner/repo}"
api="${GITHUB_API_URL:-https://api.github.com}"

# appRe mirrors sourceAppRe in sources.go: what may become a source:<app> label.
appRe='^[a-z0-9]+(-[a-z0-9]+)*$'

# issue_facts prints what the gate needs to know about one issue, one fact per
# line: `label:<name>` for every label, and `comment:<app>|<verdict>` for every
# comment the server stamped. An unstamped comment is not attributable, so it
# is skipped — that is what keeps an unregistered token from approving.
issue_facts() { # $1 = issue number
  local n="$1"
  [ -n "${GITHUB_TOKEN:-}" ] || return 0
  python3 - "$api" "$repo" "$n" "${GITHUB_TOKEN}" <<'PY'
import json, sys, urllib.request

api, repo, n, tok = sys.argv[1:5]


def get(path):
    req = urllib.request.Request(api + path, headers={
        "Authorization": "Bearer " + tok,
        "Accept": "application/vnd.github+json",
    })
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


try:
    issue = get(f"/repos/{repo}/issues/{n}")
except Exception:
    sys.exit(1)  # unreadable issue: the caller reports it as missing
for label in issue.get("labels", []):
    print("label:" + label["name"])
for c in get(f"/repos/{repo}/issues/{n}/comments?per_page=100"):
    lines = [x.strip() for x in (c.get("body") or "").splitlines()]
    if not lines or not lines[0].startswith("> source:"):
        continue
    app = lines[0][len("> source:"):].split("·")[0].strip()
    verdict = ""
    for x in lines:
        if x.lower().startswith("verdict:"):
            verdict = x.split(":", 1)[1].strip().lower()
    print(f"comment:{app}|{verdict}")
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
    printf '· %s %s → %s, %s（未设 GITHUB_TOKEN，跳过标签与批准校验）\n' "$short" "$subject" "$app" "$issue"
    continue
  fi
  if ! facts="$(issue_facts "$n")"; then
    fail "$short" "issue #$n 读不到（不存在，或 API 调用失败）" "确认 Issue: #$n 指向本仓库一条真实 issue"
    continue
  fi
  labels="$(printf '%s\n' "$facts" | sed -n 's/^label://p')"
  comments="$(printf '%s\n' "$facts" | sed -n 's/^comment://p')"

  if ! printf '%s\n' "$labels" | grep -qx "source:${app}"; then
    fail "$short" "issue #$n 没带 source:${app} 标签（它带的 source 标签：$(printf '%s\n' "$labels" | grep '^source:' | paste -sd, - || true)）" \
      "用本条通话的同一 APP 去重开或改 issue，让服务端按 token 自动打 source:${app}；不要手改标签冒充"
    continue
  fi
  if printf '%s\n' "$labels" | grep -qx 'hold'; then
    fail "$short" "issue #$n 带 hold 标签（人工否决）" \
      "这是操作者的刹车：等 hold 被摘掉再推；要改方向就先在 issue 里谈清楚"
    continue
  fi
  blocker="$(printf '%s\n' "$comments" | awk -F'|' '$2=="changes-requested"{print $1; exit}')"
  if [ -n "$blocker" ]; then
    fail "$short" "issue #$n 被 $blocker 要求修改（verdict: changes-requested）" \
      "按评论里写的问题改完，再让对方重发一条 'verdict: approved' 评论"
    continue
  fi
  if printf '%s\n' "$labels" | grep -qx 'approved'; then
    printf '· %s %s → %s, %s（操作者 approved 标签）✓\n' "$short" "$subject" "$app" "$issue"
    continue
  fi
  approver="$(printf '%s\n' "$comments" | awk -F'|' -v a="$app" '$1!=a && $2=="approved"{print $1; exit}')"
  if [ -z "$approver" ]; then
    self="$(printf '%s\n' "$comments" | awk -F'|' -v a="$app" '$1==a && $2=="approved"{print $1; exit}')"
    if [ -n "$self" ]; then
      fail "$short" "issue #$n 只有作者自己（$app）的批准，不能自审自批" \
        "让另一个 APP 在 issue #$n 下评论：'verdict: approved' 加验收依据（服务端会在首行盖上它的 source 行）"
    else
      fail "$short" "issue #$n 未获批（没有 approved 标签，也没有独立 reviewer 的批准评论）" \
        "让另一个 APP 在 issue #$n 下评论 'verdict: approved' 加验收依据；或由操作者打 approved 标签"
    fi
    continue
  fi
  printf '· %s %s → %s, %s（%s 批准）✓\n' "$short" "$subject" "$app" "$issue" "$approver"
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
