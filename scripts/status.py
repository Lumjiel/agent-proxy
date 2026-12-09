#!/usr/bin/env python3
"""status.py — one screen of ground truth for this relay (issue #45, #97).

Why this exists: the truth lives in four places that drift apart — the git
branch, the version a running server reports, the project file that says what
is going on, and the branches nobody opened a PR for. Keeping any of that in a
hand-written page means it is wrong within a day. So this script maintains
nothing: every line is derived from the proxy (`GET /health`, `GET /about`,
`GET /state`) and the platform (via `POST /proxy`), and it writes no file and
changes no state.

    ./scripts/status.py            # human view
    ./scripts/status.py --week     # just the weekly digest (what landed, who wrote it)
    ./scripts/status.py --json     # machine view
    ./scripts/status.py --check    # exit 1 when something drifted

Exit codes: 0 clean, 1 drift found (--check only), 2 the probe itself failed.

Two deliberate judgements, both learned the hard way:

* `archive/*` branches are not orphans. The old generation was archived on
  purpose (#85); flagging it every run trains the reader to ignore the drift
  section, which is the only part that matters.
* The project file is now the place that says "what is going on" (#69). If it
  was last written before the newest commit on main, it is stale by
  construction — that is drift, and it is exactly the drift that made the
  operator say he had lost the thread.

The token is read from PROXY_TOKEN, else ~/.agents/agent-proxy.token. It is
never printed, never echoed in an error, and never written anywhere.
"""

from __future__ import annotations

import json
import os
import re
import signal
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

SERVER = os.environ.get("SERVER", "https://ap.lumjiel.top").rstrip("/")
REPO = os.environ.get("REPO", "Lumjiel/agent-proxy")
OWNER, NAME = REPO.split("/", 1)
ARCHIVE_PREFIX = "archive/"
# The project file is written by the agent right after it merges, so a few
# minutes of skew between the merge commit and the state write is normal.
PROJECT_GRACE_MIN = 20


def token() -> str:
    t = os.environ.get("PROXY_TOKEN", "").strip()
    if t:
        return t
    path = os.path.expanduser("~/.agents/agent-proxy.token")
    try:
        with open(path) as f:
            t = f.read().strip()
    except OSError:
        die("no token: set PROXY_TOKEN or create " + path)
    if not t:
        die("token file is empty: " + path)
    return t


def die(msg: str) -> None:
    print("status: " + msg, file=sys.stderr)
    raise SystemExit(2)


class Proxy:
    def __init__(self, tok: str) -> None:
        self.tok = tok

    def get(self, path: str, params: dict | None = None):
        return self._call("GET", path, params)

    def _call(self, method: str, path: str, params: dict | None = None, body=None):
        payload = json.dumps({
            "platform": "github", "method": method, "path": path,
            "params": params or {}, "body": body,
        }).encode()
        req = urllib.request.Request(
            SERVER + "/proxy", data=payload,
            headers={"Authorization": "Bearer " + self.tok,
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=45) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            # The status code is the useful part; the body may quote upstream
            # text, so it is clipped and never includes our own token.
            detail = e.read(300).decode("utf-8", "replace")
            die(f"{method} {path} -> {e.code} {detail[:160]}")
        except urllib.error.URLError as e:
            die(f"{method} {path} unreachable: {e.reason}")

    def self_get(self, path: str):
        """GET straight off the relay (not through /proxy)."""
        req = urllib.request.Request(SERVER + path,
                                     headers={"Authorization": "Bearer " + self.tok})
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            die(f"GET {path} -> {e.code}")
        except (urllib.error.URLError, ValueError) as e:
            die(f"GET {path} failed: {e}")

    def health(self):
        return self.self_get("/health")


def short(sha: str | None) -> str:
    return (sha or "")[:7]


def ago(iso: str | None) -> str:
    if not iso:
        return "?"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return iso[:16]
    delta = (datetime.now(timezone.utc) - dt).total_seconds()
    if delta < 0:
        return "刚刚"
    if delta < 3600:
        return f"{int(delta // 60)} 分钟前"
    if delta < 86400:
        return f"{int(delta // 3600)} 小时前"
    return f"{int(delta // 86400)} 天前"


def parse_ts(iso: str | None) -> datetime | None:
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None


def collect() -> dict:
    p = Proxy(token())
    out: dict = {}

    h = p.health()
    out["live"] = {
        "version": h.get("version", "?"),
        "apps": h.get("apps"),
        # The old binary reported token counts here; keep reading them when
        # present so the tool works against either generation.
        "tokens": h.get("token_count"),
        "scopes": h.get("token_scopes") or {},
        "ok": h.get("status") == "ok",
    }

    head = p.get(f"/repos/{OWNER}/{NAME}/commits/main")
    out["main"] = {"sha": head.get("sha"),
                   "at": head["commit"]["committer"]["date"],
                   "subject": head["commit"]["message"].splitlines()[0][:70]}

    # How far behind is production? Walk the recent history once and look for
    # the live version in it. A version that is not in the window is reported
    # as unknown rather than guessed.
    live = out["live"]["version"]
    behind = None
    if live and live != "?" and not out["main"]["sha"].startswith(live):
        hist = p.get(f"/repos/{OWNER}/{NAME}/commits", {"sha": "main", "per_page": "30"})
        shas = [c["sha"] for c in hist]
        if any(s.startswith(live) for s in shas):
            behind = next(i for i, s in enumerate(shas) if s.startswith(live))
    out["drift_commits"] = behind  # None = same or unknown

    # The project file: what this repository says about itself right now.
    try:
        about = p.self_get(f"/about?owner={OWNER}&repo={NAME}")
        proj = about.get("project") or {}
        out["project"] = {
            "key": proj.get("key"),
            "rev": proj.get("rev"),
            "updated_at": proj.get("updated_at"),
            "updated_by": (proj.get("updated_by") or {}).get("app")
            if isinstance(proj.get("updated_by"), dict) else proj.get("updated_by"),
            "status": ((proj.get("value") or {}).get("status") or "")[:150],
            "next": (proj.get("value") or {}).get("next"),
            "blockers": (proj.get("value") or {}).get("blockers") or [],
        }
    except SystemExit:
        raise
    out.setdefault("project", {"key": None})

    runs = p.get(f"/repos/{OWNER}/{NAME}/actions/runs", {"per_page": "5"})
    out["runs"] = [{"name": r.get("name"), "event": r.get("event"),
                    "conclusion": r.get("conclusion"), "sha": short(r.get("head_sha")),
                    "at": r.get("created_at")} for r in runs.get("workflow_runs", [])]

    branches = p.get(f"/repos/{OWNER}/{NAME}/branches", {"per_page": "100"})
    names = [b["name"] for b in branches]
    pulls = p.get(f"/repos/{OWNER}/{NAME}/pulls", {"state": "all", "per_page": "100"})
    # Three states, not two. A branch whose PR was closed without merging is
    # the dangerous one: it looks pending to anyone who greps branches, but
    # nobody is going to merge it — as #40/#39 was.
    open_pr = {pr["head"]["ref"] for pr in pulls if pr["state"] == "open"}
    merged = {pr["head"]["ref"] for pr in pulls if pr.get("merged_at")}
    abandoned = sorted({pr["head"]["ref"] for pr in pulls
                        if pr["state"] == "closed" and not pr.get("merged_at")})
    archives = sorted(n for n in names if n.startswith(ARCHIVE_PREFIX))
    out["branches"] = {
        "total": len(names),
        "active": sorted(n for n in names if n in open_pr),
        "abandoned": [n for n in abandoned if n in names],
        "archives": archives,
        "orphans": [n for n in names if n != "main" and n not in open_pr
                    and n not in merged and n not in abandoned
                    and not n.startswith(ARCHIVE_PREFIX)],
    }

    # Claims are atomic now (`POST /claim` writes shared/claims/<issue>), so the
    # old `claim:*` label is kept only as a fallback for older issues.
    claims: dict[int, list[str]] = {}
    try:
        listing = p.self_get("/state?scope=shared&prefix=claims/")
        for row in listing.get("keys") or listing.get("entries") or []:
            key = row.get("key") or ""
            m = re.search(r"claims/(\d+)$", key)
            if not m:
                continue
            app = row.get("updated_by")
            if isinstance(app, dict):
                app = app.get("app")
            claims.setdefault(int(m.group(1)), []).append(app or "?")
    except SystemExit:
        pass  # a claims listing failure must not blind the rest of the page

    issues = p.get(f"/repos/{OWNER}/{NAME}/issues",
                   {"state": "open", "per_page": "50"})
    rows = []
    for i in issues:
        if "pull_request" in i:
            continue
        labels = [l["name"] for l in i.get("labels", [])]
        rows.append({
            "number": i["number"],
            "title": i["title"][:58],
            "claims": claims.get(i["number"], []),
            "hold": "hold" in labels,
            "layer": next((l for l in labels if l.startswith("layer-")), ""),
            "updated": i.get("updated_at"),
        })
    out["issues"] = sorted(rows, key=lambda r: r["number"])
    out["week"] = week(p, pulls)
    return out


def source_app(text: str) -> str:
    """The app the server stamped on a body or comment, or "" when unstamped."""
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("> source:"):
            return line[len("> source:"):].split("·")[0].strip()
        if line:
            break  # the stamp is always the first line
    return ""


def week(p: Proxy, pulls: list) -> dict:
    """What actually landed in the last seven days, and which app wrote it.

    One extra call per merged PR (its commits, for the issue link) — capped at
    ten PRs so a busy week cannot turn a status check into a crawl.
    """
    since = datetime.now(timezone.utc) - timedelta(days=7)
    merged = [pr for pr in pulls
              if pr.get("merged_at")
              and datetime.fromisoformat(pr["merged_at"].replace("Z", "+00:00")) >= since]
    rows = []
    for pr in merged[:10]:
        author = source_app(pr.get("body") or "")
        issue = ""
        try:
            for c in p.get(f"/repos/{OWNER}/{NAME}/pulls/{pr['number']}/commits",
                           {"per_page": "100"}):
                m = re.search(r"^Issue: #(\d+)", c["commit"]["message"], re.M)
                if m:
                    issue = m.group(1)
                    break
        except SystemExit:
            issue = ""
        rows.append({"number": pr["number"], "title": pr["title"][:48],
                     "author": author or "?", "issue": issue})
    reverts = 0
    try:
        commits = p.get(f"/repos/{OWNER}/{NAME}/commits",
                        {"sha": "main", "per_page": "100",
                         "since": since.isoformat().replace("+00:00", "Z")})
        reverts = sum(1 for c in commits
                      if c["commit"]["message"].startswith("Revert "))
    except SystemExit:
        reverts = -1  # unknown, not zero
    return {"merged": rows, "merged_total": len(merged), "reverts": reverts}


def stale(iso: str | None, days: int) -> bool:
    dt = parse_ts(iso)
    if not dt:
        return False
    return (datetime.now(timezone.utc) - dt).total_seconds() > days * 86400


def project_lag(d: dict) -> int | None:
    """Minutes the project file is behind the newest commit on main, or None."""
    proj, main = d.get("project") or {}, d["main"]
    wrote, committed = parse_ts(proj.get("updated_at")), parse_ts(main.get("at"))
    if not wrote or not committed:
        return None
    lag = (committed - wrote).total_seconds() / 60
    return int(lag) if lag > PROJECT_GRACE_MIN else 0


def drift(d: dict) -> list[str]:
    bad = []
    if d["drift_commits"]:
        bad.append(f"线上落后 main {d['drift_commits']} 个提交")
    elif d["drift_commits"] is None and d["live"]["version"] not in ("?", "") \
            and not d["main"]["sha"].startswith(d["live"]["version"]):
        bad.append("线上版本不在 main 最近 30 个提交里（可能是别的分支构建的）")
    # A red pull_request run is the gate doing its job, not drift; only a red
    # run on a push to a protected branch means the default branch is broken.
    for r in d["runs"]:
        if r["conclusion"] == "failure" and r["event"] == "push":
            bad.append(f"main 上的 CI 红过：{r['name']} @ {r['sha']}（{ago(r['at'])}）")
    for a in d["branches"]["abandoned"]:
        bad.append(f"残留分支（PR 已关未合，分支还在）：{a}")
    for o in d["branches"]["orphans"]:
        bad.append(f"孤儿分支（从未开 PR）：{o}")
    lag = project_lag(d)
    if lag:
        bad.append(f"项目文件比 main 最新提交旧 {lag} 分钟——合并完没更新「现在是什么」")
    for i in d["issues"]:
        if len(i["claims"]) > 1:
            bad.append(f"#{i['number']} 被多方同时认领：{', '.join(i['claims'])}")
    return bad


def render(d: dict) -> None:
    live = d["live"]
    if live.get("apps") is not None:
        scale = f"app {live['apps']} 个"
    elif live.get("tokens") is not None:
        scopes = ", ".join(f"{k} {v}" for k, v in sorted(live["scopes"].items()))
        scale = f"token {live['tokens']}（{scopes}）"
    else:
        scale = ""
    print(f"线上     {live['version']}  {'' if live['ok'] else '(health 异常)'}  {scale}".rstrip())
    m = d["main"]
    same = m["sha"].startswith(live["version"])
    gap = "" if same else (f"  ← 线上落后 {d['drift_commits']} 个提交"
                           if d["drift_commits"] else "  ← 与线上不一致")
    print(f"main     {short(m['sha'])} {m['subject']}{gap}")

    runs = d["runs"]
    if runs:
        def mark(r):
            icon = {"success": "绿", "failure": "红"}.get(r["conclusion"], r["conclusion"])
            return f"{r['event']}@{r['sha']}={icon}"
        print(f"CI       最近 {len(runs)} 次：" + "  ".join(mark(r) for r in runs[:5]))
        blocked = sum(1 for r in runs if r["conclusion"] == "failure" and r["event"] == "pull_request")
        if blocked:
            print(f"         其中 PR 门禁拦截 {blocked} 次")
    else:
        print("CI       没有运行记录")

    proj = d.get("project") or {}
    if proj.get("key"):
        lag = project_lag(d)
        tail = f"  ← 比 main 旧 {lag} 分钟" if lag else ""
        print(f"项目文件 rev {proj.get('rev')} · {proj.get('updated_by') or '?'} "
              f"{ago(proj.get('updated_at'))}{tail}")
        if proj.get("status"):
            print(f"           {proj['status']}")
        nxt = proj.get("next")
        if isinstance(nxt, list) and nxt:
            print("           下一步：" + "；".join(str(x)[:40] for x in nxt[:3]))
        if proj.get("blockers"):
            print("           阻塞：" + "；".join(str(x)[:40] for x in proj["blockers"][:3]))

    b = d["branches"]
    extra = []
    if b["active"]:
        extra.append(f"活跃 {len(b['active'])}")
    if b["abandoned"]:
        extra.append(f"残留 {len(b['abandoned'])}")
    if b["orphans"]:
        extra.append(f"孤儿 {len(b['orphans'])}")
    if b["archives"]:
        extra.append(f"归档 {len(b['archives'])}（有意）")
    print(f"分支     {b['total']} 个" + ("（" + "，".join(extra) + "）" if extra else "，干净"))
    for a in b["abandoned"][:5]:
        print(f"           · {a}（PR 已关未合，分支还在——要么合要么删）")
    for o in b["orphans"][:5]:
        print(f"           · {o}（从未开 PR）")

    print(f"issue    {len(d['issues'])} 个 open")
    for i in d["issues"]:
        who = ", ".join(i["claims"]) if i["claims"] else "无人认领"
        flag = "hold · " if i["hold"] else ""
        layer = f"{i['layer']} · " if i.get("layer") else ""
        print(f"           #{i['number']:<3} {i['title']}  [{flag}{layer}{who}]")

    bad = drift(d)
    if bad:
        print("漂移     " + str(len(bad)) + " 处")
        for x in bad:
            print("           ! " + x)
    else:
        print("漂移     无")


def render_week(d: dict) -> None:
    """The digest the operator actually reads: what landed, and who wrote it."""
    w = d["week"]
    reverts = "未知" if w["reverts"] < 0 else str(w["reverts"])
    print(f"本周     合并 {w['merged_total']} 个 PR，revert {reverts} 次")
    for r in w["merged"]:
        print(f"           #{r['number']:<3} {r['title']}  [写 {r['author']}]")
    if w["merged_total"] > len(w["merged"]):
        print(f"           （另有 {w['merged_total'] - len(w['merged'])} 个未列出）")


def main(argv: list[str]) -> int:
    d = collect()
    if "--json" in argv:
        print(json.dumps(d, ensure_ascii=False, indent=2))
    elif "--week" in argv:
        render_week(d)
    else:
        render(d)
        render_week(d)
    if "--check" in argv:
        return 1 if drift(d) else 0
    return 0


if __name__ == "__main__":
    # Piping into head/grep is the normal way to use this: without SIG_DFL the
    # interpreter turns the reader's early exit into a BrokenPipeError traceback
    # that looks like the tool is broken.
    try:
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    except (AttributeError, ValueError):  # not POSIX, or not the main thread
        pass
    raise SystemExit(main(sys.argv[1:]))
