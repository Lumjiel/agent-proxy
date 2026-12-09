# 协议门禁的 CI 落地（issue #37 §3）

`scripts/protocol-gate.sh` 已经进仓库并在本地可用；**这个 job 还没写进 `.github/workflows/ci.yml`**，
原因不是设计问题，是权限：代理用的 GitHub 令牌没有 `workflow` scope，GitHub 直接拒绝任何
包含 `.github/workflows/**` 的 push——

```text
refusing to allow a Personal Access Token to create or update workflow
`.github/workflows/ci.yml` without `workflow` scope
```

所以这一步交给人做，二选一。

## 方案 A：给令牌补 workflow scope（推荐，之后可自动化）

1. GitHub → Settings → Developer settings → Fine-grained tokens（或 Classic）→ 找到代理用的那个；
2. 勾上 **Workflow** 权限（classic 令牌是 `workflow` scope），保存；
3. 让 agent 把下面这段追加进 `.github/workflows/ci.yml` 的 `jobs:` 下，push 后即刻生效。

## 方案 B：网页里粘一次（不用改令牌）

GitHub 打开 `.github/workflows/ci.yml` → 编辑 → 在 `jobs:` 末尾粘贴 `protocol-gate` 段 → commit 到 main。

## 要粘的 job

```yaml
  protocol-gate:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      issues: read
      pull-requests: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0 # base..head needs the merge base
      - name: trailer / source / approval gate
        env:
          REPO: ${{ github.repository }}
          GITHUB_TOKEN: ${{ github.token }}
        run: |
          chmod +x scripts/protocol-gate.sh
          ./scripts/protocol-gate.sh \
            "${{ github.event.pull_request.base.sha }}" \
            "${{ github.event.pull_request.head.sha }}"
```

粘完后它在 PR 上自动跑，检查 PR 新增的每条 commit：

1. 末尾有 `Source-App: <app>`（`^[a-z0-9]+(-[a-z0-9]+)*$`）；
2. 有 `Issue: #<n>`，且该 issue 带 `source:<app>`——与 trailer 的 app 一致；
3. 该 issue **恰好一个**层标签（`layer-0` … `layer-6`）；
4. 该 issue **恰好一个**类型标签（`type:feature` / `type:fix` / `type:spike` / `type:chore`）；
5. 该 issue 不带 `hold`（操作者刹车）。

不检查批准（issue #56）：没有 `approved` 标签要求，也没有 `verdict:` 评论规则。

任何一条不满足，job 变红并逐条指出「哪条 commit、破了哪条规则、怎么修」，所以 PR 合不了。

第 3、4 条是 issue #79 加的：手册第六节早就要求「一条 issue 一个层 + 一个类型」，但门禁此前不看，
所以没打标签的 issue 也能合。标签名写错（`layer:3`、`type:bug`）算缺标签，报错里会列出 issue 实际带的标签。

## 本地测门禁本身（不用平台令牌）

```bash
./scripts/protocol-gate-test.sh
```

它在临时目录里造一个 git 仓库和一个假 GitHub API（`GITHUB_API_URL` 指过去），覆盖上面 1–5 条的
通过与失败情形：缺层、两个层、缺类型、两个类型、标签名写错、`hold`、source 不一致、全齐通过。

## 本地先跑一遍

```bash
REPO=Lumjiel/agent-proxy GITHUB_TOKEN=<your-token> \
  ./scripts/protocol-gate.sh <base-sha> <head-sha>
```

不设 `GITHUB_TOKEN` 时只校验 trailer，跳过标签查询——推之前就能自查，不用等 CI。

## 还需要人勾的一步

job 只是「会红」，要让它真能拦住合并，还得在仓库设置里把 `protocol-gate` 加成
**required status check**：Settings → Branches → main 的规则 → Require status checks →
勾 `protocol-gate`。这属于部署动作（改仓库设置），按 #37 §4 的约定不在代码里做。
