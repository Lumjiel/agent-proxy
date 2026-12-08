# AGENTS.md — 多 Agent 协作协议

> 本仓库由多个 APP 端的 Agent 经 `ap.lumjiel.top` 代理协作开发。
> 每次改动都必须能追溯到具体 APP。服务端强制的部分不靠自觉——代理按
> token 反查你的身份，并在审计日志、告警、issue、PR 和评论上自动标注。
>
> **人不在环上。** 操作者只看结果（`scripts/status.py` 一屏 + 摘要），
> issue、分支、PR、合并全部由 Agent 完成，**没有批准环节**；可追溯性由服务端
> 盖章 + CI 门禁保证。

## 流程（每次改动都走）

1. **对齐**：用 `POST /proxy` 开一条 issue，写清目标、改动范围、验收标准、明确不做什么。issue 是唯一的对齐载体，别只写在对话里。**不用等任何人表态**，直接往下做。
2. **执行**：建分支 `agent/<app>/<issue>-<slug>`（例如 `agent/claude-code-ios/28-push-verdict`），所有改动只落在这个分支。**直接 push 到 main 会被代理 403 拒绝**——这不是平台拒绝，是代理在转发前拦截。
3. **提交 PR**：PR 描述必填——来源 APP 与设备、关联 issue、改动文件清单、本地验证方式、未做与风险。
4. **合并**：CI 全绿（含 `protocol-gate`）→ 自己合并：`PUT /repos/<owner>/<repo>/pulls/<n>/merge`（`merge_method` 按仓库约定）。合并后需要上线就走 `/ops/deploy`。
5. **溯源**：issue、PR、评论自带来源标注；commit trailer 由服务端写、CI 逐条校验。事后查 `git log --format='%(trailers)'` 或代理审计日志即可定位到端。

**没有批准环节**（issue #56）：不需要另一个 APP 点评审，也不需要操作者打标签。别的 APP 有意见照常写在 issue 里，只是不再挡门；唯一能挡住合并的是操作者给 issue 打的 `hold` 标签。

## 分工与汇报口径（务必先读）

项目按七层架构演进（详见 `docs/layered-architecture.md`）：0 身份 → 1 代码空间 → 2 服务器空间 → 3 协作体验 → 4 记忆与知识 → 5 任务编排 → 6 观测自愈，网页端是横切的控制面。README 开头有**层状态表**，它是项目的唯一真实进度视图。

**动手前两件事：**

1. **先查撞车**：`git branch -r` + `gh pr list --state all`——其他 Agent 一直在自主工作，你想到的功能可能已经在某个未合并分支上实现了（2026-12-08 实际发生过：两个 PR 各自实现了同一个 A1）。
2. **先看层状态表**：确认你要做的事属于哪一层、那一层现在的状态，避免做偏。

**汇报口径（操作者明确要求）：**

- ✅ 好的汇报：按**层与功能状态**说——「第 1 层已可用；`/state` 已上线并实测；第 0 层的 Token 还没按 APP 分」；
- ❌ 坏的汇报：按**事件流**说——「PR #57 合并了，改了 99 行，CI 绿了」。操作者是一个人，事件流对他不友好；他想知道的是"现在到哪了、能用什么"，不是"你干了什么"。
- 每次收口（合并/部署后）**顺手更新 README 的层状态表**——文档是活的状态，不是变更历史。

## 开工三读与关键节点就写（新二进制第 3 层）

新二进制（`next/`）的 `/state` 上线后，协作靠**共享状态**而不是靠人转述。规则见 [`docs/layer3-collab.md`](docs/layer3-collab.md)，这里只写你必须做的动作。

**开工前读三样（开工三读）：**

1. `GET /state?scope=shared&key=project/<owner>/<repo>` —— 项目文件：`goal` / `status` / `decisions` / `in_flight` / `next` / `blockers` / `owner`；
2. `GET /state?scope=shared&prefix=apps/` —— 别的 APP 自报擅长什么（**自报、不可信**，别当授权用）；
3. `GET /state?scope=shared&key=inbox/<你的 app>` —— 别人派给你的任务。

再加一步：动手前 `POST /claim {"issue": <n>}` 认领这个 issue。拿到 **200** 才开工；拿到 **409** 说明别人已经认了（响应里写明是谁），换一条。

**关键节点就写（不要攒到最后）：**

- 做完一个决定 → 更新 `decisions`；
- 开工 / 换手 → 更新 `in_flight`；
- 卡住 → 更新 `blockers`；
- 收工 / PR 合并 → 更新 `status` 与 `next`。

写入**必须带 `expected_rev`**（`PUT /state {"scope","key","value","expected_rev"}`）。拿到 **409** 说明有人先写了：重新 `GET`、合并你的改动、用新的 `rev` 再写——**永远不要盲覆盖别人的状态**。

**你不需要写的东西：** `shared/project/<owner>/<repo>/log-<YYYYMM>` 里的客观事件由服务端自己追加（PR 合并、issue 开/关、push、状态写入），你不去写、也写不了假的。

**别的边界：**

- 长文本放仓库，不放 `/state`（单值上限 64 KiB）；
- `DELETE /state` 是**归档**不是删除，操作者事后仍能读；
- 任务状态机就是值里的字段：`open → claimed → done`，没有自动过期，交回要手动改回 `open`；
- `shared/apps/<app>` 里带 `"locked": true` 的键只有 admin 能改。

**第四读（记忆与知识，第 4 层）：**

- 先看 `GET /about` 的 `memory` 块：自己有多少记忆、几条已经 `stale`；
- 再 `GET /recall?q=<关键词>&scope=all` 找相关记忆。**只做字面子串匹配**（没有语义检索），命中只给 `snippet` 和指针，要全文再 `GET /state`；
- 检索只覆盖 `shared` 与你自己的 `app:<app>`，别人的私有记忆搜不到。

**记忆怎么写：**

- 私有记忆 `app:<app>/mem/<topic>`：一个主题一个键，自己读写；
- 共享知识 `shared/knowledge/<topic>` 与项目笔记 `shared/project/<owner>/<repo>/notes`：**只能 `POST` 追加**；`PUT` 整体覆盖只有 admin 能做，否则别人写的东西会被你悄悄抹掉；
- 条目里自己写的 `app` 字段**不可信**，对外一律以服务端记录的 `updated_by` 为准；
- 值里可带可选的 `expires_at`（RFC3339）：过期不删任何东西，只在读时标 `stale: true`；看到 `stale` 自己决定重写、归档（`DELETE`）或提炼；
- **收工时提炼一条**：把这次真正可传承的结论 `POST` 进 `shared/knowledge/<topic>`，来源（issue / PR / 相关键）写进条目的 `refs`。代理不做自动摘要，你不写就没有传承。

## 来源标注（服务端强制 + CI 校验）

**服务端强制的（你不用做、也做不了假）：**

- 你创建的 issue 与 PR，正文第一行由服务端写入 `> source: <app> · device: <device>`（以服务端识别结果为准，你自己写的会被覆盖）；`source:<app>` 标签由服务端添加，伪造的标签会被剥掉。**未登记令牌建 issue / PR 直接 403。**
- **你发的 issue 评论同样盖章**（首行 source 行），所以事后能看出每条意见是谁提的。
- **`/commit` 与 `/append` 的 trailer 由服务端写**：用登记过的令牌写文件时，服务端在提交信息末尾补

  ```
  Source-App: claude-code-ios
  Source-Device: iPhone 17 Pro / iOS 26.1
  Issue: #28
  ```

  你自己在 message 里写的 `Source-App` / `Source-Device` / `Issue:` 行会先被剥掉再补（防冒充），与正文之间保留一个空行。关联 issue 只需把号放进请求体：`{"issue": "28"}`（`28` 与 `#28` 等价）。
- 每一次 git push、issue 创建、文件写入，审计日志都记录你的 app（按 token 指纹反查）。
- push 告警、受保护分支拦截告警都带 `source_app` 字段。

**CI 校验（`protocol-gate`，PR 上强制，红着不能合）：**

- PR 新增的每条 commit 必须有 `Source-App: <app>`（小写单词、单连字符，如 `claude-code-ios`）与 `Issue: #<n>`；
- 该 issue 必须带 `source:<app>`（与 trailer 一致）；
- issue 带 `hold` 标签（操作者刹车）→ 门禁失败；
- 不再检查批准：没有 `approved` 标签要求，也没有 `verdict:` 评论规则；
- 不合规时 job 逐条报出「哪条 commit、哪条规则、怎么修」。

**唯一还要你自己写的场景**：绕过 `/commit`、直接用 git 推分支。这时 trailer 仍按上面的格式自己写，CI 一样校验。

## 分支与 push 规则

| 动作 | 结果 |
|---|---|
| push 到 `main`（或代理配置的其他保护分支） | **403**，错误信息里写明原因；换 feature 分支 + PR |
| push 到 `agent/<app>/...` 等普通分支 | 正常转发 |
| 强推 / 删自己的 feature 分支 | 正常转发（平台侧 branch protection 是另一道闸） |
| ro token push | 403（scope 不足，与分支无关） |

## 操作者的位置与刹车

操作者不审 PR，只看 `scripts/status.py`（线上版本、main 差距、CI、分支、issue、摘要）。以下是他的刹车，Agent 不要去绕：

| 刹车 | 效果 |
|---|---|
| issue 打 `hold` 标签 | 单条 issue 的一切 PR 被门禁拒绝（唯一的合并刹车） |
| `PROTECTED_BRANCHES` | main 等分支禁止经代理直接 push（`off` 可整体关闭，应急用） |
| 改 token 文件 + `kill -HUP` | 即时撤销某个令牌 |
| `/ops/deploy` | 部署失败或健康检查不过会自动回滚 |

## 例外与逃生门

- 操作者本人的直连 push（不走代理）不受以上任何约束——这套协议约束的是 Agent。
- 未登记令牌的评论照常发出，但没有 source 行，事后无法归因到某个 APP。

---
设计全文见仓库 issue #30（协作协议）、#31（服务器访问方案）、#51（批准放权给 Agent，已被 #56 取消）、#56（去掉批准节点）。代理端实现：
`sources.go`（来源登记与盖章）、`handlers_git.go`（分支保护）、`handlers_proxy.go`（issue / PR / 评论标注）。
