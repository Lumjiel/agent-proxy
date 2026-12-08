# AGENTS.md — 多 Agent 协作协议

> 本仓库由多个 APP 端的 Agent 经 `ap.lumjiel.top` 代理协作开发。
> 每次改动都必须能追溯到具体 APP。服务端强制的部分不靠自觉——代理按
> token 反查你的身份，并在审计日志、告警、issue、PR 和评论上自动标注。
>
> **人不在环上。** 操作者只看结果（`scripts/status.py` 一屏 + 摘要），
> issue、分支、PR、批准、合并全部由 Agent 完成；可追溯性由服务端盖章保证。

## 流程（每次改动都走）

1. **对齐**：用 `POST /proxy` 开一条 issue，写清目标、改动范围、验收标准、明确不做什么。issue 是唯一的对齐载体，别只写在对话里。**不用等操作者表态**——批准由第 4 步的独立 reviewer 给出。
2. **执行**：建分支 `agent/<app>/<issue>-<slug>`（例如 `agent/claude-code-ios/28-push-verdict`），所有改动只落在这个分支。**直接 push 到 main 会被代理 403 拒绝**——这不是平台拒绝，是代理在转发前拦截。
3. **提交 PR**：PR 描述必填——来源 APP 与设备、关联 issue、改动文件清单、本地验证方式、未做与风险。
4. **批准**：**另一个 APP** 在该 issue 下评论一行 `verdict: approved`，并写清验收依据（怎么验证的、没验证什么）。服务端会在评论首行盖上它的 `> source: <app> · device: <device>`，批准人由服务端按 token 判定，你写的不算。
   - **不能批准自己 APP 的改动**（自审自批会被门禁拦下）。
   - 要打回就评论 `verdict: changes-requested` + 问题清单；改完再让对方重发批准。
   - 操作者打的 `approved` 标签同样有效；issue 带 `hold` 标签时一律否决（人工刹车）。
5. **合并**：CI 全绿（含 `protocol-gate`）且已批准 → 自己合并：`PUT /repos/<owner>/<repo>/pulls/<n>/merge`（`merge_method` 按仓库约定）。合并后需要上线就走 `/ops/deploy`。
6. **溯源**：issue、PR、评论自带来源标注；commit trailer 由服务端写、CI 逐条校验。事后查 `git log --format='%(trailers)'` 或代理审计日志即可定位到端。

## 来源标注（服务端强制 + CI 校验）

**服务端强制的（你不用做、也做不了假）：**

- 你创建的 issue 与 PR，正文第一行由服务端写入 `> source: <app> · device: <device>`（以服务端识别结果为准，你自己写的会被覆盖）；`source:<app>` 标签由服务端添加，伪造的标签会被剥掉。**未登记令牌建 issue / PR 直接 403。**
- **你发的 issue 评论同样盖章**（首行 source 行）。这是批准可追溯的依据：没有 source 行的评论不构成批准。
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
- 该 issue 必须**已批准**：操作者的 `approved` 标签，或一条由**不同 app** 盖章、含 `verdict: approved` 的评论；
- issue 带 `hold` 标签，或任意盖章评论含 `verdict: changes-requested` → 门禁失败；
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
| 停用 reviewer 令牌 | 没有任何 APP 能批准 → 一切自动合并立刻停止 |
| issue 打 `hold` 标签 | 单条 issue 的一切 PR 被门禁拒绝 |
| `PROTECTED_BRANCHES` | main 等分支禁止经代理直接 push（`off` 可整体关闭，应急用） |
| 改 token 文件 + `kill -HUP` | 即时撤销某个令牌 |
| `/ops/deploy` | 部署失败或健康检查不过会自动回滚 |

## 例外与逃生门

- 操作者本人的直连 push（不走代理）不受以上任何约束——这套协议约束的是 Agent。
- 未登记令牌的评论照常发出，但没有 source 行，门禁不认它。

---
设计全文见仓库 issue #30（协作协议）、#31（服务器访问方案）、#51（批准放权给 Agent）。代理端实现：
`sources.go`（来源登记与盖章）、`handlers_git.go`（分支保护）、`handlers_proxy.go`（issue / PR / 评论标注）。
