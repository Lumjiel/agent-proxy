# AGENTS.md — 多 Agent 协作协议

> 本仓库由多个 APP 端的 Agent 经 `ap.lumjiel.top` 代理协作开发。
> 每次改动都必须能追溯到具体 APP。服务端强制的部分不靠自觉——代理按
> token 反查你的身份，并在审计日志、告警和 issue 上自动标注。

## 五步流程（每次改动都走）

1. **对齐**：先用 `POST /proxy` 开一条 issue，写清目标、改动范围、验收标准、明确不做什么。等操作者在 issue 上表态后才开工；未获批阶段只提问、不改代码。
2. **执行**：建分支 `agent/<app>/<issue>-<slug>`（例如 `agent/claude-code-ios/28-push-verdict`），所有改动只落在这个分支。**直接 push 到 main 会被代理 403 拒绝**——这不是平台拒绝，是代理在转发前拦截。
3. **提交 PR**：PR 描述必填——来源 APP 与设备、关联 issue、改动文件清单、本地验证方式、未做与风险。
4. **合并**：CI 通过后由人点合并；CI 未过或理解有偏差时修分支而不是换分支。
5. **溯源**：issue 与 PR 自带 `source:<app>` 标签；commit 的 trailer 由服务端写、CI 逐条校验。事后查 `git log --format='%(trailers)'` 或代理审计日志即可定位到端。

## 来源标注（不再靠自觉：服务端强制 + CI 校验）

**服务端强制的（你不用做、也做不了假）：**

- 你创建的 issue 与 PR，正文第一行由服务端写入 `> source: <app> · device: <device>`（以服务端识别结果为准，你自己写的会被覆盖）；`source:<app>` 标签由服务端添加，伪造的标签会被剥掉。**未登记令牌建 issue / PR 直接 403。**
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
- 该 issue 必须同时带 `source:<app>`（与 trailer 一致）和 `approved` 两个标签；
- 不合规时 job 逐条报出「哪条 commit、哪条规则、怎么修」。

**唯一还要你自己写的场景**：绕过 `/commit`、直接用 git 推分支。这时 trailer 仍按上面的格式自己写，CI 一样校验。

## 分支与 push 规则

| 动作 | 结果 |
|---|---|
| push 到 `main`（或代理配置的其他保护分支） | **403**，错误信息里写明原因；换 feature 分支 + PR |
| push 到 `agent/<app>/...` 等普通分支 | 正常转发 |
| 强推 / 删自己的 feature 分支 | 正常转发（平台侧 branch protection 是另一道闸） |
| ro token push | 403（scope 不足，与分支无关） |

## 对齐阶段的纪律

- issue 是唯一的对齐载体：目标、范围、验收标准、不做什么，都落在 issue 里，别只写在对话里。
- 动代码之前先确认 issue 已获操作者同意；发现范围要变，先改 issue 再改代码。
- PR 描述里的「未做与风险」不能空——说清楚你验证了什么、没验证什么。

## 例外与逃生门

- `PROTECTED_BRANCHES=off` 可整体关闭分支保护（操作者应急用，平时不开）。
- 操作者本人的直连 push（不走代理）不受以上任何约束——这套协议约束的是 Agent。

---
设计全文见仓库 issue #30（协作协议）与 #31（服务器访问方案）。代理端实现：
`sources.go`（来源登记）、`handlers_git.go`（分支保护）、`handlers_proxy.go`（issue 标注）。
