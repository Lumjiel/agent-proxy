# AGENTS.md — agent-proxy 项目补充

> **通用规矩不在这里。** 铁律、一次改动的流程、分支与 issue 规范、门禁、操作者的刹车，
> 全部由代理服务器下发：**`GET <服务器地址>/agents.md`**。
> 任何项目接进这个代理都是同一份，改一处全员生效——所以不要在仓库里再抄一遍。
>
> 这份文件只写**这个项目特有**的事。两份冲突时以本文件为准。

## 一、这个项目是什么

- **线上跑的是 `next/`**（`go build ./next`）。仓库根目录的 `.go` 文件是上一代代码，只作回滚参照：**不要改它们**。
- 项目按七层演进（0 身份 → 1 代码空间 → 2 服务器空间 → 3 协作体验 → 4 记忆与知识 → 5 任务编排 → 6 观测自愈）。**现在到哪了看 `README.md` 开头的层状态表**，那是唯一的进度视图。
- **路线图 issue 是 #69**：「接下来做什么」只写在那里。

## 二、改完必须跑（在仓库根目录）

```bash
gofmt -l . next/               # 必须没有输出
go vet ./...                   # 必须干净
go test -count=1 -race ./...   # 必须全绿
```

云端检查跑的就是这三条。不要只跑你改的那几个文件就当验证过了。

## 三、不能碰

- `.github/workflows/**`——代理令牌没有改 CI 的权限。
- 根目录的上一代代码。
- 已推送的提交历史（不 force push）。

## 四、规则去哪查

| 你想知道 | 去哪查 |
|---|---|
| 通用规矩：铁律、流程、分支、issue、门禁、刹车 | `GET <服务器地址>/agents.md` |
| 接口怎么调、我是哪个 app、开工先读什么 | `GET <服务器地址>/about`（权威，永远最新） |
| 项目分几层、现在到哪了 | `README.md` 的层状态表、`docs/layered-architecture.md` |
| 接下来做什么 | 云端 issue **#69** |
| 协作怎么用（键值、认领、客观事件） | `docs/layer3-collab.md` |
| 记忆怎么用（检索、只追加、过期） | `docs/layer4-memory.md` |
| 服务器运维接口 | `docs/layer2-ops.md` |
| 门禁脚本细节 | `docs/ci/protocol-gate.md` |
| 改 `next/` 里的代码 | `next/AGENTS.md` |

## 五、这个项目特有的几条

- 提交信息末尾的 `Source-App:` 用 `GET /about` 里 `you.app` 的值（写旧名字会让门禁变红）。
- 调代理用 `scripts/ap`（`get` / `call` / `proxy`），**不要为一次调用现写脚本**；`scripts/ap --help` 自解释。
- 收尾用 `scripts/ship <pr 号>`：等检查全绿 → 合并 → 删分支 → 同步 main → 部署 → 等 `/health` 版本对上；`scripts/ship --help` 自解释。
- **新增端点必须同时更新 `/about` 的 `endpoints` 列表**（`next/handlers_about.go`）——那是 Agent 认识这个服务的唯一入口，漏了就等于没上线。
- 事件是尽力而为：写不进事件日志，绝不能让被描述的那次调用失败。
- 审计日志只记 scope、key、长度、指纹，**永不记值**。
