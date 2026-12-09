# AGENTS.md — agent-proxy 项目补充

> **通用规矩不在这里。** 铁律、一次改动的流程、分支与 issue 规范、门禁、操作者的刹车，
> 全部由代理服务器下发：**`GET <服务器地址>/agents.md`**。
> 任何项目接进这个代理都是同一份，改一处全员生效——所以不要在仓库里再抄一遍。
>
> 这份文件只写**这个项目特有**的事。两份冲突时以本文件为准。

## 一、这个项目是什么

- **线上跑的是 `next/`**（`go build ./next`），也是仓库里唯一的 Go 代码。上一代代码已归档到 `archive/old-generation` 分支（#85），要回滚参照就去那里 checkout，**不要把它搬回 main**。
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
| 新容器怎么接入 | `docs/bootstrap.md`：注票 → `curl /client/install` → clone 即可 push |
| 协作怎么用（键值、认领、客观事件） | `docs/layer3-collab.md` |
| 记忆怎么用（检索、只追加、过期） | `docs/layer4-memory.md` |
| 服务器运维接口 | `docs/layer2-ops.md` |
| 门禁脚本细节 | `docs/ci/protocol-gate.md` |
| 改 `next/` 里的代码 | `next/AGENTS.md` |

## 五、写在哪里（操作者的口令怎么听）

一句话：**状态进项目文件，教训进记忆，任务进 issue，规矩进文档**；同一件事只写一处，别处只留指针。
完整版在服务器手册 `GET <服务器地址>/agents.md` 第十一节。

| 写哪 | 写什么 |
|---|---|
| ① 代理端项目文件 `shared/project/Lumjiel/agent-proxy` | 进度与状态：`in_flight` / `next` / `blockers` / `pending_operator` |
| ② 代理端记忆 `shared/knowledge/<topic>` | 以后还会踩的教训与约定 |
| ③ GitHub issue | 只装"一件要做的事" |
| ④ 代码里的文档（本文件、服务器手册、`README.md`） | 只放规矩，不放状态 |

- **每次合并或上线后，agent 自己更新 ①**，不用操作者开口。
- **操作者说「更新一下相应的文档 / 记忆」= 维护本项目当前上下文，只写 ① + ②**；不要顺手开 issue，也不要条件反射去改本文件。
- **③ 只在两种时候开**：操作者明确要求；或确实必要（改代码时门禁要求提交引用一条带 `layer-N` + `type:*` 的 issue）。
- **④ 只在操作者明确说「改规矩」时才动**。
- 开工时 ① 已经在手边：`GET <服务器地址>/about?owner=Lumjiel&repo=agent-proxy` 一次返回项目文件与最近 10 条事件。

## 六、这个项目特有的几条

- 提交信息末尾的 `Source-App:` 用 `GET /about` 里 `you.app` 的值（写旧名字会让门禁变红）。
- 调代理用 `scripts/ap`（`get` / `call` / `proxy`），**不要为一次调用现写脚本**；`scripts/ap --help` 自解释。
- 收尾用 `scripts/ship <pr 号>`：等检查全绿 → 合并 → 删分支 → 同步 main → 部署 → 等 `/health` 版本对上；`scripts/ship --help` 自解释。
- **新增端点必须同时更新 `/about` 的 `endpoints` 列表**（`next/handlers_about.go`）——那是 Agent 认识这个服务的唯一入口，漏了就等于没上线。
- 事件是尽力而为：写不进事件日志，绝不能让被描述的那次调用失败。
- 审计日志只记 scope、key、长度、指纹，**永不记值**。
