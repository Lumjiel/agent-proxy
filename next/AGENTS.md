# next/ — 线上跑的那份代码

> 根目录的 `AGENTS.md` 是总入口。这里只写**改这个目录时**才需要的规矩。
> 工具会同时读根目录和本目录的 `AGENTS.md`，本目录的优先。

## 一、这个目录是什么

**线上跑的就是这里**（`go build ./next`，`package main`，零第三方依赖），也是仓库里唯一的 Go 代码。
上一代代码已归档到 `archive/old-generation` 分支（#85）：**不要把它搬回 main**，也不要在这里 import 它。

## 二、改完必须跑（在仓库根目录）

```bash
gofmt -l . next/          # 必须没有输出
go vet ./...              # 必须干净
go test -count=1 -race ./...   # 必须全绿
```

云端检查跑的就是这三条。不要用 `-run` 只跑你改的那几个文件就当验证过了。

## 三、不能碰

- `.github/workflows/**`——代理令牌没有改 CI 的权限。
- 根目录的旧代码。
- 已推送的提交历史（不 force push）。

## 四、代码在哪（按职责找）

| 你要改什么 | 去哪 |
|---|---|
| 路由、监听、启动 | `main.go` |
| 身份：谁是谁、令牌登记 | `auth.go`、`registry.go` |
| git 通道（clone / push） | `handlers_git.go`、`pushreport.go`、`alerts.go` |
| REST 转发 `/proxy` | `handlers_proxy.go`、`upstream.go` |
| 来源盖章（issue / PR / 评论 / 提交信息） | `stamp.go` |
| 协作：键值、认领、客观事件 | `handlers_state.go`、`handlers_claim.go`、`events.go` |
| 记忆检索 `/recall` | `handlers_recall.go` |
| 自描述 `/about`、健康检查 | `handlers_about.go` |
| 服务器运维 `/ops/exec`、机器表 | `ops.go`、`hosts.go` |
| 旧第 1 层移植过来的桥接 | `compat.go` |

## 五、这里的几条硬规矩

- **值不进审计**：审计日志只记 scope、key、长度、指纹，永不记值或内容。
- **事件是尽力而为**：写不进事件日志绝不能让被描述的那次调用失败。
- **失败要响**：不要吞错误；错误响应里带 `request_id`，方便事后在审计日志里查。
- **测试用假上游**：`httptest` 起一个假平台，配置里指过去（参考 `events_wiring_test.go`、`git_smoke_test.go`）。不要在测试里打真实平台。
- **新增端点要同时更新 `/about`**：`handlers_about.go` 里的 `endpoints` 列表是 Agent 认识这个服务的唯一入口，漏了就等于没上线。
