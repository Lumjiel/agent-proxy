# agent-proxy

把 GitHub/Gitee 的密钥从 AI Agent 的上下文里抠出来。

Agent 不该拿着密钥干活——它只需要知道"跟谁说要干什么"。

```text
Agent（手机 App / 沙箱）          你的服务器                GitHub / Gitee
┌──────────────────┐      ┌──────────────────┐      ┌──────────────┐
│ 只持有一个代理token │ ───▶ │ 持有全部真密钥      │ ───▶ │  REST API    │
│ 看不到任何真密钥    │ ◀─── │ 注入密钥、转发、审计 │ ◀─── │              │
└──────────────────┘      └──────────────────┘      └──────────────┘
```

## 为什么做这个

现在 personal agent 的手机端 App 一茬接一茬，妥妥的野蛮生长期。我用下来发现一个共有的别扭：这些 App 大多有个 2核2G 的沙箱环境，能发 HTTP 请求，但没有持久化存储，也摸不到配置区——你想让它读写你的 GitHub/Gitee，就只能把 token 塞进它的记忆里。

问题是，token 塞进记忆 = 塞进模型上下文。每调用一次就暴露一次，泄露概率是 `1-(1-p)^n`——调用越频繁越接近必然。而且真密钥哪怕只泄露一次，仓库就全丢了。

行业里这叫 secret zero / 密钥引导问题。Vercel Connect、GitHub Actions OIDC 都在解决它，但找了一圈：

- BlackVault 只代理大模型 API，不代理 GitHub/Gitee
- aquaman-proxy、agent-vault-proxy 跑在本机，靠 UDS/loopback 通信——手机 App 连不上

没有一个完美匹配"手机 Agent + 远程服务器 + GitHub/Gitee 全能力"的场景，所以自己写了一个。500 多行 Go，零第三方依赖，编译出来一个 10 MB 的单二进制。

## 它怎么解决

核心思路：**密钥不下发，只下发"能力"。**

- Agent 只持有一个你自己签发的代理 token（权限仅限于调你这台服务器）
- 服务器持有全部真密钥，收到请求后注入密钥、转发到 GitHub/Gitee、把结果原样返回
- 真密钥从头到尾不进 Agent 的上下文——泄露面从"GitHub 账号"缩小到"一个可随时撤销的代理 token"

### 最顺的用法：把服务器当 git remote

Agent 的沙箱里有 git，就不用再学一套接口。服务器直接充当它的 git remote，协议字节流原样转发，只把认证头换成真密钥：

```bash
git clone https://<代理token>@ap.lumjiel.top/git/github/<owner>/<repo>.git
git clone https://<代理token>@ap.lumjiel.top/git/gitee/<owner>/<repo>.git
# 之后就是普通的 git：pull / switch -c / add / commit / push
```

- 代理 token 当 HTTP 密码用，用户名随意。令牌不要放在 `?token=` 里：会被 400 拒绝，否则它会留在 Agent 的 `.git/config` 和访问日志里
- ro token 只能 clone / fetch / pull，rw token 才能 push；强推、删分支不做拦截，规则只来自平台（分支保护）
- 一个提交推多个文件天然原子；推送被拒就是该先 pull，不需要乐观锁和幂等键
- 平台拒绝了服务器自己的密钥时返回 502 而不是 401，Agent 不会误以为自己的 token 坏了

### 端点全景（`GET /manifest` 自描述，Agent 拿不准就查它）

| 端点 | 干什么 |
|---|---|
| `GET/POST /git/{github\|gitee}/{owner}/{repo}.git/…` | **git remote**：Agent 直接 `git clone`，之后 pull / branch / commit / push 全是原生 git；smart-HTTP 字节流原样转发，只替换认证头 |
| `GET /about` | **一次返回项目全手册**（铁律、记忆结构、端点速查、错误处理、实时配置）——Agent 会话开始调它，记忆区不用再塞长提示词 |
| `GET /read` | 读文件返回明文（GitHub 默认 raw 省 33% 字节；`?sha=1` 走 JSON 模式返回真实 sha 供乐观锁） |
| `POST /commit` | 写文件：传明文，服务端编码+查 sha；支持 `expected_sha` 乐观锁（409 冲突） |
| `POST /append` | 追加日志：同路径串行、换行规范化，响应带 `line_start`/`total_lines` |
| `POST /batch-read` | 一次取多文件（≤50），8 并发，partial/strict 两种失败语义 |
| `POST /batch-commit` | 多文件提交：GitHub 走 Git Data API **原子提交**（单 commit，ref CAS 绝不覆盖）；Gitee 降级并发写并标注 `atomic:false` |
| `POST /proxy` | 通用转发：GitHub/Gitee 任意 REST API，全能力无白名单 |
| `GET /changes` | 增量感知：某时间点以来的 commit 列表（双平台） |
| `GET /search` | 文件树路径过滤 + 可选内容 grep |
| `GET /events` | webhook 事件游标流（`POST /hooks/{platform}` 接收平台推送） |
| `GET /metrics` | 运行时指标：按端点 p50/p95、proxy/upstream 拆账、429 计数 |
| `GET /manifest` | 全部端点与参数 schema 的自描述文档 |
| `GET /pub/c/<key>/<repo>[/<ref>].tar.gz[?prefix=]` | **capability URL**：无 token 按需拉取任意私有仓库（同一 key 可拉不同仓库，现拉现打包不落盘，`X-Commit-Sha` + manifest）。一 Agent 一 key，撤销删行即可 |
| `GET /health` | 健康检查（含 token scope 分布） |

**所有端点**都支持 `?proxy=auto|direct|on`（默认 auto：GitHub 走代理/Gitee 直连；direct 强制直连排障；on 强制走代理）。HTTP/2 已显式关闭，幂等 GET 网络错误自动重试一次。

## 代码结构

零第三方依赖，按职责分文件（同 `package main`）：

| 文件 | 职责 |
|---|---|
| `main.go` | 入口、路由、中间件接线 |
| `handlers_git.go` | git 通道：smart-HTTP 字节流转发、认证头替换、Gitee 账户名解析 |
| `config.go` / `auth.go` | 配置与令牌、认证与响应辅助 |
| `upstream.go` / `commit.go` | 上游调用、sha 缓存写路径 |
| `handlers_*.go` | content（read/commit/append）、proxy、batch、repo（changes/search）、meta（health/manifest/events） |
| `cache.go` / `ratelimit.go` / `metrics.go` / `webhook.go` | sha 缓存、令牌桶限流、运行时指标、webhook 接收 |

## 快速开始

### 1. 编译

```bash
go build -o agent-proxy .
```

### 2. 签发代理 token 并生成哈希

```bash
# 自己想一个足够长的 token，算哈希
echo -n "your-long-random-token" | sha256sum
# 输出写进 token_hashes.txt（每行一个，支持多个 token）
```

### 3. 配置并启动

```bash
cp .env.example .env
# 编辑 .env：填 GITHUB_TOKEN / GITEE_TOKEN / TOKEN_HASH_FILE
source .env && ./agent-proxy
```

生产环境建议配 systemd socket activation：监听 fd 由 systemd 持有，**服务重启零断连**（裸 restart 会产生 ~2s 的 connection-refused 502 窗口，真实踩过）：

```ini
# /etc/systemd/system/agent-proxy.socket
[Unit]
Description=agent-proxy listening socket
[Socket]
ListenStream=127.0.0.1:8080
[Install]
WantedBy=sockets.target
```

服务单元 `[Service]` 加一行 `Sockets=agent-proxy.socket`，代码自动检测 `LISTEN_FDS`。

git 通道的请求体是流式的 pack 文件，可能很大、生成很慢，nginx 对 `/git/` 要关掉缓冲：

```nginx
location /git/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_request_buffering off;   # 推送边收边转
    proxy_buffering off;           # 拉取边收边发
    client_max_body_size 0;        # 推送体积不设上限，或按需写成 200m
    proxy_read_timeout 600s;       # 大仓库生成 pack 需要时间
}
```

### 4. 把能力接给 Agent

编辑 [`AGENT_PROMPT.md`](AGENT_PROMPT.md)，替换里面的占位符（服务器地址、代理 token、Gitee 仓库），整段贴进 Agent 的记忆/文档区——这就是它的配置入口。

完事之后问它一句"读一下你的记忆"，能正确调 `/read` 并复述内容，链路就通了。

## 安全模型

**代理层做的：**

- 代理 token 只存 SHA-256 哈希，明文不落盘；改 token 文件 + `kill -HUP` 即时撤销，不用重启
- 审计日志记录每次调用（时间 / token 前 8 位指纹 / method / path / 状态码 / 脱敏错误原因）——**不记明文 token，不记 body**
- 上游传输错误经过 `sanitizeUpstreamErr` 脱敏：Gitee 的 access_token 在 URL query 里，Go 的网络错误信息会带完整 URL，直接回传等于把真密钥发给 Agent——这里剥掉了 URL 只留错误原因（实测确认 token 零出现）
- 透传 `Link` / `X-RateLimit-*` 响应头，Agent 能翻页、能看剩余额度

**代理层不做的（刻意）：**

`/proxy` 不设操作白名单。我试过给每类操作设权限，结果就是 Agent 遇到没见过的操作就卡住，各种报错反而更烦。所以限制全部放在平台侧，配一次管所有 Agent：

| 防线 | 做法 | 效果 |
|---|---|---|
| Fine-grained token | 只勾选需要的仓库，**不给 Administration 权限** | Agent 在授权仓库内随便操作，但删不掉仓库本身 |
| 分支保护 | main 分支加保护规则 | Agent 能提 PR、改文件，不能直接 push 到 main |

也就是说：Agent 在代理层感受到的是"全权限、无限制"，但平台侧兜底。"限制在平台，不在代理"。

## 设计取舍

几个想清楚才动手的点：

- **为什么不是 MCP？** 理念一样（能力托管、密钥不落地），但 MCP 是 JSON-RPC 协议 + 工具发现，Muse/Today 这类手机 App 未必支持 MCP 连接。REST 版每个 Agent 都能用；以后想接桌面端 Agent，可以在外面再包一层 `/mcp`。
- **为什么服务端解码 base64？** Contents API 返回的 `content` 是 base64，LLM 解码长文本极不可靠。读记忆是这个工具最核心的场景，必须保证 Agent 拿到的直接是明文。
- **为什么 `/commit` 是整文件覆盖？** Contents API 的模型就是这样，简化 Agent 的认知负担。代价是提示词里必须写清楚"先读后合并再写回"，否则一次写回就把整份记忆抹了。

## 性能实测（生产环境，2026-12-05）

| 项 | 数字 | 说明 |
|---|---|---|
| 二进制 | 10.3MB 单文件，运行时 ~1.5MB 内存 | Go 标准库，零第三方依赖 |
| Gitee 单次读 | 132ms（连接复用） / 242ms（新建连接） | 差别全是 TLS 握手 |
| sha 缓存二次写 | 4.0s → **1.49s** | 同文件第二次 /commit 跳过 GET sha |
| GitHub 5 文件原子提交 | 1 个 commit，5.5-8.7s | Git Data API 5 个串行写阶段，写延迟 ~1.15s/次 |
| GitHub 1MB 读取 | 直连 38s（27KB/s）→ **走代理 1.1s** | `UPSTREAM_GITHUB_PROXY`，仅 api.github.com 生效 |
| 部署重启 | **零断连** | systemd socket activation |
| 连续 20 次 /read | 全部 200，0.30–0.58s，零 5s 超时 | TLS 12s + GET 重试 + 显式关 h2（issue #24） |

## capability URL 下载（/pub）

给"带不上 Authorization 头、也不该持有令牌"的客户端（多设备、沙箱 agent）用的只读通道。URL 本身就是凭证，配一次永久有效：

```bash
# 签发一条（明文 key 只显示一次，URL 给对应的那一个 Agent）
go run ./cmd/genpubkey phone-agent-01
# 把输出的第一行（hash）追加到服务器 pub_keys.txt，然后 kill -HUP
# 可加 owner repo 参数把 key 限制到单个仓库
```

- 请求：`GET /pub/c/<key>/<repo>[/<ref>].tar.gz[?prefix=子目录]`（**无 token**；同一 key 可按需拉取任意私有仓库，非 GET 405，无效 key/不存在仓库 404）
- key 只管鉴权；仓库在 URL 里指定；边界 = GitHub token 可见的全部私有仓库。给 key 配 owner/repo 可收窄（越权 403）
- 服务端用 GitHub tarball API 一次取回（实测 2MB/1.7s，比逐文件拉 1042 次快几百倍），内存重打包、不落盘
- 响应头 `X-Commit-Sha`；tar 内 `.install-manifest.json` 含 commit、生成时间、每文件 sha256+size——用于更新检测、精确卸载、按 commit 复现
- **撤销**：从 `pub_keys.txt` 删掉对应行 + `kill -HUP`，该 URL 立即 404，其他 Agent 不受影响
- nginx 对 `/pub/` 关访问日志（key 不落盘）+ 每 IP 10r/m 限流

写通道（`/commit`、`/append`、`/batch-commit`）支持 `Idempotency-Key` 请求头：网络超时重试不产生重复提交，重复 key 回放首次响应（`X-Idempotent-Replay: 1`）。

## 配置参考

见 [`.env.example`](.env.example)，全部环境变量：

| 变量 | 说明 | 默认值 |
|---|---|---|
| `TOKEN_HASH_FILE` | 代理 token 哈希文件（推荐，支持热撤销） | — |
| `PROXY_TOKEN_HASHES` | 逗号分隔的哈希（没有文件时用） | — |
| `GITHUB_TOKEN` / `GITEE_TOKEN` | 平台真密钥 | — |
| `GITHUB_API_BASE` / `GITEE_API_BASE` | API 地址 | 官方地址 |
| `GITHUB_GIT_BASE` / `GITEE_GIT_BASE` | git 通道使用的 git 主机（协议在 web 主机上，不在 API 主机上） | `https://github.com` / `https://gitee.com` |
| `GITEE_USERNAME` | Gitee git 鉴权用的用户名；不填则用令牌查一次账户名并缓存 | 自动查询 |
| `LISTEN_ADDR` | 监听地址 | `:8080` |
| `AUDIT_LOG` | 审计日志路径 | `./audit.log` |
| `MAX_BODY_MB` | 请求体上限 | `10` |
| `UPSTREAM_TIMEOUT_SEC` | 上游超时 | `30` |
| `UPSTREAM_GITHUB_PROXY` | 仅 api.github.com 走的 HTTP 代理（直连慢时实测 35 倍提速） | 直连 |
| `TLS_HANDSHAKE_TIMEOUT_SEC` | TLS 握手超时（放宽后消除抖动 502） | `12` |
| `UPSTREAM_RETRIES` / `UPSTREAM_RETRY_BACKOFF_MS` | 幂等 GET/HEAD 网络错误重试次数与退避 | `2` / `250` |
| `PUB_KEYS_FILE` | /pub capability key 清单（每行 hash\|owner\|repo\|ref\|prefix\|label） | `/opt/agent-proxy/pub_keys.txt` |
| `BATCH_CONCURRENCY` | 批端点并发数（≤32） | `8` |
| `RATE_LIMIT_GITHUB_CORE` / `RATE_LIMIT_GITHUB_SEARCH` / `RATE_LIMIT_GITEE` | 本地令牌桶，格式 `rate:burst` 或 `off` | `1.4:25` / `0.4:5` / `10:20` |
| `GITHUB_WEBHOOK_SECRET` / `GITEE_WEBHOOK_SECRET` | webhook 签名密钥（只从环境读） | 未设则 503 |
| `EVENTS_LOG` | webhook 事件落盘路径 | `./events.log` |
| `TOKEN_HASH_FILE` 行格式 | `<sha256>`（rw）或 `<sha256>:ro` / `:rw`，改完 `kill -HUP` 热生效 | — |

⚠️ `.env`、`token_hashes.txt`、`audit.log` 都不要进 git。

## 路线图

- [x] git 通道：服务器充当 Agent 的 git remote，clone / branch / commit / push 用原生 git
- [x] ro/rw 双令牌分级（token_hashes.txt `hash:ro|rw`，403 带 scope 字段）
- [x] webhook 事件接收 + 游标读取（/hooks/{platform} + /events）
- [x] 批量读写（/batch-read、/batch-commit 原子提交）
- [x] 运行时指标（/metrics，proxy/upstream 拆账）
- [ ] 失败 webhook 通知（连续失败 / 陌生 token 时推消息给运营者）
- [x] /about 自描述全手册 + AGENT_PROMPT 精简为三行（Agent 记忆不再塞长提示词）
- [x] 每请求 proxy 参数 + TLS 12s + 幂等 GET 重试（issue #24/#25）
- [x] capability URL 私有仓库打包下载（/pub，一 Agent 一 key，可撤销）+ 写幂等键
- [ ] /batch-delete（服务端串行批量删除，Contents API 删除需逐文件取 sha）
- [ ] MCP 层（官方 go-sdk，给桌面端 Agent 用）

## 致谢

设计上参考了这些项目的思路：

- [BlackVault](https://github.com/venkat22022202/black-vault) — 代理 token 哈希存储、一键撤销、审计的范式
- [aquaman-proxy](https://github.com/tech4242/aquaman) — "credentials never in agent memory" 的理念
- [agent-vault-proxy](https://github.com/inflightsec/agent-vault-proxy) — 威胁模型与错误脱敏的思路
- [awesome-agentic-patterns 的 local-first-credential-broker](https://github.com/rpatil524/awesome-agentic-patterns/blob/main/patterns/local-first-credential-broker.md) — 模式总结

---

MIT License · 作者 [Lumjiel](https://github.com/Lumjiel)
