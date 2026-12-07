# agent-proxy

把 GitHub/Gitee 的密钥从 AI Agent 的上下文里抠出来。

Agent 不该拿着密钥干活——它只需要知道"跟谁说要干什么"。

```text
Agent（手机 App / 沙箱）          你的服务器                GitHub / Gitee
┌──────────────────┐      ┌──────────────────┐      ┌──────────────┐
│ 只持有一个代理token │ ───▶ │ 持有全部真密钥      │ ───▶ │  git / REST  │
│ 看不到任何真密钥    │ ◀─── │ 注入密钥、转发、审计 │ ◀─── │              │
└──────────────────┘      └──────────────────┘      └──────────────┘
```

## 为什么做这个

现在 personal agent 的手机端 App 一茬接一茬，妥妥的野蛮生长期。我用下来发现一个共有的别扭：这些 App 大多有个 2核2G 的沙箱环境，能跑 shell 和 git、能发 HTTP 请求，但没有持久化存储，也摸不到配置区——你想让它读写你的 GitHub/Gitee，就只能把 token 塞进它的记忆里。

问题是，token 塞进记忆 = 塞进模型上下文。每调用一次就暴露一次，泄露概率是 `1-(1-p)^n`——调用越频繁越接近必然。而且真密钥哪怕只泄露一次，仓库就全丢了。

行业里这叫 secret zero / 密钥引导问题。Vercel Connect、GitHub Actions OIDC 都在解决它，但找了一圈：

- BlackVault 只代理大模型 API，不代理 GitHub/Gitee
- aquaman-proxy、agent-vault-proxy 跑在本机，靠 UDS/loopback 通信——手机 App 连不上

没有一个完美匹配"手机 Agent + 远程服务器 + GitHub/Gitee 全能力"的场景，所以自己写了一个。零第三方依赖，编译出来一个十 MB 左右的单二进制。

## 它怎么解决

核心思路：**密钥不下发，只下发"能力"。**

- Agent 只持有一个你自己签发的代理 token（权限仅限于调你这台服务器）
- 服务器持有全部真密钥，收到请求后注入密钥、转发到 GitHub/Gitee、把结果原样返回
- 真密钥从头到尾不进 Agent 的上下文——泄露面从"GitHub 账号"缩小到"一个可随时撤销的代理 token"

平台权限是上限，代理在本地下还有三道闸：**来源登记**（令牌 → APP 身份，未登记的建 issue/PR 直接 403）、**分支保护**（默认 main 禁止经代理直接 push）、**CI 协议门禁**（commit trailer 与 issue 标签校验）——详见下方「多 Agent 协作协议」。

### 最顺的用法：把服务器当 git remote

Agent 的沙箱里有 git，就不用再学一套接口。服务器直接充当它的 git remote，协议字节流原样转发，只把认证头换成真密钥：

```bash
git clone https://<代理token>@ap.lumjiel.top/git/github/<owner>/<repo>.git
git clone https://<代理token>@ap.lumjiel.top/git/gitee/<owner>/<repo>.git
# 之后就是普通的 git：pull / switch -c / add / commit / push
```

- 代理 token 当 HTTP 密码用，用户名随意。令牌不要放在 `?token=` 里：会被 400 拒绝，否则它会留在 Agent 的 `.git/config` 和访问日志里
- ro token 只能 clone / fetch / pull，rw token 才能 push；受保护分支（默认 main，`PROTECTED_BRANCHES` 可配）经代理直接 push 会被 403 拦下并触发告警，强推、删分支在非保护分支上仍不拦截，最终规则来自平台（分支保护）
- 一个提交推多个文件天然原子；推送被拒就是该先 pull，不需要乐观锁和幂等键
- 平台拒绝了服务器自己的密钥时返回 502 而不是 401，Agent 不会误以为自己的 token 坏了

### 端点全景（`GET /manifest` 自描述，Agent 拿不准就查它）

| 端点 | 干什么 |
|---|---|
| `GET/POST /git/{github\|gitee}/{owner}/{repo}.git/…` | **git remote**：Agent 直接 `git clone`，之后 pull / branch / commit / push 全是原生 git；smart-HTTP 字节流原样转发，只替换认证头 |
| `GET /about` | **一次返回项目全手册**（铁律、记忆结构、端点速查、错误处理、实时配置）——Agent 会话开始调它，记忆区不用再塞长提示词 |
| `POST /proxy` | 通用转发：GitHub/Gitee 任意 REST API，全能力无白名单。Issue、PR、Release、Actions 都走这里 |
| `GET /read` | 读一个文件返回明文（GitHub 默认 raw 省 33% 字节；`?sha=1` 走 JSON 模式返回真实 sha 供乐观锁） |
| `POST /commit` | 写文件：传明文，服务端编码+查 sha；支持 `expected_sha` 乐观锁（409 冲突） |
| `POST /append` | 追加日志：同路径串行、换行规范化，响应带 `line_start`/`total_lines` |
| `POST /batch-read` | 一次取多文件（≤50），8 并发，partial/strict 两种失败语义 |
| `GET /health` | 健康检查（含 token scope 分布） |
| `GET /manifest` | 全部端点与参数 schema 的自描述文档 |

文件类接口（`/read` `/commit` `/append` `/batch-read`）是给**没有 shell、只能发 HTTP** 的 Agent 准备的，也适合"改一个记忆文件"这种小事。要动整个仓库，用 git。

**所有端点**都支持 `?proxy=auto|direct|on`（默认 auto：GitHub 走代理/Gitee 直连；direct 强制直连排障；on 强制走代理）。HTTP/2 已显式关闭，幂等 GET 网络错误自动重试一次。

## 代码结构

零第三方依赖，按职责分文件（同 `package main`）：

| 文件 | 职责 |
|---|---|
| `main.go` | 入口、路由、中间件接线 |
| `config.go` / `auth.go` | 配置与令牌、认证与响应辅助 |
| `upstream.go` / `commit.go` / `cache.go` | 上游读取、写路径与 sha 缓存 |
| `handlers_git.go` | git 通道：smart-HTTP 字节流转发、认证头替换、Gitee 账户名解析 |
| `handlers_content.go` / `handlers_batch.go` | `/read` `/commit` `/append` `/batch-read` |
| `handlers_proxy.go` | `/proxy` 通用 REST 转发 |
| `handlers_about.go` / `handlers_meta.go` | `/about` 自描述手册、`/health` `/manifest` |
| `retry.go` / `proxymode.go` | 幂等 GET 重试、每请求代理模式 |
| `handlers_git_test.go` / `handlers_content_test.go` | 回归测试，含用真 git 对着 `git-http-backend` 跑的端到端用例 |

## 快速开始

### 1. 编译

```bash
./build.sh        # 服务器用的 agent-proxy-linux + 本机可执行文件，版本号写进二进制
# 或者只要一个
go build -trimpath -ldflags "-X main.version=$(git describe --tags --always --dirty)" -o agent-proxy .
```

版本号可以在运行中的服务上直接查：`GET /health` 的 `version` 字段，或任意响应的 `X-Agent-Proxy-Version` 头。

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

完事之后让它在沙箱里 `git clone` 一个私有仓库，能拉下来链路就通了。

## 安全模型

**代理层做的：**

- 代理 token 只存 SHA-256 哈希，明文不落盘；改 token 文件 + `kill -HUP` 即时撤销，不用重启
- 审计日志记录每次调用（时间 / token 前 8 位指纹 / method / path / 状态码 / 脱敏错误原因）——**不记明文 token，不记 body**
- 上游传输错误经过 `sanitizeUpstreamErr` 脱敏：Gitee 的 access_token 在 URL query 里，Go 的网络错误信息会带完整 URL，直接回传等于把真密钥发给 Agent——这里剥掉了 URL 只留错误原因
- git 通道不解析 pack 文件，真密钥只出现在"服务器到平台"的请求头里，从不到达 Agent
- git 通道拒绝 `?token=`：令牌会留在 Agent 的 `.git/config` 和访问日志里
- 透传 `Link` / `X-RateLimit-*` 响应头，Agent 能翻页、能看剩余额度

**代理层不做的（刻意）：**

不设操作白名单，也不在 git 通道里拦强推和删分支。目标是方便：权限上限由你在平台上给上游令牌配的权限决定。

| 防线 | 做法 | 效果 |
|---|---|---|
| Fine-grained token | 只勾选需要的仓库和权限 | 令牌能做的 = Agent 能做的 |
| 分支保护 | main 分支加保护规则 | Agent 能提 PR、改文件，不能直接 push 到 main |

## 告警

审计日志没人看等于没有。配一个 webhook 地址，三类事情会主动通知你；不配则完全关闭。

| 事件 | 触发 | 冷却 |
|---|---|---|
| `push` | 经 git 通道的推送被平台接受，消息里列出每个引用是新建、更新还是删除 | 同一仓库的同类推送 60 秒内合并成一条；删除不会被合并掉 |
| `auth_failures` | 被拒绝的代理令牌在 10 分钟内达到 20 个：某个 Agent 拿着坏令牌，或有人在猜 | 每个时间窗一条 |
| `upstream_credential` | 平台拒绝了服务器自己的密钥，clone 和 push 会一直失败 | 每个平台 60 秒一条 |

git 客户端每次 clone / push 的第一个请求不带凭据（它先等 401 挑战），这不算鉴权失败。

```bash
# .env
ALERT_WEBHOOK_URL=https://open.feishu.cn/open-apis/bot/v2/hook/xxxx   # 机器人地址
ALERT_WEBHOOK_FORMAT=feishu        # json（默认）| feishu | wecom | dingtalk
```

`json` 格式原样发送 `{"event","text","ts","repo","refs","token_fp","source"}`，适合接自己的服务。发送在后台进行，失败只记日志，不影响触发它的请求；告警里只有令牌指纹，没有令牌。

## 多 Agent 协作协议

多个 APP 端 Agent 经同一代理写仓库时，来源必须可溯源（issue #30）。三层约束，一层比一层硬：

1. **`/about` 手册带协议章节**（软约束）：每个 agent 会话开始都会读它，改一处全员生效；
2. **仓库根 `AGENTS.md`**（中约束）：五步流程、分支命名、commit trailer 规范，随代码版本演进；
3. **服务端硬约束**（强制，不靠 agent 自觉）：
   - **来源登记**：`TOKEN_SOURCES_FILE`（默认 `./token_sources.txt`）每行 `<sha256> <app> [device]`，令牌 → APP 身份。未登记的令牌**创建 issue / PR 直接 403**；
   - **issue 与 PR 自动标注**：建 issue / PR 时服务端在正文首行写入 `> source: <app> · device: <device>` 并加 `source:<app>` 标签——以服务端按 token 反查的结果为准，客户端伪造的来源行和标签会被覆盖/剥除。PR 的标签在建成功后由代理补一次调用（GitHub 建 PR 的入参里没有 labels 字段）；
   - **commit trailer 自动补**（issue #37）：登记过来源的令牌调 `/commit`、`/append` 时，服务端在提交信息末尾写 `Source-App` / `Source-Device` / `Issue` trailer，请求体里的 `issue`（`37` 或 `#37`）决定 `Issue:` 行。agent 自己写的同名字段先被剥掉再补，冒充无效；未登记令牌保持原样，老调用方零影响；
   - **分支保护**：默认 `main` 禁止经代理直接 push（403 + 可读原因），`PROTECTED_BRANCHES=main,release` 可配多个、`off` 关闭；拦截尝试会触发 `push_refused` 告警；
   - **CI 协议门禁**（`scripts/protocol-gate.sh`，job 的落地步骤见 `docs/ci/protocol-gate.md`）：PR 新增的每条 commit 必须有 `Source-App` 与 `Issue` trailer，且对应 issue 带 `source:<app>`（与 trailer 一致）和 `approved` 标签；缺一条就红，报错逐条指出哪条 commit 破了哪条规则；
   - **全程留痕**：审计日志每行带 `source` 字段，push 告警带 `source_app`。

部署时给每个 APP 发独立 token 并登记来源；改完两个文件 `kill -HUP` 一起热生效。

## 服务器运维接口 `/ops`（issue #31）

agent 可以通过代理在**已登记的目标服务器**上执行只读运维动作。安全边界不在代理代码里，而在每台目标服务器上：ops SSH 私钥的公钥在各机 `authorized_keys` 中带 `command="/usr/local/bin/agent-ops.sh"` 前缀——**无论发什么命令，服务器只执行这一个脚本**。加新能力改那一个脚本，代理代码零改动。详见 `docs/ops-design.md`。

三层简单防护：

1. **凭证隔离**：只有 `ops` scope token 能调 `/ops/*`（普通 rw token → 403；ops token 调 `/read` 等仓库接口 → 403）；token 可绑定单台主机（`<hash>:ops:<alias>`），泄露只影响一台。
2. **SSH forced command**：`authorized_keys` 的 `command=` 强制入口，SSH 原生机制，应用层绕不过。
3. **脚本只认 4 个动作**：位置参数解析（无 jq、无 eval），参数逐个校验。`logs`/`test` 全只读；`restart` 重启指定 unit；`deploy` 只对脚本内白名单的服务开放，且 ref 必须是已合并进 main 的 sha/tag——构建失败或健康检查不过自动回滚。

```text
POST /ops/logs    {"host":"sh","lines":50,"service":"sing-box"}
POST /ops/test    {"host":"sh","service":"sing-box"}
POST /ops/restart {"host":"nj-1","service":"agent-proxy"}        → 202，重启在后台执行
POST /ops/deploy  {"host":"nj-1","ref":"<40 位 sha 或 main>"}    → 202，随后轮询 GET /health 看 version
→ 200/202 {"ok":true,"exit_code":0,"output":"...","request_id":"a1b2c3..."}
```

代理侧与目标机各写一行 JSONL（`request_id` 相同、`source_app` 相同），可双侧对账。

部署一台新目标机：生成/复用 ops 密钥 → 目标机 `authorized_keys` 加 `command=` 行 → 放置 `agent-ops.sh` → 代理 `ops_hosts.txt` 加一行 `alias host port user` → `kill -HUP` → 签发 `<sha256>:ops:<alias>` token。

## 服务器加固清单

代理层不限制 Agent 能做什么，所以真正要守住的只有一件事：**这台服务器是唯一持有真密钥的机器**。下面几项不减少任何便利，只保护服务器自己。清单是通用做法，没有在具体服务器上逐项验证过。

- **只监听本机**：`LISTEN_ADDR=127.0.0.1:8080`，由 nginx 对外提供 TLS。
- **用非特权用户跑**，`.env`、`token_hashes.txt`、`audit.log` 的权限设为 `0600`。
- **systemd 沙箱**，在 `[Service]` 里加：

  ```ini
  NoNewPrivileges=yes
  ProtectSystem=strict
  ProtectHome=yes
  PrivateTmp=yes
  ReadWritePaths=/srv/agent-proxy
  RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
  ```

  `ReadWritePaths` 写实际的数据目录（审计日志所在处），否则服务起不来。
- **审计日志轮转**，用 `copytruncate`，因为服务一直持有这个文件句柄：

  ```text
  # /etc/logrotate.d/agent-proxy
  /srv/agent-proxy/audit.log {
      weekly
      rotate 12
      compress
      missingok
      notifempty
      copytruncate
  }
  ```

- **备份要紧的几样**：`.env`、`token_hashes.txt`、nginx 配置。丢了就得去平台重新签发令牌。
- **看得到**：用 `GET /health` 的 `version` 确认线上是哪个构建，再配上告警。

## 设计取舍

几个想清楚才动手的点：

- **为什么不是 MCP？** 理念一样（能力托管、密钥不落地），但 MCP 是 JSON-RPC 协议 + 工具发现，Muse/Today 这类手机 App 未必支持 MCP 连接。REST 版每个 Agent 都能用；以后想接桌面端 Agent，可以在外面再包一层 `/mcp`。
- **为什么服务端解码 base64？** Contents API 返回的 `content` 是 base64，LLM 解码长文本极不可靠。读记忆是这个工具最核心的场景，必须保证 Agent 拿到的直接是明文。
- **为什么 `/commit` 是整文件覆盖？** Contents API 的模型就是这样，简化 Agent 的认知负担。代价是提示词里必须写清楚"先读后合并再写回"，否则一次写回就把整份记忆抹了。
- **为什么加了 git 通道，又删掉一批接口？** 一开始按"只能发 HTTP 请求"的最弱客户端设计，用 REST 接口重新实现了乐观锁（`expected_sha`）、原子多文件提交（`/batch-commit`）、写幂等（`Idempotency-Key`）、变更感知（`/changes`、`/events`）、内容搜索（`/search`）、打包下载（`/pub`）。这些都是 git 自带的能力，而且 Agent 的沙箱里本来就有 git：同一个提交推多个文件天然原子，push 天然幂等，`git fetch` / `git grep` / `git clone --depth 1` 覆盖了后面四样。所以它们连同 metrics、限流、webhook 接收一起移除了——代码少一半，出问题的地方也少一半。文件类接口留着，服务没有 shell 的 Agent。

## 性能实测

服务器侧（生产环境，2026-12-05）：

| 项 | 数字 | 说明 |
|---|---|---|
| 二进制 | 单文件十 MB 左右，运行时 ~1.5MB 内存 | Go 标准库，零第三方依赖 |
| Gitee 单次读 | 132ms（连接复用） / 242ms（新建连接） | 差别全是 TLS 握手 |
| sha 缓存二次写 | 4.0s → **1.49s** | 同文件第二次 /commit 跳过 GET sha |
| GitHub 1MB 读取 | 直连 38s（27KB/s）→ **走代理 1.1s** | `UPSTREAM_GITHUB_PROXY` |
| 部署重启 | **零断连** | systemd socket activation |
| 连续 20 次 /read | 全部 200，0.30–0.58s，零 5s 超时 | TLS 12s + GET 重试 + 显式关 h2（issue #24） |

git 通道（开发机实测，公开仓库，2026-12-06；**服务器上的速度还没有测**）：

| 项 | 结果 |
|---|---|
| GitHub 浅克隆 agent-proxy | 经中继 3.1s，直连 3.0s，HEAD 一致 |
| Gitee 全量克隆 jquery（35MB 包） | 经中继 2–4s，直连 4–9s（三轮交替） |
| 本地假源站 5MB 文件推送再拉回 | 各 <1s，逐字节一致 |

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
| `MAX_BODY_MB` | 文件类接口的请求体和单文件上限（超过返回 413，提示改用 git） | `10` |
| `UPSTREAM_TIMEOUT_SEC` | 上游超时（git 通道不受它约束，pack 文件按需流式传输） | `30` |
| `UPSTREAM_GITHUB_PROXY` | 仅 GitHub 走的 HTTP 代理（直连慢时实测 35 倍提速） | 直连 |
| `TLS_HANDSHAKE_TIMEOUT_SEC` | TLS 握手超时（放宽后消除抖动 502） | `12` |
| `UPSTREAM_RETRIES` / `UPSTREAM_RETRY_BACKOFF_MS` | 幂等 GET/HEAD 网络错误重试次数与退避 | `2` / `250` |
| `BATCH_CONCURRENCY` | `/batch-read` 并发数（≤32） | `8` |
| `ALERT_WEBHOOK_URL` | 告警 webhook 地址；不填则告警关闭 | — |
| `ALERT_WEBHOOK_FORMAT` | `json` / `feishu` / `wecom` / `dingtalk` | `json` |
| `ALERT_COOLDOWN_SEC` / `ALERT_AUTH_FAILURES` / `ALERT_AUTH_WINDOW_SEC` | 同类告警冷却秒数 / 鉴权失败告警阈值 / 统计窗口秒数 | `60` / `20` / `600` |
| `TOKEN_HASH_FILE` 行格式 | `<sha256>`（rw）或 `<sha256>:ro` / `:rw`，改完 `kill -HUP` 热生效 | — |

⚠️ `.env`、`token_hashes.txt`、`audit.log` 都不要进 git。

## 测试

```bash
go test ./...
```

覆盖认证的各种形式、只读令牌不能推、上游拒绝服务器凭据时的提示、Gitee 账户名解析失败不冻结、读取路径逐字节一致、告警的触发与冷却，以及一组端到端用例：用真的 git 客户端对着 `git-http-backend` 起的假源站做 clone、多文件提交推送、3MB 文件往返、分支、强推、删除、三种协议版本和浅克隆。没装 git 的环境会自动跳过端到端部分。

> 历史里的 `[regress4]` 批量提交是回归测试对着真实仓库写入留下的产物，只用于验证写入链路，请勿当作功能提交来读。

推到 GitHub 后，CI（`.github/workflows/ci.yml`）会跑同样的检查并产出 `agent-proxy-linux` 构建产物。

## 路线图

- [x] git 通道：服务器充当 Agent 的 git remote，clone / branch / commit / push 用原生 git
- [x] ro/rw 双令牌分级（token_hashes.txt `hash:ro|rw`，403 带 scope 字段）
- [x] /about 自描述全手册 + AGENT_PROMPT 精简为三行（Agent 记忆不再塞长提示词）
- [x] 每请求 proxy 参数 + TLS 12s + 幂等 GET 重试（issue #24/#25）
- [x] 告警通知（推送、连续鉴权失败、上游凭据被拒）
- [x] 版本号写进二进制 + CI
- [ ] MCP 层（官方 go-sdk，给支持 MCP 的桌面端 Agent 用）

## 致谢

设计上参考了这些项目的思路：

- [BlackVault](https://github.com/venkat22022202/black-vault) — 代理 token 哈希存储、一键撤销、审计的范式
- [aquaman-proxy](https://github.com/tech4242/aquaman) — "credentials never in agent memory" 的理念
- [agent-vault-proxy](https://github.com/inflightsec/agent-vault-proxy) — 威胁模型与错误脱敏的思路
- [awesome-agentic-patterns 的 local-first-credential-broker](https://github.com/rpatil524/awesome-agentic-patterns/blob/main/patterns/local-first-credential-broker.md) — 模式总结

---

MIT License · 作者 [Lumjiel](https://github.com/Lumjiel)
