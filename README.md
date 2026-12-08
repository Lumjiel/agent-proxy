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

## 分层架构

这个项目按七层演进，每层只回答一个问题。看懂这张表，就看懂了项目的全部现状；**给操作者汇报进度时按这张表汇报，不要按 PR/commit 事件流汇报**。

| 层 | 回答的问题 | 状态 | 详见 |
|---|---|---|---|
| **0 身份与信任** | 我是谁 | ✅ **已上线**（2026-12-08 切换）：一 APP 一 Token（`apps.registry`：capability + roles）、无会话、盖章行 `> source: <app>`、`/admin/token/*` 签发吊销 | 本文「身份与 APP 状态」「多 Agent 协作协议」 |
| **1 代码空间** | 我怎么写代码 | ✅ 完成可用，冻结 | 本文「它怎么解决」「端点全景」 |
| **2 服务器空间** | 我怎么操作机器 | ✅ **已上线**：`POST /ops/exec`（一次一条命令，无白名单，边界在目标机角色用户+sudo）、APP→roles→机器三段绑定、5 台机已按 proxy/deploy/sandbox 分权 | [`docs/layer2-ops.md`](docs/layer2-ops.md) |
| **3 协作体验** | 我怎么和别人协作 | ✅ **已上线**：`/state`（shared / `app:<你>` 作用域、`expected_rev`、归档不删除）、`POST /claim` 原子认领、服务端自动追加客观事件（`state_written` 已端到端生效；`pr_merged` 等仓库事件的接缝已就绪，随事件接入端点启用） | [`docs/layer3-collab.md`](docs/layer3-collab.md) |
| **4 记忆与知识** | 我怎么记住并传承 | ✅ **已上线**：`GET /recall` 字面检索（只返 snippet）、`shared/knowledge/` 与项目 notes 只能追加、读时 `stale`、`/about` 的 `memory` 块 | [`docs/layer4-memory.md`](docs/layer4-memory.md) |
| **5 任务编排** | 我怎么干完活 | ⬜ 未来 | — |
| **6 观测与自愈** | 我怎么知道自己干对了 | 🟡 种子：`status.py`、认证限速+告警、审计日志；旧版 deploy 自回滚随四动作下线，待新编排层重建 | 本文「告警」 |
| **网页端（横切）** | 人怎么看见和管理 | ⬜ 接口已预留设计 | `docs/layered-architecture.md` 第五节 |

详细设计（第 0 层 Token 体系、VPS 三类角色分权、网页端接口清单）：**[`docs/layered-architecture.md`](docs/layered-architecture.md)**。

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

### 端点全景（线上 = `next` 二进制，api v2；拿不准就查 `GET /about`）

| 端点 | 干什么 | 层 |
|---|---|---|
| `GET/POST /git/{github\|gitee}/{owner}/{repo}.git/…` | **git remote**：`git clone` 后 pull / branch / commit / push 全是原生 git；smart-HTTP 原样转发，只换认证头。无凭据时回 git 协议的 401 挑战 | 1 |
| `GET /read` | 读一个文件返回明文（`?sha=1` 返回真实 sha 供乐观锁） | 1 |
| `POST /commit` | 写文件（`expected_sha` 乐观锁 409）；`Source-App`/`Issue` trailer 由服务端写 | 1 |
| `POST /append` | 追加日志：同路径串行，响应带 `line_start`/`total_lines` | 1 |
| `POST /batch-read` | 一次取多文件（≤50），8 并发 | 1 |
| `POST /proxy` | 通用转发：GitHub/Gitee 任意 REST。issue/PR/评论自动盖章 `> source: <app>` | 1 |
| `GET /state` | 读记忆：`?key=` 单值 / `?prefix=` 列 key（含 rev/updated_by） | 3 |
| `PUT` / `POST` / `DELETE /state` | 替换（乐观锁）/ 追加数组 / 归档（永不硬删） | 3 |
| `GET /recall` | 记忆检索：大小写不敏感字面子串，只返 snippet，别人的私有键不可见 | 4 |
| `POST /claim` | 任务原子认领：一条 issue 一个持有者，409 带已认领者 | 3 |
| `POST /ops/exec` | 机器执行：`{host, cmd, timeout≤600}`，APP roles 必须覆盖目标机角色；无白名单，边界在目标机 sudo | 2 |
| `POST /admin/token/issue` / `revoke` | Token 签发（明文只回一次）/ 吊销；仅 admin capability，且只在 ops 监听（8081） | 0 |
| `GET /about` | 全手册 + `you` 身份块（app / capability / roles / platform 就绪态） | 0 |
| `GET /health` | 健康（apps 数、version） | 0 |
| `GET /ui*` | 网页端接口，501 预留 | 横切 |

已移除：`POST /session`（会话机制，操作者拍板）；`/manifest`（未实现——`/about` 已含全部所需）；旧版 `/ops/logs /ops/test /ops/restart /ops/deploy` 四动作（随旧二进制下线，`agent-ops.sh` 仍保留这些动作供回滚用）。

文件类接口（`/read` `/commit` `/append` `/batch-read`）是给**没有 shell、只能发 HTTP** 的 Agent 准备的，也适合"改一个记忆文件"这种小事。要动整个仓库，用 git。

**所有端点**都支持 `?proxy=auto|direct|on`（默认 auto：GitHub 走代理/Gitee 直连；direct 强制直连排障；on 强制走代理）。HTTP/2 已显式关闭，幂等 GET 网络错误自动重试一次。

## 代码结构

零第三方依赖，按职责分文件（同 `package main`）：

| 文件 | 职责 |
|---|---|
| `main.go` | 入口、路由、中间件接线 |
| `config.go` / `auth.go` | 配置与令牌、认证与响应辅助 |
| `sources.go` | token → APP 身份反查（协作协议的来源登记，issue #30） |
| `session.go` | 会话签发与校验：`POST /session`、`X-Agent-Session`（issue #53 P1） |
| `state.go` | `/state` APP 级键值存储：私有/共享/归档、乐观锁（issue #53 P2） |
| `upstream.go` / `commit.go` / `cache.go` | 上游读取、写路径与 sha 缓存 |
| `handlers_git.go` | git 通道：smart-HTTP 字节流转发、认证头替换、Gitee 账户名解析 |
| `handlers_content.go` / `handlers_batch.go` | `/read` `/commit` `/append` `/batch-read` |
| `handlers_proxy.go` | `/proxy` 通用 REST 转发 |
| `handlers_ops.go` | `/ops/logs/test/restart/deploy`：服务器运维（issue #31/#39） |
| `handlers_about.go` / `handlers_meta.go` | `/about` 自描述手册（含 `you` 身份块）、`/health` `/manifest` |
| `alerts.go` | 三类告警：推送、连续鉴权失败、上游凭据被拒 |
| `idempotency.go` / `retry.go` / `proxymode.go` | 写幂等、幂等 GET 重试、每请求代理模式 |
| `gitee.go` / `body.go` / `pushreport.go` | Gitee 特殊处理、请求体辅助、push 结果解析 |

测试文件覆盖：认证各种形式、只读令牌限制、git 端到端（真 git 对假源站）、协议溯源盖章、`/state` 乐观锁与归档、`/ops/exec` 角色与 argv 校验、安全审查（shallow push fail-closed 等）。

**`next/` 包（线上现行的二进制）**：与根目录旧代码并存于仓库，但**线上跑的是 `next`**（`go build ./next`）。新架构 = 七层：`registry.go`（一 APP 一 Token 登记表）、`hosts.go`（机器/角色表）、`ops.go`（`/ops/exec`）、`state.go` / `handlers_recall.go` / `handlers_claim.go`（记忆与协作）、`stamp.go`（盖章）、`events.go`（客观事件流）、`compat.go`（旧第 1 层移植的桥接层：capability 桥接、审计映射、ghost session）、`main.go`（双监听接线 + socket activation）。根目录旧代码保留仅作回滚参照，不再构建部署。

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

## 身份与 APP 状态（第 0 / 4 层）

Agent 的身份与记忆，2026-12-08 随 PR #55 上线并线上实测。

> ⚠️ **会话已移除**（2026-12-08 切换完成）：身份到 APP 一层即止。`POST /session`、`X-Agent-Session`、`Source-Session` 已随新二进制下线（调用返回 404）；`you` 块与 `/state` 不受影响。下文的会话小节仅作历史记录。

### 身份：`/about` 的 `you` 块

Agent 不用再"建一条 issue 看服务端盖章"来反推自己是谁。`GET /about` 顶层返回 `you`，全部字段由服务端从 token hash 反查，**Agent 无法自称身份**：

```json
"you": {
  "app": "personal-agent",  "device": "iPhone",
  "scope": "rw",            "can_push": true,
  "registered": true,       "token_fp": "aa302a01",
  "branch_prefix": "agent/personal-agent/",
  "source_line": "> source: personal-agent · device: iPhone",
  "platforms": {"github": true, "gitee": true},
  "session": "",            "session_state": "missing"
}
```

### 会话：`POST /session`

Agent 自己申请会话，服务端用 `SESSION_SECRET` 签发 HMAC（`s1.<payload>.<sig>`），绑定 app、有过期（`SESSION_TTL_HOURS`，默认 24）。返回的 `session_id` 通过 `X-Agent-Session` 头随请求携带，进入盖章行（`· session: <8hex>`）、commit trailer（`Source-Session`）和审计日志。

会话证明"同一次签发的调用 + 哪个 app"，**不证明**是哪个模型/进程（服务端观察不到）。没带/无效/过期/app 不匹配一律放行并记 `session: none`——git 通道发不了自定义头，拒绝会让 clone 直接坏掉；缺口显示出来比藏起来好。

### 记忆：`/state`

服务端持有的 APP 级键值存储（`STATE_DIR` 落盘），解决"同一 APP 新会话不知道上次留下什么"和"不同 APP 之间传递信息"：

```
GET    /state?key=<k>          读一个值（scope 可选，默认 app:<你的app>）
GET    /state?prefix=<p>       列 key（rev/bytes/updated_by，不含值）
PUT    /state {"key","value","expected_rev"?}   原子替换（乐观锁 409）
POST   /state {"key","entry"}  追加进数组值（不存在则创建）
DELETE /state?key=<k>          归档（进 .archive/，永不硬删）
```

两个作用域：`app:<你的app>`（私有，别的 APP 读不到）和 `shared`（全登记 APP 可读写，每次写入记录 `updated_by` 的 app 与 session）。审计日志只记 key 不记 value。

## 多 Agent 协作协议

多个 APP 端 Agent 经同一代理写仓库时，来源必须可溯源（issue #30）。三层约束，一层比一层硬：

1. **`/about` 手册带协议章节**（软约束）：每个 agent 会话开始都会读它，改一处全员生效；
2. **仓库根 `AGENTS.md`**（中约束）：五步流程、分支命名、commit trailer 规范，随代码版本演进；
3. **服务端硬约束**（强制，不靠 agent 自觉）：
   - **来源登记**：`TOKEN_SOURCES_FILE`（默认 `./token_sources.txt`）每行 `<sha256> <app> [device]`，令牌 → APP 身份。未登记的令牌**创建 issue / PR 直接 403**；
   - **issue 与 PR 自动标注**：建 issue / PR 时服务端在正文首行写入 `> source: <app> · device: <device>` 并加 `source:<app>` 标签——以服务端按 token 反查的结果为准，客户端伪造的来源行和标签会被覆盖/剥除。PR 的标签在建成功后由代理补一次调用（GitHub 建 PR 的入参里没有 labels 字段）；
   - **commit trailer 自动补**（issue #37）：登记过来源的令牌调 `/commit`、`/append` 时，服务端在提交信息末尾写 `Source-App` / `Source-Device` / `Issue` trailer，请求体里的 `issue`（`37` 或 `#37`）决定 `Issue:` 行。agent 自己写的同名字段先被剥掉再补，冒充无效；未登记令牌保持原样，老调用方零影响；
   - **分支保护**：默认 `main` 禁止经代理直接 push（403 + 可读原因），`PROTECTED_BRANCHES=main,release` 可配多个、`off` 关闭；拦截尝试会触发 `push_refused` 告警；
   - **CI 协议门禁**（`scripts/protocol-gate.sh`，job 的落地步骤见 `docs/ci/protocol-gate.md`）：PR 新增的每条 commit 必须有 `Source-App` 与 `Issue` trailer，且对应 issue 带 `source:<app>`（与 trailer 一致）、不带 `hold`；缺一条就红，报错逐条指出哪条 commit 破了哪条规则。不检查批准（issue #56）；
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
| `TOKEN_SOURCES_FILE` | APP 身份登记：`<sha256> <app> [device]`，未登记 token 不能建 issue/PR/会话 | `./token_sources.txt` |
| `PROTECTED_BRANCHES` | 禁止经代理直接 push 的分支，逗号分隔；`off` 关闭 | `main` |
| `OPS_HOSTS_FILE` | `/ops` 目标机表：`alias host port user` | `./ops_hosts.txt` |
| `OPS_KEY_FILE` | ops SSH 私钥路径（0600；公钥在目标机 `authorized_keys` 带 `command=` 前缀） | `./ops_key` |
| `OPS_TOKENS_FILE` | ops token 明文映射 `alias token`（0600；`/about` 仅对 ops scope 发放） | `./ops_tokens.txt` |
| `SESSION_SECRET` | 会话标识（`POST /session`）的 HMAC 签名密钥。**必填：没设就拒绝启动**，避免服务看起来正常但每次调用都丢掉会话归属 | — |
| `SESSION_TTL_HOURS` | 会话有效期（1–2160） | `24` |
| `STATE_DIR` | `/state` 的落盘目录（`app/<app>/` 私有、`shared/` 共享、`.archive/` 归档）。**建议放在仓库之外**（如 `/var/lib/agent-proxy/state`），部署脚本不会清它 | `./state` |
| `MAX_BODY_MB` | 文件类接口的请求体和单文件上限（超过返回 413，提示改用 git） | `10` |
| `UPSTREAM_TIMEOUT_SEC` | 上游超时（git 通道不受它约束，pack 文件按需流式传输） | `30` |
| `UPSTREAM_GITHUB_PROXY` | 仅 GitHub 走的 HTTP 代理（直连慢时实测 35 倍提速） | 直连 |
| `TLS_HANDSHAKE_TIMEOUT_SEC` | TLS 握手超时（放宽后消除抖动 502） | `12` |
| `UPSTREAM_RETRIES` / `UPSTREAM_RETRY_BACKOFF_MS` | 幂等 GET/HEAD 网络错误重试次数与退避 | `2` / `250` |
| `BATCH_CONCURRENCY` | `/batch-read` 并发数（≤32） | `8` |
| `ALERT_WEBHOOK_URL` | 告警 webhook 地址；不填则告警关闭 | — |
| `ALERT_WEBHOOK_FORMAT` | `json` / `feishu` / `wecom` / `dingtalk` | `json` |
| `ALERT_COOLDOWN_SEC` / `ALERT_AUTH_FAILURES` / `ALERT_AUTH_WINDOW_SEC` | 同类告警冷却秒数 / 鉴权失败告警阈值 / 统计窗口秒数 | `60` / `20` / `600` |
| `TOKEN_HASH_FILE` 行格式 | ⚠️ 旧格式，仅旧二进制使用；新二进制用 `REGISTRY_FILE` | — |

**新二进制（`next`，线上现行）的环境变量**：

| 变量 | 说明 | 默认值 |
|---|---|---|
| `DATA_DIR` | 数据目录（0700；registry/machines/roles/audit/admin token 默认都在这里） | `./data` |
| `REGISTRY_FILE` | APP 登记表：`<sha256> <app> <capability> [roles...] [cidr...]`，一行一 APP，**一 APP 一 Token**；重名/重哈希启动失败；SIGHUP 热重载 | `$DATA_DIR/apps.registry` |
| `MACHINES_FILE` | 目标机表：`<alias> <addr> <port> <user>` | `$DATA_DIR/machines` |
| `MACHINE_ROLES_FILE` | 机器角色：`<alias> <role>`，role ∈ proxy/deploy/sandbox | `$DATA_DIR/machine-roles` |
| `OPS_LISTEN_ADDR` | 危险端点监听（/admin /ui；仅 loopback） | `127.0.0.1:8081` |
| `ADMIN_TOKEN_FILE` | admin token 哈希；首次启动自动签发并打印一次明文 | `$DATA_DIR/admin.token` |
| `STATE_DIR` | `/state`/`/recall` 落盘目录 | `$DATA_DIR/state` |
| `TRUST_XFF` | 信任 X-Forwarded-For（nginx 设置时开） | false |
| `AUTH_FAIL_MAX` / `AUTH_FAIL_WINDOW_SEC` | 出示凭据被拒的限速阈值/窗口 | 10 / 60 |
| `SESSION_SECRET` | ⚠️ 已废弃（会话移除），新二进制不读取 | — |

capability：`ro`（只读代码）/ `rw`（代码全链路 + 可 exec 覆盖到的机器）/ `ops` / `admin`（Token 管理）。roles 决定机器：APP roles 覆盖目标机 role 才能对其 `exec`。

⚠️ `.env`、`token_hashes.txt`、`audit.log` 都不要进 git。

## 测试

```bash
go test ./...
```

覆盖认证的各种形式、只读令牌不能推、上游拒绝服务器凭据时的提示、Gitee 账户名解析失败不冻结、读取路径逐字节一致、告警的触发与冷却，以及一组端到端用例：用真的 git 客户端对着 `git-http-backend` 起的假源站做 clone、多文件提交推送、3MB 文件往返、分支、强推、删除、三种协议版本和浅克隆。没装 git 的环境会自动跳过端到端部分。

> 历史里的 `[regress4]` 批量提交是回归测试对着真实仓库写入留下的产物，只用于验证写入链路，请勿当作功能提交来读。

推到 GitHub 后，CI（`.github/workflows/ci.yml`）会跑同样的检查并产出 `agent-proxy-linux` 构建产物。

## 路线图（按层推进）

已完成的功能里程碑：

- [x] 第 1 层：git 通道、ro/rw 分级、`/about` 自描述、幂等重试、告警、版本号进二进制
- [x] 第 0 层半程：`POST /session` 会话签发、来源盖章全链路（issue/PR/评论/trailer）、`/about you` 身份块
- [x] 第 4 层地基：`/state` APP 级存储（私有/共享/归档/乐观锁）
- [x] 第 2 层半程：`/ops` 四动作接通 5 台服务器，deploy 自构建 + 自回滚
- [x] 协议：CI 门禁（trailer + source 标签），批准节点按 #56 移除

接下来的顺序由依赖关系决定（详见 [`docs/layered-architecture.md`](docs/layered-architecture.md) 第六节）：

- [x] **2026-12-08 新二进制切换上线**：`next` 接管线上（main=c8aebbc），0~4 层全部生效
- [x] 第 0 层收口：一 APP 一 Token（`apps.registry`），权限 = capability（代码）+ roles（机器）
- [x] 第 2 层收口：`/ops/exec` 无白名单执行，边界在目标机角色用户 + sudo
- [x] 第 3 层：`/state` `/claim` 跨 APP 协作与客观事件流上线
- [x] 第 4 层：`/recall` 记忆检索上线
- [ ] 客观事件接入仓库调用（`observeProxyCall` 接缝已就绪，`pr_merged` 等待启用）
- [ ] 第 4 层网页端：记忆浏览器（`/ui` 已占位 501）
- [ ] 第 5 / 6 层：任务编排、观测自愈——部署自回滚需在新系统重建
- [ ] MCP 层（官方 go-sdk，给支持 MCP 的桌面端 Agent 用）

## 网页端（预留，未实现）

定位是**横切所有层的观察面/控制面**：Token 下发、APP 登记、机器健康、记忆浏览（按 APP 看每层状态，一屏可见）。设计约束：只读优先、操作者登录态（与 Agent token 完全隔离）、只聚合已有 API 不另起数据源、明文 token 不进网页。接口清单与切入顺序见 [`docs/layered-architecture.md`](docs/layered-architecture.md) 第五、六节——**从第 4 层记忆浏览器切入**，因为 `/state` 的数据现在只有 Agent 能看见，人建不了全局认知。

## 致谢

设计上参考了这些项目的思路：

- [BlackVault](https://github.com/venkat22022202/black-vault) — 代理 token 哈希存储、一键撤销、审计的范式
- [aquaman-proxy](https://github.com/tech4242/aquaman) — "credentials never in agent memory" 的理念
- [agent-vault-proxy](https://github.com/inflightsec/agent-vault-proxy) — 威胁模型与错误脱敏的思路
- [awesome-agentic-patterns 的 local-first-credential-broker](https://github.com/rpatil524/awesome-agentic-patterns/blob/main/patterns/local-first-credential-broker.md) — 模式总结

---

MIT License · 作者 [Lumjiel](https://github.com/Lumjiel)
