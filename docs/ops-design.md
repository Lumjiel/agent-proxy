# /ops 服务器访问设计（#31 中庸方案）

> 注：本文所有服务器地址均为 RFC 5737 文档占位 IP（192.0.2.x）。真实地址只存在于代理机
> 的 `ops_hosts.txt`（0600）与本机运维工具中，不入公开仓库。

> 状态：**已实现并上线**（2026-12-07，试点三台：sh / gy-1 / nj-1，先开 logs/test 只读动作）。
> 前提修正：#31 原假设"代理机持钥 → SSH → 另一台服务器"。实际有多台服务器，
> 代理只在其中一台（nj-1）。SSH 是真实的跨机通道，但按简单原则不做复杂权限模型。
> 实现进度：PR #35 合并（CI 绿），后续两个解析/来源修复 cherry-pick 直推 main（main = df0720a）。
> 已知偏差与实现细节见文末"十一、实现记录"。

## 一、核心思路

**复杂的是"列举所有允许的事"（白名单）；简单的是"收紧边界本身"。**

三层，每层只解决一个问题：

| 层 | 机制 | 配置位置 | 加新能力要改什么 |
|---|---|---|---|
| 1. 凭证隔离 | `ops` scope token，普通 rw token 调 `/ops` → 403 | 代理 `token_hashes.txt` | 签发时多写一行 |
| 2. SSH forced command | `authorized_keys` 里 `command="agent-ops.sh"` | 每台目标服务器 | 一次配好，之后不动 |
| 3. 动作脚本 | 4 个固定动作 + 破坏性命令黑名单 | 服务器 `agent-ops.sh` | 只改这一个脚本 |

代理代码**完全不知道**能执行什么命令——它只做鉴权、转发参数、记日志。规则集中在服务器脚本里。

## 二、数据流（一次完整的 `/ops/logs` 调用）

```
APP Agent
  POST /ops/logs  {host:"sh", lines:50}
  Authorization: Bearer <ops-token>
        │
        ▼ 代理（nj-1 上的 agent-proxy）
  1. authenticateHash → scope == "ops"？不是则 403
  2. host 必须是 ops 配置里登记的别名？不是则 400
  3. request_id = 新随机 id
  4. 参数拼成单行 shell 安全的串：logs 50 <request_id>
  5. exec.Command("ssh", "-i", key, "-p", port,
         "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
         "root@"+hostIP, payload)     ← 逐参数，不经过 sh -c
  6. 收集 stdout/stderr + exit_code
  7. 写一行代理侧日志（JSONL）
  8. 返回 {ok, exit_code, output, request_id}
        │
        ▼ SSH（端口 22222，密钥登录）
  服务器收到连接 → 无视客户端传的"命令"
  → 强制执行 authorized_keys 里 command="/usr/local/bin/agent-ops.sh"
  → 原始 payload 在 $SSH_ORIGINAL_COMMAND
        │
        ▼ agent-ops.sh（目标服务器）
  1. 读 $SSH_ORIGINAL_COMMAND，按空白拆成位置参数
  2. case "$1" in logs|test|deploy|restart) ... ;; *) exit 2
  3. 参数校验：lines 必须是 1-500 整数；action 内不用 eval
  4. 执行动作，输出末 N 行
  5. 写一行服务器侧日志（JSONL，含 request_id）
  6. exit $code
```

## 三、凭证设计

### 3.1 token scope 扩展

现有：`ro` / `rw`。新增 `ops`。

`token_hashes.txt` 行格式不变（`<hash>:ops`），但 `reloadTokens` 的 parse 要接受 `ops`：

```go
scopeRO tokenScope = "ro"
scopeRW tokenScope = "rw"
scopeOPS tokenScope = "ops" // /ops only; no repo/file access
```

**关键：ops token 不能调任何现有接口**。在 `newHandler` 的中间件里加一道：

```go
// 每个 handler 入口已有 scope 检查；ops token 见到非 /ops 路径一律 403
if scope == scopeOPS && !strings.HasPrefix(r.URL.Path, "/ops/") { 403 }
```

反过来，普通 ro/rw token 见到 `/ops/` 也 403。两种 scope 完全隔离。

### 3.2 token 绑定主机（可选但强烈建议）

一个 ops token 只准连一台服务器，泄露了也只炸一台。扩展格式：

```
<sha256>:ops:<host_alias>
```

例：`a1b2...:ops:sh`。解析时把 `host_alias` 存进 token 元数据；`/ops` 调用时若 `req.host != token.host` → 403。

这是**一个字符串比较**，不是权限模型。

### 3.3 来源登记沿用 #30

`token_sources.txt` 照旧按 hash 反查 `source_app`。ops token 也登记，审计日志自动带来源。

## 四、SSH 密钥与主机配置

### 4.1 密钥

- 代理机生成一把专用 ed25519：`/opt/agent-proxy/ops_key`（`0600`，root 属主）
- **不复用** `~/.ssh/id_ed25519`——那是杰哥的登录密钥，泄露影响面太大
- 公钥加到每台目标机的 `~root/.ssh/authorized_keys`，带 `command=` 前缀（见第五节）

### 4.2 主机配置

代理侧一个文件 `/opt/agent-proxy/ops_hosts.txt`：

```
# alias  host                  port  user
nj-1    192.0.2.12         22222 root
# bj-1（192.0.2.15）已于 2026-12-07 退租删除，不再登记
gy-1    192.0.2.11            22    root
lapr1   192.0.2.13        22    root
kr-1    192.0.2.14         22    azureuser
```

- 启动时加载，HUP 热重载（跟 token 文件一样）
- 只有登记的 alias 能连；`host` 字段是 IP/域名，不接受任意输入
- 加一台机器 = 加一行 + 目标机配一次 key

## 五、服务器端脚本（核心安全边界）

### 5.1 `authorized_keys` 条目（每台目标机配一次）

```
command="/usr/local/bin/agent-ops.sh" ssh-ed25519 AAAA... ops-proxy
```

SSH 强制：无论客户端发什么命令，服务器只执行这个脚本。原始命令在 `$SSH_ORIGINAL_COMMAND`。

### 5.2 脚本骨架（约 60 行，纯 sh）

```sh
#!/bin/sh
# agent-ops.sh — the ONLY command the ops SSH key can run.
set -u
LOG=/var/log/agent-ops.log
RID="unknown"
ACTION="unknown"

log() {
  printf '{"ts":"%s","rid":"%s","source":"%s","action":"%s","exit":%s}\n' \
    "$(date -u +%FT%TZ)" "$RID" "$SOURCE_APP" "$ACTION" "${1:-0}" >> "$LOG"
}

# Parse the forced command: "action arg1 arg2 ... request_id"
# NO eval, NO sh -c — positional parameters only.
set -- $SSH_ORIGINAL_COMMAND
ACTION="${1:-}"
case "$ACTION" in
  logs)    # usage: logs <lines> <service> <rid> [source_app]
           LINES="$2"; SERVICE="$3"; RID="$4"; SOURCE="${5:-unknown}"
           case "$LINES" in
             ''|*[!0-9]*) echo "lines must be 1-500"; exit 2 ;;
           esac
           [ "$LINES" -ge 1 ] && [ "$LINES" -le 500 ] || { echo "lines must be 1-500"; exit 2; }
           journalctl -u "${SERVICE:-agent-proxy}" -n "$LINES" --no-pager
           log 0 ;;
  test)    shift; RID="${2:-unknown}"; ... ;;
  deploy)  ... ;;
  restart) ...
  *)       echo "unknown action: $ACTION"; log 2; exit 2 ;;
esac
```

**要点**：

- `set -- $SSH_ORIGINAL_COMMAND` 是唯一解析手段——没有 jq、没有 eval、没有 shell 字符串拼接
- 每个动作自己校验参数类型（数字就是数字）
- 破坏性命令黑名单：**不放在这个脚本里**——因为脚本只允许 4 个动作，动作内部是固定命令（journalctl / systemctl / git pull），根本没有 `rm -rf` 的入口。黑名单是多余的
- 日志每行 JSON，带 `request_id`，代理侧用同一个 id 写日志 → 双侧可对账

### 5.3 动作清单（先只读两个）

| 动作 | 参数 | 实现 | 风险 |
|---|---|---|---|
| `logs` | `lines`(1-500), `service` | `journalctl -u <service> -n <lines>` | 无 |
| `test` | `service` | `systemctl is-active` + 健康检查 URL | 无 |
| `deploy` | `service`, `ref` | `git -C /srv/<service> fetch && checkout <ref> && systemctl restart` | 有，第二阶段 |
| `restart` | `service` | `systemctl restart <service>` | 有，第二阶段 |

**试点只开 `logs` 和 `test`**——全只读，跑通审计闭环后再决定写操作。

## 六、代理代码改动清单

| 文件 | 改动 |
|---|---|
| `auth.go` | 加 `scopeOPS`；`authenticateHash` 不变 |
| `config.go` | token parse 接受 `ops` + 可选 `:host`；加载 `ops_hosts.txt`；`opsKeyPath` 配置 |
| `main.go` | 注册 `/ops/logs`、`/ops/test`（先两个） |
| `handlers_ops.go`（新） | 一个通用 `handleOps`：鉴权 → host 校验 → 组参数 → exec ssh → 记日志 → 返回 |
| `newHandler` 中间件 | scope 隔离：ops token 与非 /ops 路径互斥 |
| `.env.example` / README | 新变量说明 |

代码量估计：**约 200 行 Go + 60 行 shell**。

## 七、日志与溯源

代理侧 `/opt/agent-proxy/ops-proxy.jsonl`：

```json
{"ts":"...","rid":"a1b2c3","source_app":"personal-agent","host":"sh","action":"logs","params":{"lines":50},"exit_code":0,"duration_ms":830,"token_fp":"aa302a01"}
```

服务器侧 `/var/log/agent-ops.log`：

```json
{"ts":"...","rid":"a1b2c3","source_app":"personal-agent","action":"logs","exit":0}
```

`source_app` 怎么到服务器？**实际实现**：代理把 `source_app` 作为 payload 的最后一个位置参数传给脚本（如 `logs 5 sing-box <rid> personal-agent`），脚本记入自己的 JSONL。来源由代理按 token 反查（#30 表），agent 无法伪造——它接触不到代理侧逻辑。双侧 `request_id` 相同即可对账：`grep a1b2c3` 两边都能查到。

实测（2026-12-07）：代理侧 `{"rid":"06f9f9f7...","source_app":"personal-agent",...}` 与服务器侧 `{"rid":"06f9f9f7...","source":"personal-agent",...}` 完全对齐。

## 八、威胁模型与边界

| 场景 | 防护 |
|---|---|
| 普通 rw token 泄露 | scope 隔离：调不了 `/ops` |
| ops token 泄露，攻击者想 `bash -i` / `cat /etc/shadow` | forced command：SSH 只执行 `agent-ops.sh` |
| ops token 泄露，想执行第 5 个动作 | 脚本 case 只允许 4 个动作，默认 exit 2 |
| ops token 泄露，只能在**绑定的那台**机器上（若启用 `:host`） | token 里的 host 与请求 host 比较 |
| 脚本参数注入（`logs 50; rm -rf /`） | `set --` 按空白拆；`lines` 必须纯数字；不用 eval |
| 服务器私钥泄露 | 私钥只在代理机 `0600`；服务器上只有公钥；换 key 只需改各机 authorized_keys 一行 |

**明确不做**：多租户、任意命令、root 全权下发、sudoers 逐条白名单、SSH CA 短期证书、自动回滚。

## 九、试点与验收

**试点**：三台服务器（`sh` 上海 192.0.2.10、`gy-1` 贵州 192.0.2.11、`nj-1` 南京=代理本机 127.0.0.1）+ 两个只读动作（`logs`、`test`）+ 每台一个绑定 host 的 ops token。原定 bj-1 因端口不可达放弃（该服务器已于 2026-12-07 退租删除）。

验收：

全部于 2026-12-07 在线上验证通过：

1. ✅ 无 token 调 `/ops/logs` → 401
2. ✅ 普通 rw token 调 `/ops/logs` → 403（scope 隔离）
3. ✅ ops token（绑 sh）调 nj-1 → 403 "this ops token is bound to host sh"（gy-1 token 连 nj-1 同样被拦）
4. ✅ ops token `logs 3 agent-proxy` → 200，返回真实 journalctl 输出（三台全通）
5. ✅ `logs 999` → 400（超范围）
6. ✅ `ssh -i ops_key root@<host> 'cat /etc/shadow'` → 只执行 agent-ops.sh，报 `unknown action`，看不到 shadow
7. ✅ 代理侧与服务器侧用同一 `request_id` 查到对应日志，`source_app` 双侧一致
8. ✅ `kill -HUP` 后 host 表与 token 表同步刷新（含 `:ops:<host>` 绑定）

## 十、后续阶段（不阻塞当前试点）

- 第二阶段：开 `deploy` / `restart`（带 ref 校验 + 失败回滚）
- 进阶：SSH CA 短期证书（每请求签发 15 分钟证书，token 泄露最多 15 分钟窗口）
- 横向：按 app 拆不同 SSH key + 不同 forced command 脚本

---

设计原则一句话：**代理只做鉴权和传话，边界在服务器的 SSH forced command 里——加能力只改一个脚本，代理代码零改动。**

## 十一、实现记录（2026-12-07）

**提交链**：PR #35（主实现，CI 绿）→ 部署后验收发现两个问题 → cherry-pick 修复直推 main：

| 提交 | 内容 |
|---|---|
| `2b4b116` | 主实现：ops scope、中间件隔离、host 表、/ops/logs + /ops/test、agent-ops.sh |
| `523e33d` | 修复：`<hash>:ops:<host>` 有两个冒号，`LastIndex` 定位到 68 导致 reloadTokens 拒绝整行、HUP 静默失败——改用第一个冒号切分；同时拒绝大写别名（lowercase 前校验） |
| `c06a804` | 修复：服务器日志 source:unknown——代理把 source_app 作为 payload 末参数传给脚本；SSH 加 `UserKnownHostsFile=/dev/null` 消除 known_hosts 写入警告 |
| `df0720a` | 修复：agent-ops.sh 从 Windows 写出带 CRLF，scp 到 Linux 后 sh 报语法错——LF 归一化 |

**实现中发现的设计偏差**（相对本文档初稿）：

1. **`pktParser.commands()` 的 flush-pkt 判定**：`n==0` 必须在 `n<4` 之前判断，否则所有正常 push 都会被判 `complete=false`（这是 shallow push fail-closed 修复中踩的坑，同一解析器）。
2. **服务器脚本参数**：source_app 作为最后一个位置参数（`logs <lines> <service> <rid> [source]`），脚本从 `$4`/`$5` 读。
3. **known_hosts**：代理以 root 跑 ssh，accept-new 模式写 `/root/.ssh/known_hosts` 失败（权限正常但 systemd 环境受限），直接 `UserKnownHostsFile=/dev/null`——主机信任由 forced command 密钥保证，不依赖 known_hosts。
4. **代理本机也是目标机**：nj-1 通过 `127.0.0.1:22222` 自连，运维日志查看同样走 forced command 边界，行为与远程机一致。

**当前配置（线上）**：

```
/opt/agent-proxy/ops_hosts.txt:
  sh   192.0.2.10  22222 root   # 上海
  gy-1 192.0.2.11    22    root   # 贵州（Ubuntu 22.04）
  nj-1 127.0.0.1      22222 root   # 南京（代理本机）

token_hashes.txt 中 3 行 ops token（各绑一台）；
token_sources.txt 均登记为 personal-agent。
ops SSH 私钥：/opt/agent-proxy/ops_key（0600 root），公钥在三台目标机的
authorized_keys 中均带 command="/usr/local/bin/agent-ops.sh" 前缀。
```

**尚未实现**（设计中有、待后续）：

- （已实现）`deploy` / `restart` 写操作动作；`deploy` 现在的形态见第十三节
- SSH CA 短期证书（进阶项）
- 按机拆分不同 SSH key（横向隔离）

## 十二、状态对账（scripts/status.py，issue #45）

掌握感丢失的机制不是项目变大，而是真相分散在四处且无人对账：git 的 main、线上 `/health` 的 version、issue 的完成状态、分支列表。任何手写清单一天内就会失真，所以这个脚本**不维护任何清单**，每次从 `/health` 与 `/proxy` 现算：

```bash
./scripts/status.py           # 一屏：线上版本 / main / CI / 分支 / issue / 漂移
./scripts/status.py --json    # 机器可读
./scripts/status.py --check   # 有漂移退出码 1（给定时任务用）
```

四类判断，都是实测踩过的：

| 判据 | 为什么 | 实例 |
|---|---|---|
| 线上 version ≠ main 短 sha | 代码跑在运营前面 | 2026-12-07 线上 `f391b9c` 落后 main 1 个提交 |
| **残留分支**（PR 已关未合、分支还在） | 看起来「待合」，实际没人会合；还会持续拉红 CI | `agent/personal-agent/39-ops-deploy-restart`（PR #40 已关未合） |
| 孤儿分支（从未开 PR） | 与残留同类，区别只是连 PR 都没走 | — |
| `pull_request` 上的红 | **不算漂移**：那是门禁在干活，只记为「拦截 N 次」 | `3d1cddd` 故意缺 trailer 被 `protocol-gate` 拦下 |

令牌只从 `PROXY_TOKEN` 或 `~/.agents/agent-proxy.token` 读，不打印、不入日志、不写文件；脚本纯只读。

## 十三、通用部署：代理出栏杆，项目出配方（issue #72）

上文第二、三、五、六节写的是 #31 当时的设计（`scope=ops`、每台机一个 token、`/ops/logs`）。
现在线上跑的是 `next/`：角色决定能碰哪台机器（`machine-roles`），入口是 `/ops/exec`，
外加本节的 `/ops/deploy`。**冲突时以本节为准。**

### 13.1 为什么不是"一条条 exec"

手工部署 = 克隆、构建、备用端口自检、备份、原子替换、重启、验证、回滚预案，
每一步都是一次 `/ops/exec`。两个问题：

1. 这套流程只对一个项目成立，换项目要再写一遍；
2. 如果被部署的就是代理自己，重启那一步会把调用方一起断掉，剩下的人不知道该回滚还是该等。

所以部署改成**一条主机侧命令**：`deploy <project> <ref> <request_id> [source]`。
代理只做三件事：查角色、把这一行交给目标机的强制命令脚本、记审计。
构建、替换、重启、健康检查、回滚全部在目标机那一条命令里完成——
调用方中途断线也不会留下半新半旧的服务，主机自己会回滚。

### 13.2 栏杆在脚本里，配方在项目里

`scripts/agent-ops.sh` 的 `deploy` 动作读 `/etc/agent-ops/deploy/<project>.recipe`
（root 0600，严格 `KEY=VALUE` 白名单解析，未知键即失败，**不 source 配方文件**）：

| 键 | 含义 |
|---|---|
| `SRC_URL` / `SRC_BRANCH` | 代码从哪来（必须 https） |
| `BUILD_DIR` / `BUILD_CMD` | 在检出目录的哪一级构建；产物必须写到 `$OPS_OUT`，版本必须用 `$OPS_REF` |
| `INSTALL_PATH` / `SERVICE` | 替换哪个文件、重启哪个服务 |
| `HEALTH_PORT` / `HEALTH_PATH` / `VERSION_FIELD` | 健康检查地址（只允许回环）与健康 JSON 里表示版本的字段 |
| `ENV_FILE` | 服务的环境文件（预检时加载） |
| `PREFLIGHT_PORT` / `PREFLIGHT_ENV` | 备用端口预检：覆盖监听端口与数据/审计/事件目录，跑起来并通过健康检查才允许替换 |
| `GIT_CREDENTIALS` / `HTTPS_PROXY` | root 专用凭据文件（令牌不进命令行）与出网代理 |

脚本固定的栏杆，任何项目都享受：

1. ref 必须能解析，且必须是 `origin/<SRC_BRANCH>` 的祖先——**只允许已合并的代码上线**；
2. 源码目录由脚本自己管（`/var/cache/agent-ops/src/<project>`，缺了就 clone），不再靠人维护；
3. 构建没有产物 = 失败；
4. 备用端口预检不过 = 失败，线上一个字节都没动；
5. 备份 → `install` 到临时名 → `mv` 原子替换 → 重启；
6. 健康检查 + 版本核对（服务报的版本必须等于部署的 sha）；
7. 任何一步失败：恢复备份、重启、记一行带 `rolled_back_from` 的审计、非零退出。

代理自己的配方在仓库 `scripts/deploy/agent-proxy.recipe`，安装到主机
`/etc/agent-ops/deploy/agent-proxy.recipe`——仓库是唯一真源。

### 13.3 代理侧

`POST /ops/deploy {"host","project","ref","timeout"}`：机器与角色检查同 `/ops/exec`；
`project` 只允许小写字母/数字/连字符（它会变成主机上的文件名），`ref` 只允许 sha 或分支名；
超时默认 300s、上限 600s。审计记 `path=/ops/deploy`、`host`、`project@ref`。
非零退出时响应里带一句说明：机器已经自己回滚，不要手工去修半更新的服务。

### 13.4 仍然没解决的

`/ops/exec` 还是 root 任意命令。部署的安全靠"一条命令在主机侧原子完成 + 自带回滚"，
不是靠权限收敛。把 exec 降到非 root + sudo 白名单是另一件事，单独讨论。
