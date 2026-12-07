# /ops 服务器访问设计（#31 中庸方案）

> 状态：设计稿，待杰哥确认后实现。
> 前提修正：#31 原假设"代理机持钥 → SSH → 另一台服务器"。实际有多台服务器，
> 代理只在其中一台（nj-1）。SSH 是真实的跨机通道，但按简单原则不做复杂权限模型。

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
  POST /ops/logs  {host:"bj-1", lines:50}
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

例：`a1b2...:ops:bj-1`。解析时把 `host_alias` 存进 token 元数据；`/ops` 调用时若 `req.host != token.host` → 403。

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
nj-1    119.45.122.221         22222 root
bj-1    43.143.247.135         22222 root
gy-1    59.80.54.14            22    root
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
  logs)    [ $# -ge 3 ] || { echo "usage: logs <lines> <rid>"; exit 2; }
           LINES="$2"; RID="$3"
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
{"ts":"...","rid":"a1b2c3","source_app":"personal-agent","host":"bj-1","action":"logs","params":{"lines":50},"exit_code":0,"duration_ms":830,"token_fp":"aa302a01"}
```

服务器侧 `/var/log/agent-ops.log`：

```json
{"ts":"...","rid":"a1b2c3","source_app":"personal-agent","action":"logs","exit":0}
```

`source_app` 怎么到服务器？两处来源：
1. 代理把 `source_app` 作为 payload 的一部分传给脚本（脚本日志里记）——但 agent 不可信，它可能伪造；
2. **权威做法**：服务器按 SSH key 的 comment 或 `command=` 里的固定值记——但只有一个 key，区分不了 app。

**决定**：服务器侧日志的 `source_app` 由代理传（可信，因为走的是代理签发的 SSH 命令，agent 接触不到）。双侧 `request_id` 相同即可对账：`grep a1b2c3` 两边都能查到。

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

**试点**：一台服务器（待定，建议 `bj-1`）+ 两个只读动作（`logs`、`test`）+ 一个 ops token。

验收：

1. 无 token 调 `/ops/logs` → 401
2. 普通 rw token 调 `/ops/logs` → 403
3. ops token（绑 bj-1）调 nj-1 → 403
4. ops token 调 `logs 50 bj-1` → 200，返回真实 journalctl 末 50 行
5. `logs 999` → 400（超范围）
6. 直接 `ssh -i ops_key root@bj-1 'cat /etc/shadow'` → 只执行 agent-ops.sh，报 unknown action，看不到 shadow
7. 代理侧与服务器侧用同一 `request_id` 查到对应日志
8. `kill -HUP` 后 host 表与 token 表同步刷新

## 十、后续阶段（不阻塞当前试点）

- 第二阶段：开 `deploy` / `restart`（带 ref 校验 + 失败回滚）
- 进阶：SSH CA 短期证书（每请求签发 15 分钟证书，token 泄露最多 15 分钟窗口）
- 横向：按 app 拆不同 SSH key + 不同 forced command 脚本

---

设计原则一句话：**代理只做鉴权和传话，边界在服务器的 SSH forced command 里——加能力只改一个脚本，代理代码零改动。**
