# 第 2 层：服务器空间（issue #60）

第 2 层只回答一个问题：**一个 APP 能碰哪些机器、在这台机器上能做什么。**

## 一、三段绑定

```
APP ──有──> roles ──能碰──> 机器
roles ──决定──> 权限（在目标机上执行，代理不拦）
```

三件事分开存，改一件不影响另外两件：

| 事实 | 存在哪 | 改法 |
|---|---|---|
| APP 有哪些 roles | 代理的 `apps.registry`（`<sha256> <app> <capability> [roles...] [cidr...]`） | `POST /admin/token/issue`，或手改文件 + SIGHUP |
| 哪台机器是什么角色 | 代理的 `machine-roles`（`<alias> <role>`） | 手改文件 + SIGHUP |
| 一个角色能做什么 | **目标机**的系统用户 + sudo 规则 | 操作者登录目标机改，`visudo -c` 校验 |

令牌上**不写机器**。旧系统的 `hash:ops:<host>` 作废。

角色词表是封闭的三类：`proxy` / `deploy` / `sandbox`。写错角色在加载时就会失败并指出行号——一个拼错的角色看起来像授权、实际上什么都不给，必须在启动时炸掉。

## 二、角色 → 机器

```
nj-1   deploy
sh     deploy
kr-1   proxy
lapr1  proxy
gy-1   sandbox
```

机器的连接信息在另一张表 `machines`（`<alias> <addr> <port> <user>`）。两张表的校验规则：

- `machine-roles` 里出现 `machines` 里没有的别名 → 启动失败，指出行号；
- 同一台机器两行 → 启动失败（一台机器一个角色）；
- 角色不在词表里 → 启动失败；
- 任一张表解析失败时，SIGHUP 重载**保留正在运行的旧表**——写错一个字不会把所有人锁在门外。

收窄权限是紧急刹车之一：改 `machine-roles` + `SIGHUP`，立即生效，不用发版。

## 三、角色 → 权限（目标机侧）

| 角色 | 机器 | 系统用户 | sudo 范围 |
|---|---|---|---|
| `sandbox` | gy-1 | `agent` | 无密码 sudo **全部** |
| `deploy` | nj-1、sh | `deployer` | `systemctl`（**任意 unit**，不写死）、`docker`、`journalctl`、写服务目录；**禁止**改 sudo 规则、改 sshd、装内核模块 |
| `proxy` | lapr1、kr-1 | `proxyops` | 只 `systemctl restart` caddy / hysteria / xray + `journalctl`；不写文件、不部署 |

这三个用户和 sudo 规则由**操作者**在目标机上创建，Agent 没有权限做这件事。创建后用仓库里的自检脚本回答「这个用户实际能 sudo 什么」：

```sh
sudo -u deployer sh scripts/sudo-selfcheck.sh   # 全部 ok 才算合格
```

自检脚本只做 `sudo -n -l` 列规则，不执行任何东西；它检查 visudo / 写 sudoers.d / 重启 sshd / modprobe / insmod / 改 root 口令是否都被拒。

## 四、接口：`POST /ops/exec`

```json
{ "host": "gy-1", "cmd": "systemctl status sing-box", "timeout": 120 }
```

```json
{ "host": "gy-1", "role": "sandbox", "exit_code": 0, "stdout": "…", "stderr": "",
  "duration_ms": 143, "truncated": false, "timed_out": false, "request_id": "…" }
```

- 一次一条命令；`timeout` 上限 600 秒，不填默认 120；
- **不给交互式 stdin**——交互式命令会立刻失败而不是挂死；长任务由 Agent 自己 `nohup` / `tmux`；
- 输出每路（stdout / stderr）上限 1 MiB，超出截断并标 `truncated: true`；
- 超时：目标机用 `timeout -k 5` 杀整个进程组；代理侧另有一道兜底（超时 + 20 秒）杀自己的 ssh 进程组，返回 `timed_out: true`；
- 传文件：命令里带内容（`cat > f <<'EOF'`），不另开写文件接口；
- 角色不匹配 → **403**，错误里写清「你的 roles 是什么、这台机器属于哪个角色」；
- 需要 `ops` 或 `admin` capability。

命令以 base64 作为**单个位置参数**送到目标机的 forced-command 脚本，所以目标机的 `set -- $SSH_ORIGINAL_COMMAND` 不可能把它拆开或改写；目标机解码后交给 `sh -c` 一个参数执行（不是 eval，也不拼字符串）。

**代理里没有动作白名单，也没有命令黑名单，没有危险命令二次确认。** 边界在目标机的系统用户和 sudo 范围上；安全兜底靠四件事：角色用户 + sudo 范围、fail2ban + 认证失败限速 + 告警、nginx 一键 403、代理侧全量审计（Agent 改不到日志）。

生产机允许 Agent 自己 `git checkout` 任意 ref：「只部署已合并 + CI 过」不再由代理拦，正确性靠 CI 与快照回滚保证。

审计每条命令记录：`app`、`host`、`cmd` 原文、`exit_code`、`duration_ms`、输出字节数、是否超时。

## 五、危险端点走独立端口

`/ops/*`、`/admin/*`、`/ui/*` 只存在于 **ops 监听端口**（`OPS_LISTEN_ADDR`，默认 `127.0.0.1:8081`）；主端口（`LISTEN_ADDR`）上这三个前缀是 404。两边互不牵连：nginx 里写错一个 server 块，不会把执行命令的接口暴露到主入口上。

nginx 片段（证书复用现有那张）：

```nginx
server {
    listen 8443 ssl http2;
    server_name ops.ap.lumjiel.top;

    ssl_certificate     /etc/nginx/ssl/ap.lumjiel.top.pem;   # 复用主站证书
    ssl_certificate_key /etc/nginx/ssl/ap.lumjiel.top.key;

    location / {
        proxy_pass http://127.0.0.1:8081;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_read_timeout 700s;   # /ops/exec 最长 600s + 兜底
    }
}
```

一键刹车（改完 `nginx -t && systemctl reload nginx` 立即生效，主服务不受影响）：

```nginx
location / {
    return 403;
}
```

IP 白名单要真正生效，需要让代理相信 nginx 写的转发头：`TRUST_XFF=1`。不开这个开关时，代理只看 TCP 对端地址（也就是 127.0.0.1），白名单等于不限制——这是刻意的默认值：客户端自己写的 `X-Forwarded-For` 不能被当成事实。

## 六、令牌 IP 白名单（可选）

登记表行尾可以跟 CIDR：

```
<sha256-hex> personal-agent ops deploy proxy 203.0.113.0/24 2001:db8::/32
```

- 不写 = 不限制（默认）；
- 写了 = 闭集，不匹配的源地址一律 403；
- 角色和 CIDR 不会混淆：角色是全小写连字符词，CIDR 一定含 `.` 或 `:`。

## 七、认证失败限速与告警

| 环境变量 | 默认 | 作用 |
|---|---|---|
| `AUTH_FAIL_MAX` | 10 | 一个源地址在一个窗口内被拒的次数上限，超过后 429 |
| `AUTH_FAIL_WINDOW_SEC` | 60 | 窗口长度 |
| `ALERT_WEBHOOK_URL` | 空 | 不设就不告警 |
| `ALERT_COOLDOWN_SEC` | 300 | 同一窗口内最多一条告警 |

只有**出示了凭据**的拒绝才计数：git 每次 clone/push 的第一个请求不带凭据（在等 401 挑战），把它算成攻击会让正常 git 流量被限速。告警里只带指纹和源地址，不带令牌。

## 八、环境变量一览

| 变量 | 默认 |
|---|---|
| `LISTEN_ADDR` | `127.0.0.1:8080` |
| `OPS_LISTEN_ADDR` | `127.0.0.1:8081` |
| `DATA_DIR` | `./data` |
| `REGISTRY_FILE` | `$DATA_DIR/apps.registry` |
| `ADMIN_TOKEN_FILE` | `$DATA_DIR/admin.token` |
| `AUDIT_LOG` | `$DATA_DIR/audit.log` |
| `MACHINES_FILE` | `$DATA_DIR/machines` |
| `MACHINE_ROLES_FILE` | `$DATA_DIR/machine-roles` |
| `OPS_KEY_FILE` | `./ops_key` |
| `OPS_SSH_PATH` | 空 = `ssh` |
| `TRUST_XFF` | `0` |

## 九、明确不做

- VPN / 隧道 / mTLS；
- 命令黑名单、危险命令二次确认；
- 旧四个动作（`logs` / `test` / `restart` / `deploy`）——`exec` 覆盖（脚本里旧动作仍保留，旧二进制还在用）；
- 试验性部署实例与端口；
- 代理内的动作白名单 / 命令白名单。
