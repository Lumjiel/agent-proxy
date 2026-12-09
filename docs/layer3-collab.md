# 第 3 层：协作体验（issue #61）

第 3 层只回答一个问题：**多个 APP 一起干活时，怎么不撞车、不丢上下文、不用靠人转述。**

它没有引入新的执行能力，只加了两个端点（`/state`、`/claim`）和一条**服务端自己写的事件流**。四个协作块全部是 `shared` 作用域里的**键约定**——以后要加新的协作块，就是加一个新的键前缀，代理零改动。

## 一、/state：键值存储

两种作用域，没有第三种：

| 作用域 | 谁能读 | 谁能写 |
|---|---|---|
| `shared` | 任何已登记 APP | rw / ops / admin |
| `app:<自己的 app>` | 只有自己 | rw / ops / admin |

规则（这些比功能重要）：

- **值永不进审计日志**。审计只记 scope、key、字节数、状态码。
- **没有硬删除**。`DELETE` 把文件移到 `.archive/` 下并从索引里摘掉，操作者事后仍能读。
- **写入是原子的**（临时文件 + fsync + rename），并且带 `rev`。带 `expected_rev` 的写入若与当前 rev 不符 → **409**，返回 `current_rev` 和怎么修；不允许盲覆盖。
- 限额：单值 **64 KiB**；单作用域 **2000 键 / 32 MiB**。长文本属于仓库，不属于状态。
- 键的字母表是 `[A-Za-z0-9._/-]`，1–200 字符；不允许空段、`..`、任何以 `.` 开头的段（这样键永远碰不到 `.archive/` 和临时文件）。

调用形状：

```
GET    /state?scope=shared&key=project/<owner>/<repo>      # 读一个值
GET    /state?scope=shared&prefix=project/                 # 只列键（rev/bytes/updated_at/updated_by），不返回值
PUT    /state  {"scope","key","value","expected_rev"}      # 整体替换
POST   /state  {"scope","key","entry"}                     # 往数组值尾部追加一条
DELETE /state?scope=..&key=..  （或带 JSON body）           # 归档，不删除
```

不写 `scope` 时默认 `app:<自己>`。`PUT` 缺 `value`、`POST` 缺 `entry` 是 400；往**非数组**值上 `POST` 是 409（不破坏别人的值）。

## 二、四个协作块（键约定）

### 1. 项目文件 `shared/project/<owner>/<repo>`

一个仓库一份，字段建议：

```json
{
  "schema": 1,
  "goal": "把第 3 层做完",
  "status": "in-progress",
  "decisions": ["事件只记 5 类，不记 tag/release"],
  "in_flight": ["events.go 接线"],
  "next": ["写文档", "开 PR"],
  "blockers": [],
  "owner": "personal-agent"
}
```

**关键节点就写**：开工前读一遍、做完一个决定写一次、遇到阻塞写一次、收工前写一次。写入必须带 `expected_rev`——两个人同时改同一份项目文件时，后写的那个拿到 409 并看到对方的 rev，而不是悄悄覆盖。

### 2. APP 档案 `shared/apps/<app>`

自报，**不可信**：内容由 APP 自己写，服务端不校验语义。操作者可以用 admin 令牌写入 `"locked": true`，此后除 admin 外任何 APP 改这个键都是 403（代理侧的越权覆盖优先于自报）。

### 3. 任务与收件箱 `shared/tasks/<id>`、`shared/inbox/<app>`

拉取式，没有推送、没有 webhook、没有定时器（代理不跑 timer）。任务状态机就是值里的一个字段：

```
open → claimed → done
```

认领任务用 `expected_rev` 写 `shared/tasks/<id>`；做完把 `status` 改成 `done`。任务**不会自动过期**：`claimed_at` 只是记录，交回需要人（或持有者）手动改回 `open`。

### 4. 原子认领 `POST /claim`

```json
{"issue": 61}
```

- **200**：`{claimed, issue, app, claimed_at, key: "shared/claims/61", rev}`
- **409**：`{claimed_by, claimed_at, how}`——告诉你被谁抢了
- 400（issue < 1）、403（ro 令牌）

原子性来自存储层的"必须不存在"写入：检查和写在同一把锁里完成，没有 read-then-write 竞态。当前所有认领在 `GET /about` 的 `collab.claims` 里按 issue 号列出。

## 三、客观事件（服务端自己写）

Agent 不需要记得写日志。代理从**它自己转发**的调用里抽事件，追加到：

```
shared/project/<owner>/<repo>/log-<YYYYMM>
```

每条是 `{ts, app, kind, ref, summary}`。五类事件：

| kind | 触发 |
|---|---|
| `pr_merged` | `PUT /repos/o/r/pulls/{n}/merge` 成功 |
| `issue_opened` | `POST /repos/o/r/issues` 成功；或 `PATCH .../issues/{n}` 且 body 的 `state` 是 `open`（reopen） |
| `issue_closed` | `PATCH /repos/o/r/issues/{n}`（`state` 为 `closed` 或未知） |
| `branch_pushed` | git 通道的 push 里，平台报告为 `ok` 的每个 ref（记完整 ref 名） |
| `state_written` | 有人写了 `shared/project/<owner>/<repo>` 下的键——**只记 scope 和 key，永不记值** |

约束：

- 只有 **2xx** 才算；失败的调用不产生事件。
- 不属于任何仓库的路径（`/user` 等）不产生事件。
- 事件是**尽力而为**：日志写不进去绝不能让被描述的那次调用失败。
- 日志键按月轮转，所以一个长项目不会撞 64 KiB 单值上限；旧月份一条 `DELETE` 归档。
- 如果日志键上已经放了**非数组**的值，事件**拒绝覆盖**（不毁掉别人放的东西）。
- 键不在 `shared/project/<owner>/<repo>` 下的状态写入，只留在审计日志里，不产生第二条事件流。

### 现状（必须说清）

第 1 层（git 通道与 `/proxy`）已经在新二进制里，事件也已接线（issue #67）：`/proxy` 每次转发成功后调 `observeProxyCall`，git 通道每次 push 收到平台报告后按每个 ref 调 `observePush`。所以五类事件现在**全部端到端生效**。

接线细节：

- 只记平台**真的接受**的东西：push 的 ref 必须是报告里的 `ok`；HTTP 非 2xx、被拒绝的 ref、读不出来的报告一律不记。
- push 事件在回复已经流回客户端**之后**才写（审计日志是同步记录，事件紧随其后）。
- Gitee 的 issue 调用在代理内部被改写成 owner 级路径，仓库名在 `params.repo` 里，事件按改写前的仓库归属记录。
- 事件写不进去（磁盘满、日志键上是非数组）时，转发照常成功——事件是尽力而为。

## 四、明确不做

- 不做推送 / webhook / 定时器（代理不跑 timer，也不主动打给 Agent）。
- 不做评审、批准、交接模板——批准环节在 issue #56 就已经取消。
- 不做 tag / release / workflow 事件：五类之外的一律不记。
- 不做自动过期、不做冲突自动合并：冲突就是 409，由 Agent 重新读、合并、再写。

## 五、环境变量

| 变量 | 默认 | 作用 |
|---|---|---|
| `STATE_DIR` | `$DATA_DIR/state` | 状态目录（0700，值文件 0600） |

其余见 `docs/layer2-ops.md` 的环境变量表。
