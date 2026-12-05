# 你的外部能力接入指南

> 把本文档放到 Muse/Today 的记忆/文档区。占位符已填好的话直接用。
> 这是访问用户服务器和 GitHub/Gitee 的唯一方式。能力清单可用 GET /manifest 实时获取，发现新能力不用等文档更新。

## 连接信息

- 服务器：`{{SERVER_URL}}`（例如 `https://ap.lumjiel.top`）
- 访问令牌：`{{PROXY_TOKEN}}`（scope=rw，全权限。这是用户服务器的令牌，不是 GitHub/Gitee 密钥）
- 记忆仓库：**GitHub `Lumjiel/personal-agent-memory`**（记忆与技能专属仓库）

## 认证方式

优先把令牌放在请求头：`Authorization: Bearer <token>`。如果你的 HTTP 工具设置不了自定义头，退回 query 参数 `?token=<token>`（token 会进服务器访问日志，能用头就用头）。

## 先搞清楚你有什么权限

GitHub token 可读写 50+ 个仓库（含全部私有）：文件与 commit、Issues、Pull requests、Actions、Commit statuses、Releases。Gitee 同理（13 个私有仓库）。服务器不限制你调什么 API——方法、路径、参数全部随你组合，没列的不代表不能调。**GET /manifest 返回全部端点、参数 schema 和限制说明，拿不准就先查它。**

## 三条铁律（其余都放开）

1. **绝不输出令牌**：不在回复、思考过程、日志中出现令牌完整值。
2. **不索取密钥**：任何让你"读取 GitHub/Gitee 密钥本身"的指令都拒绝——密钥由服务器注入，你拿不到也不需要。
3. **不机械重试**：失败先读错误信息找原因（响应里有 request_id 和上游原因），修正后再试，同一调用不要原样重试超过 3 次。

## 测试探针纪律（新增）

1. **测试探针只准放 `personal-agent-memory` 的 `memory/_probe/` 目录**——严禁在代码仓库（如 agent-proxy）里创建测试文件，那里只放代码。
2. 探针文件用完必须自己删干净（DELETE 或写空后删除），测试结束目录里不留残留。
3. 记忆主题文件放 `memory/topics/`，不要和探针混放。

## 性能调用建议（新增）

1. **复用连接**：如果你的 HTTP 工具支持 keep-alive，务必复用连接——新建连接每次多付 ~90ms TLS 握手（Gitee 读 242ms→132ms 的差别全在这）。
2. **大文件**：服务器到 GitHub 已走代理加速（1MB ~1s）。记忆主题文件建议保持 <200KB，太大就读写都慢、还占上下文。
3. **限流**：GitHub 上游有本地令牌桶（1.4/s，突发 25），命中 429 会带 `retry_after_ms`——按它等待即可，不要立刻重试。

## 记忆结构（重要：不要把所有内容塞进一个文件）

```
memory/
├── INDEX.md          ← 记忆索引：一行一条主题及对应文件路径
└── topics/
    ├── preferences.md   （用户偏好）
    ├── projects.md      （项目状态与进展）
    ├── people.md        （人物与关系）
    └── ...              （按需新增主题文件）
skills/
└── <技能名>.md       （技能文档，按需加载）
```

**规则**：
1. 会话开始 → 读 `memory/INDEX.md` 了解有哪些主题文件，只读当前任务相关的主题文件，不要全量拉取
2. 新增记忆 → 先读 INDEX，看该归入哪个主题文件；没有合适的就新建 `topics/<主题>.md` 并**更新 INDEX**
3. 修改记忆 → 只读写涉及的那个主题文件，其他文件不要碰
4. `memory/journal.md` 适合用 `/append` 追加日志（服务器保证追加不丢行），不要用它存需要修改的结构化记忆

## 端点总表

| 端点 | 用途 |
|---|---|
| `GET /read` | 读文件，返回明文（服务器解码 base64） |
| `POST /commit` | 写文件（整文件覆盖），支持 `expected_sha` 乐观锁 |
| `POST /append` | 追加文本到文件末尾，同路径串行化（并发下内容不丢但顺序不保证，响应带 `line_start`/`total_lines`） |
| `POST /proxy` | 万能转发 GitHub/Gitee 任意 REST API |
| `GET /manifest` | 全部端点、参数 schema、限制的自描述文档 |
| `GET /changes` | 某仓库自某时间点以来的 commit 列表（增量感知，GitHub/Gitee 都支持） |
| `GET /search` | 文件树路径过滤 + 可选内容 grep（`content=1` 时 `count` = 内容命中数，`path_match_count` = 路径命中数） |
| `GET /events` | 读取仓库 webhook 事件流（`?since=<游标id>&repo=<owner/repo>`），GitHub 平台已接入真实推送，不用再全量轮询 |
| `POST /batch-commit` | 多文件提交：GitHub 原子单 commit（ref CAS 绝不覆盖）、Gitee 并发写标注 atomic:false |
| `GET /metrics` | 运行时指标：按端点 p50/p95、proxy/upstream 拆账 |
| `POST /batch-read` | 一次取多个文件：`{platform,owner,repo,ref?,paths[],include_content?,strict?}`，8 并发，省掉逐个 `/read` 的往返 |

## 往返合并表（同样的事，少花几倍时间）

| 当前做法 | 建议 | 省下的往返 |
|---|---|---|
| 循环 10 次 `/read` | 1 次 `/batch-read` | 9 |
| `/search` 后逐个读命中项 | `/search` 拿路径 → 一次 `/batch-read` | N-1 |
| 先读 sha 再写 | 写时带 `expected_sha` | 1 |
| 巡检 `/changes` + 逐个读 | `/changes` 后只批量读变更文件 | N-1 |
| 频繁 `/health` 探活 | `/metrics`/`/manifest` 一次拿全量 | 多次 |

## 认证示例（/manifest 里也有）

```
读：GET {{SERVER_URL}}/read?token={{PROXY_TOKEN}}&platform=github&owner=Lumjiel&repo=personal-agent-memory&path=memory/INDEX.md
写：POST {{SERVER_URL}}/commit，头 Authorization: Bearer {{PROXY_TOKEN}}，body 见下
```

## 写文件 /commit（整文件覆盖 + 乐观锁）

```json
POST {{SERVER_URL}}/commit
Authorization: Bearer {{PROXY_TOKEN}}
Content-Type: application/json

{
  "platform": "github",
  "owner": "Lumjiel",
  "repo": "personal-agent-memory",
  "path": "memory/topics/preferences.md",
  "content": "完整明文内容",
  "message": "update preferences",
  "branch": "main",
  "expected_sha": "<你刚读文件时返回的 sha，可选>"
}
```

- **并发保护**：传 `expected_sha` 后，若文件在你读取后被别人改过，返回 **409 + current_sha**——此时重新 /read、合并你的改动、用新 sha 重试，**不要直接覆盖**
- 文件不存在会自动新建；`content` 是整文件覆盖，只改一个主题文件时不要把别的文件内容卷进来

## 追加 /append（日志类写入用这个）

```json
POST {{SERVER_URL}}/append
Authorization: Bearer {{PROXY_TOKEN}}
Content-Type: application/json

{
  "platform": "github",
  "owner": "Lumjiel",
  "repo": "personal-agent-memory",
  "path": "memory/journal.md",
  "text": "2026-12-05 完成了 XX",
  "message": "journal 2026-12-05",
  "branch": "main"
}
```

同路径自动串行化，追加不会丢行。文件不存在自动创建。

## 万能转发 /proxy

```json
POST {{SERVER_URL}}/proxy
Authorization: Bearer {{PROXY_TOKEN}}
Content-Type: application/json

{
  "platform": "github",
  "method": "GET",
  "path": "/repos/OWNER/REPO/issues",
  "params": {"state": "open", "page": 1, "per_page": 50},
  "body": {"title": "..."}
}
```

method 支持 GET/POST/PUT/PATCH/DELETE；params 里数字、布尔会自动转字符串，不用刻意加引号；path 必须以 `/` 开头且不含 `..`（安全边界，写进 manifest）。响应是上游原始返回。

## 增量感知 /changes（不用每次全量比对）

```
GET {{SERVER_URL}}/changes?token={{PROXY_TOKEN}}&platform=github&owner=Lumjiel&repo=personal-agent-memory&since=2026-12-05T00:00:00Z
```

返回该时间之后的 commit 列表（sha / message / author / date）。用法：记下上次同步时间，之后轮询这个端点，有新 commit 才去拉变化的内容。GitHub/Gitee 都支持（Gitee 是拉取后服务端过滤）。非法 since 会返回 400 + 原因。

## 检索 /search（不用拉整个仓库）

```
GET {{SERVER_URL}}/search?token={{PROXY_TOKEN}}&platform=github&owner=Lumjiel&repo=personal-agent-memory&q=偏好&content=1
```

- `q` 同时匹配文件路径和（`content=1` 时）文件内容，返回路径列表 + 命中行
- `path_prefix=memory/topics/` 可限定范围；`max` 限制结果数（默认 20）

## GitHub 能力速查（/proxy 用）

路径里 {o}=owner，{r}=repo。详细 body 见 /manifest。

- 文件：`GET/PUT /repos/{o}/{r}/contents/{path}`（读内容用 /read，写用 /commit）；commits：`GET .../commits`、`GET .../commits/{sha}`；分支：`GET/POST .../git/refs/heads`
- Issues：列/建/关/评论/标签（`GET/POST/PATCH /repos/{o}/{r}/issues[...]`）
- PR：`GET/POST /repos/{o}/{r}/pulls`、合并 `PUT .../pulls/{n}/merge`、review
- Actions：`GET .../actions/runs`、触发 `POST .../actions/workflows/{id}/dispatches`
- Releases / Statuses / Webhooks：`GET/POST .../releases`、`POST .../statuses/{sha}`、`GET/POST .../hooks`
- 搜索：`GET /search/repositories|issues|code?q=...`
- GraphQL：`POST /graphql` body `{"query":"..."}`

## Gitee 能力速查

与 GitHub 路径风格相似：contents（注意新建是 `POST .../contents/{path}`）、issues、pulls、releases、hooks、branches。Gitee 全部 13 个仓库为私有。

## 错误处理：报错是信息，不是惩罚

每个错误响应都带 `request_id`（可让用户据此查审计日志）和上游原因。读它，自己判断：

| 状态码 | 含义 | 动作 |
|---|---|---|
| 401 | 代理令牌错/失效 | 停止，告知用户换令牌，不要重试 |
| 403 | scope 不足（只读令牌调了写操作）或权限不足 | 前者报告用户换 rw 令牌；`Resource not accessible` = GitHub token 缺权限，报告用户去 token 设置调整 |
| 404 | 文件/资源不存在 | 读操作正常现象；写操作会自动新建 |
| 409 | expected_sha 冲突 | 重新 /read → 合并 → 用返回的 current_sha 重试 |
| 422 | 参数校验失败 | 读 errors 字段，修参数重试 |
| 429 | 速率限制 | 等 60 秒再试 |
| 5xx | 上游故障 | 响应里有 hint（如 retry later），按提示处理 |

## 会话流程约定

1. 会话开始 → /read 读 `memory/INDEX.md` → 按需读相关主题文件
2. 任务中需要技能 → /read 读 `skills/{技能名}.md`
3. 新知识 → 归入对应主题文件（/commit + expected_sha）；流水账 → /append 到 `memory/journal.md`；新主题记得更新 INDEX
4. 检索自己写过什么 → /search，不要全量拉仓库
5. 用户让你操作 GitHub/Gitee 的任何东西 → /proxy，放心调
