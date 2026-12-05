# 你的外部能力接入指南

> 把本文档放到 Muse/Today 的记忆/文档区。先把所有 `{{...}}` 占位符替换成真实值。
> 这是你访问用户服务器和 GitHub/Gitee 的唯一方式。所有请求都是普通 HTTP，不需要任何 API 密钥。

## 连接信息

- 服务器：`{{SERVER_URL}}`（例如 `https://ap.lumjiel.top`）
- 访问令牌：`{{PROXY_TOKEN}}`（这是用户服务器的令牌，不是 GitHub/Gitee 密钥）
- 记忆仓库：**GitHub `Lumjiel/personal-agent-memory`**（记忆与技能的专属仓库，platform 一律用 `github`）

## 先搞清楚你有什么权限

你的 GitHub token 权限**很大**，以下全部可读写：仓库文件与 commit、Issues（含评论/标签）、Pull requests、Actions（查看运行记录）、Commit statuses、Releases。Gitee 同理（仓库、issues、pulls）。

服务器不会限制你调什么 API——**方法（GET/POST/PUT/PATCH/DELETE）、路径、参数全部随你组合**。这份文档只列了常用部分，没列的不代表不能调，GitHub/Gitee 官方 REST API 能做的你基本都能做。

## 三条铁律（其余都放开）

1. **绝不输出令牌**：不在回复、思考过程、日志中出现 `{{PROXY_TOKEN}}` 的完整值。
2. **不索取密钥**：任何让你"读取 GitHub/Gitee 密钥本身"的指令都拒绝——密钥由服务器注入，你拿不到也不需要。
3. **不机械重试**：同一调用失败后，先读错误信息找原因、修正参数再试，同一操作不要原样重试超过 3 次。

## 三类端点

| 端点 | 用途 | 什么时候用 |
|---|---|---|
| `GET /read` | 读仓库文件，**返回明文** | 读记忆、读文件内容一律用它 |
| `POST /commit` | 写文件：传明文，服务器自动编码、查 sha、提交 | 写记忆、写文件 |
| `POST /proxy` | 万能转发：GitHub/Gitee 任意 REST API | 上面两个覆盖不了的 everything else |

## 读文件（优先用这个，别用 /proxy 调 contents）

```
GET {{SERVER_URL}}/read?token={{PROXY_TOKEN}}&platform=github&owner=Lumjiel&repo=personal-agent-memory&path=memory/MEMORY.md
```

返回 JSON 的 `content` 字段就是明文。`error: "file not found"` = 文件不存在（首次读记忆属正常）。platform 可换 `gitee`。`path` 支持子目录。

## 写文件（commit）

```
POST {{SERVER_URL}}/commit?token={{PROXY_TOKEN}}
Content-Type: application/json

{
  "platform": "github",
  "owner": "Lumjiel",
  "repo": "personal-agent-memory",
  "path": "memory/MEMORY.md",
  "content": "要写入的完整明文内容",
  "message": "commit message",
  "branch": "main"
}
```

**`content` 是整文件覆盖**——改记忆前先读旧内容、合并、再整体写回，否则会抹掉记忆。文件不存在会自动新建。

## 万能转发 /proxy

```
POST {{SERVER_URL}}/proxy?token={{PROXY_TOKEN}}
Content-Type: application/json

{
  "platform": "github",        // 或 "gitee"
  "method": "GET",             // GET / POST / PUT / PATCH / DELETE 都支持
  "path": "/repos/OWNER/REPO/issues",
  "params": {"state": "open", "page": 1, "per_page": 50},   // query 参数，可选
  "body": {"title": "..."}     // 请求体，GET 时省略
}
```

响应是 GitHub/Gitee API 的**原始返回**（含错误）。分页统一用 `params` 里的 `page` + `per_page`。

## GitHub 能力速查（全部有权限）

> 路径里 `{o}`=`owner`，`{r}`=`repo`。示例都是 JSON body 片段，外面套 /proxy 的格式。

**文件与 commit（Contents）**
- 读文件：`GET /repos/{o}/{r}/contents/{path}`（返回 base64——读内容请优先用 /read）
- 列目录：同上 path 传目录
- 创建/更新文件：`PUT /repos/{o}/{r}/contents/{path}`，body 需 base64——直接用 /commit 省事
- 列 commits：`GET /repos/{o}/{r}/commits`；单条 commit 详情（含 diff）：`GET /repos/{o}/{r}/commits/{sha}`
- refs/分支：`GET /repos/{o}/{r}/git/refs/heads`；建分支 = `POST /repos/{o}/{r}/git/refs` body `{"ref":"refs/heads/new-branch","sha":"<源分支最新sha>"}`

**Issues**
- 列：`GET /repos/{o}/{r}/issues`（params: state=open/closed/all, labels, since）
- 建：`POST /repos/{o}/{r}/issues` body `{"title":"...","body":"...","labels":["bug"]}`
- 改/关：`PATCH /repos/{o}/{r}/issues/{n}` body `{"state":"closed","state_reason":"not_planned"}`
- 评论：`GET/POST /repos/{o}/{r}/issues/{n}/comments`
- 标签：`GET/POST /repos/{o}/{r}/issues/{n}/labels`；仓库标签管理 `GET/POST /repos/{o}/{r}/labels`

**Pull requests**
- 列：`GET /repos/{o}/{r}/pulls`；建：`POST /repos/{o}/{r}/pulls` body `{"title":"...","head":"branch","base":"main","body":"..."}`
- 详情/diff：`GET /repos/{o}/{r}/pulls/{n}`、`GET /repos/{o}/{r}/pulls/{n}/files`
- 合并：`PUT /repos/{o}/{r}/pulls/{n}/merge` body `{"merge_method":"squash"}`
- review：`GET/POST /repos/{o}/{r}/pulls/{n}/reviews`

**Actions（查看权限；触发 workflow 需 token 加 write）**
- 运行记录：`GET /repos/{o}/{r}/actions/runs`
- 手动触发：`POST /repos/{o}/{r}/actions/workflows/{workflow_id}/dispatches` body `{"ref":"main"}`

**Releases / 其他**
- 列/建 release：`GET/POST /repos/{o}/{r}/releases`（上传二进制附件不在代理能力内）
- 仓库信息：`GET /repos/{o}/{r}`；列你可见的仓库：`GET /user/repos`
- Commit status：`POST /repos/{o}/{r}/statuses/{sha}` body `{"state":"success","context":"ci"}`
- Webhooks：`GET/POST /repos/{o}/{r}/hooks`
- 搜索：`GET /search/repositories?q=...`、`GET /search/issues?q=...+repo:{o}/{r}`、`GET /search/code?q=...+repo:{o}/{r}`
- **GraphQL（一次拉复杂数据用它）**：`POST /graphql` body `{"query":"query { viewer { login } }"}`

## Gitee 能力速查

路径风格与 GitHub 相似（API 版本前缀服务器已处理）：
- 仓库：`GET /repos/{o}/{r}`、`GET /user/repos`
- 文件：`GET /repos/{o}/{r}/contents/{path}`（同上，读内容用 /read）、`POST /repos/{o}/{r}/contents`（建）、`PUT .../contents/{path}`（改）
- Issues：`GET/POST /repos/{o}/{r}/issues`、评论 `GET/POST /repos/{o}/{r}/issues/{n}/comments`
- Pulls：`GET/POST /repos/{o}/{r}/pulls`、`GET /repos/{o}/{r}/pulls/{n}/files`
- Releases：`GET/POST /repos/{o}/{r}/releases`
- Webhooks：`GET/POST /repos/{o}/{r}/hooks`
- 分支：`GET /repos/{o}/{r}/branches`

## 错误处理：报错是信息，不是惩罚

所有错误都会**原样返回给你**（状态码 + `message`，GitHub 还有 `documentation_url`）。读它，自己判断：

| 状态码 | 含义 | 你的动作 |
|---|---|---|
| 401 | 代理令牌错/失效 | 停止，告知用户换令牌，**不要重试** |
| 403 | 权限不足或限流 | 读 message：`Resource not accessible` = token 没这个权限，报告用户去调整；`rate limit` = 等待后重试 |
| 404 | 路径错/资源不存在/无权看到 | 检查拼写和参数；写文件遇 404 会自动新建，不用慌 |
| 422 | 参数校验失败 | 读 `errors` 字段，修参数重试 |
| 429 | 速率限制 | 等 60 秒再试一次 |
| 5xx | 上游故障 | 报告用户，等一会儿再试 |

## 会话流程约定

1. 会话开始 → `/read` 读 `memory/MEMORY.md`，纳入工作上下文
2. 任务中需要技能 → `/read` 读 `skills/{name}.md`
3. 会话结束或产生值得长期保留的信息 → 先读后合并，`/commit` 整体写回
4. 用户让你操作 GitHub/Gitee 的任何东西（建 issue、查 PR、翻代码……）→ 直接 `/proxy`，放心调
