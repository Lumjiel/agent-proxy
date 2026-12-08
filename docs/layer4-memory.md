# 第 4 层：记忆与知识（设计稿）

> 状态：**已实现并本地验证**（issue #63）。存储能力来自第 3 层的 `/state`（`next/state.go`、`next/handlers_state.go`）；本层只加**一个只读端点 + 三类键约定 + 两条写入规则**。
> 拍板项按「建议值」写死（见第九节）；改任何一条，先改本文件。

第 4 层只回答一个问题：**一个 APP 学到的东西，怎么留下来、被找到、传给别人，并且不腐坏。**

## 〇、为什么这么定（依据）

| 事实 | 出处 | 对设计的影响 |
|---|---|---|
| 新二进制已有 `/state`：两种作用域、rev、`expected_rev` 409、原子写、单值 64 KiB、单作用域 2000 键 / 32 MiB、归档不删除、值不进审计 | `next/state.go`（限额常量、`validStateKey`、`putLocked`、`archive`）、`next/handlers_state.go` | 记忆的**存储**不用重新设计 |
| 已有服务端自写事件 `shared/project/<owner>/<repo>/log-<YYYYMM>` | `next/events.go`（`appendEvent`、`observeStateWrite`） | 「发生了什么」已有权威来源，记忆不重复造 |
| 新二进制**没有第 1 层**（无 `/read` `/commit` `/append` `/proxy`） | `next/main.go` 的 `mainRoutes()` | #41 的「项目档放仓库 `agent-context.md`」在新二进制上**无法实现**，必须换载体 |
| #41 明确「不做语义检索：几百 KB 规模下，索引比检索重要」 | issue #41 第五节 | 检索只做字面子串 |
| 代理零第三方依赖、单二进制 | 仓库既有约束 | 不引入分词库 / 向量库 / embedding |

## 一、记忆的形状（键约定）

三类记忆，边界清楚，互不重叠：

| 记忆 | 位置 | 谁写 | 语义 |
|---|---|---|---|
| **私有记忆** | `app:<app>/mem/<topic>` | 只有自己 | 这个 APP 学到的东西，跨会话保留；一个主题一个键 |
| **共享知识** | `shared/knowledge/<topic>` | 任何 rw+ APP **只能追加** | 跨 APP 传承的经验 / 坑 / 结论；数组值，条目自带 `{ts, app, kind, text, refs}` |
| **项目记忆** | `shared/project/<owner>/<repo>`（现状）+ `.../notes`（新增） | 现状用 `expected_rev` 改；notes **只能追加** | 「现在是什么」+「为什么这么决定」 |

项目记忆是三层分工，避免同一件事写两遍：

```
log-<YYYYMM>            发生了什么   ← 服务端写，Agent 写不了假的
project/<o>/<r>         现在是什么   ← Agent 写，expected_rev 乐观锁
project/<o>/<r>/notes   为什么       ← Agent 追加，append-only
```

**端档**沿用第 3 层的 `shared/apps/<app>`（自报、不可信、admin 可 `locked: true`），本层只补建议字段：`capabilities` / `limits` / `known_pitfalls`。不新增第二个档案概念。

**交接**不新造模板：就是一条 `shared/inbox/<app>` 任务，`kind: "handover"`，正文给摘要 + 相关键指针（`refs`）。任务状态机沿用第 3 层的 `open → claimed → done`。

## 二、新增唯一端点：`GET /recall`（只读检索）

**为什么必须有**：现在只能 `GET /state?prefix=` 列键再逐个 `GET`；2000 键 × 64 KiB 的上限下，Agent 和人都无法「找到那条关于 nginx 的记忆」。这是第 4 层的核心缺口。

```
GET /recall?q=<子串>&scope=shared|app:<你>|all&prefix=<p>&app=<写入者>&since=<RFC3339>&until=<RFC3339>&limit=50&cursor=<n>
```

返回：

```json
{
  "hits": [
    {"scope":"shared","key":"knowledge/nginx-timeout","rev":7,"bytes":812,
     "updated_at":"2026-12-08T13:20:31Z","updated_by":{"app":"personal-agent"},
     "stale":false,"snippet":"sing-box 在 2 核机器上并发 >200 时 …"}
  ],
  "count":1,"scanned":143,"truncated":false,"next_cursor":"",
  "note":"值未随检索返回；GET /state?scope=..&key=.. 取全文。条目自称的 app 不可信，以 updated_by 为准。"
}
```

规则（这些比功能重要）：

- **只做字面子串匹配**：对 key 和 value 的 UTF-8 文本做大小写不敏感子串匹配；不做分词、不做语义、不做排序模型。命中按 `updated_at` 倒序。
- **只返回 snippet（≤200 字符，以命中位置为中心截断），不返回值全文**。一次检索把几 MiB 灌进模型上下文比找不到更糟；值要二次 `GET /state`。
- **权限只有两种**：`shared` 与 `app:<自己>`；`scope=all` = 这两者的并集。别人的私有键**永远搜不到**，也不出现在 `scanned` 计数里。
- **成本上限**：单次最多扫描 **500 个键**；命中 `limit`（默认 50，最大 200）后停；超扫描上限返回 `truncated: true` + 提示缩小 `prefix` / 时间范围。实现上先用 `stateStore.list` 按 scope/prefix 过滤，再逐个读文件匹配——**不建常驻全文索引**，保持零依赖与「重启即恢复」。
- **审计只记**：`q` 的长度与哈希、`scope`、`prefix`、`scanned`、`count`、耗时。**不记 query 原文**（query 里可能有隐私），更不记值。

## 三、两条新写入规则（代理强制）

这是本层唯一需要代理变强的地方，否则「传承」会被覆盖：

1. **`shared/knowledge/**` 与 `shared/project/*/notes` 的 `PUT`（整体替换）只允许 admin**；普通 rw / ops APP 只能 `POST` 追加。知识只能增长和被归档，不能被某人静默改写。违反返回 403，并说明「用 POST 追加；要改写请 admin」。
2. **追加条目的 `app` 字段不可信**：一切对外展示以服务端写的 `updated_by.app` 为准；`/recall` 与 `/about` 的响应里明写这句话。

其余规则继承第 3 层：ro 不能写、值不进审计、归档不删除、`expected_rev` 冲突 409。

## 四、保鲜：读时算 `stale`，不跑定时器

代理没有定时器，所以**不做自动过期**。约定值里可带 `expires_at`（RFC3339，可选）：

- 读时判断：`GET /state`（单键与列表）与 `/recall` 都返回 `stale: true/false`，**不改写文件、不删任何东西**；
- 过期只影响**可见性**，不影响可读性——过期记忆仍可 `GET` 到全文（历史不该消失），但会被标出来；
- Agent 看到 `stale` 后自己决定：重写（更新 `expires_at`）、归档（`DELETE`）、或提炼成 `shared/knowledge/`。

「保鲜」因此不依赖后台任务，也不会因为没人跑 cron 而悄悄失效。

体积治理靠约定而非新限制：一个主题一个键（避免单值撞 64 KiB）、长内容放仓库（仓库才是长文本的家）、`/recall` 不返全文。

## 五、传承：会话开始读什么

第 3 层已定「开工三读」。本层只加**第四读**，入口放在 `/about`，不新增会话概念。

`/about` 新增 `memory` 块：

```json
"memory": {
  "private": {"keys": 12, "bytes": 38412, "stale": 2, "latest": "2026-12-08T13:20:31Z"},
  "shared_knowledge": {"keys": 5, "entries": 31, "stale": 0},
  "read_next": "GET /recall?scope=all&since=<latest> 看你不在的这段时间新增了什么",
  "curate": "收工时把可传承的结论 POST 到 shared/knowledge/<topic>，并把来源键写进 refs"
}
```

**提炼（curation）不做自动化**：模型不在代理里，代理不做摘要。约定由 Agent 收工时自己写一条 knowledge 条目，来源写进 `refs`（issue / PR / 键路径）。腐坏风险用 `stale` 计数 + 体积可见性缓解，而不是假装能自动治理。

## 六、与 #41 的关系

#41（`/about` 两跳简报：端档 + 项目档）**被本层取代**：

| #41 的概念 | 第 4 层的替代 | 为什么更好 |
|---|---|---|
| 端档（人维护） | `shared/apps/<app>` | 第 3 层已存在；admin `locked` 取代 editor 标记 |
| 项目档 `agent-context.md`（仓库文件、三段） | `shared/project/<owner>/<repo>` + `.../notes` | 新二进制没有第 1 层文件端点，仓库文件方案做不了；乐观锁取代 sha 缓存与约束段写保护 |
| `/about` 两跳（菜单 + `?project=`） | `/about` 的 `collab` + `memory` 块 + `/recall` | 不引入「猜项目」逻辑，也不占用 700 / 1200 字硬上限 |

**#41 保持 open，等操作者确认后再关闭**——本层不做「顺手关掉别人的 issue」。

## 七、验收标准（可测）

1. 私有记忆：同 APP 的调用方都能读写 `app:<app>/mem/x`；另一个 APP 读 → 403、搜不到。
2. 共享知识：`POST` 追加 3 条 → 数组 3 条；非 admin `PUT` 覆盖 → 403；admin `PUT` → 200。
3. 检索：写 3 个键、其中 2 个含 `nginx` → `q=nginx` 返回 2 条，带 `snippet` / `rev` / `updated_by`，**不带全文**。
4. 检索权限：别的 APP 私有键搜不到，`scanned` 也不计入。
5. `stale`：写 `expires_at` 为过去 → `/state` 与 `/recall` 都标 `stale: true`，**文件字节不变**（用 `os.Stat` 断言），值仍可读。
6. 上限：`limit` 截断给 `next_cursor`；扫描超 500 键给 `truncated: true`。
7. 写 `shared/project/o/r/notes` → 复用第 3 层产生 `state_written` 事件（不新增事件种类）。
8. `gofmt -l` 无输出、`go vet ./...`、`go test -race ./...` 全绿 + 一次实跑冒烟。

## 八、明确不做

- 语义 / 向量检索、embedding、自动摘要（零依赖、不跑模型）
- 定时器、自动过期、自动归档、自动冲突合并
- 记忆之间的图 / 关联（`refs` 只是字符串指针）
- 跨 APP 推送 / 私信（代理不主动打给 Agent）
- 逐版本历史回溯（只有 `rev` + `.archive/`；要历史就用 append-only 的 notes 或 git）
- 网页端记忆浏览器（横切层，`/ui/*` 保持 501；本层只保证数据面可被只读聚合）

## 九、拍板项（已按建议值写死）

| # | 问题 | 决定 |
|---|---|---|
| 1 | `knowledge/` 与 `notes/` 的 `PUT` 是否限 admin | **是**。普通 APP 只能 `POST` 追加 |
| 2 | `/recall` 是否返全文 | **否**。只返 `snippet`（≤200 字符）+ `scope`/`key`/`rev`/`updated_by`/`stale` |
| 3 | `stale` 怎么算 | **读时计算**，不落盘、不删除、值仍可读 |
| 4 | 是否取代 #41 | **是**（设计取代）；#41 是否关闭**等操作者确认** |
| 5 | 键前缀是否强制 | **不强制**。`app:<app>/mem/`、`shared/knowledge/` 是约定；代理只对 `shared/knowledge/**` 与 `shared/project/*/notes` 强制写规则，强制范围越小越不会误伤 |

## 十、落点（文件级）

- 新增 `next/handlers_recall.go`（`/recall`）、`next/recall_test.go`
- 改 `next/handlers_state.go`（两条写规则 + 列表带 `stale`）、`next/state.go`（读时 `stale` 判断）、`next/handlers_about.go`（`memory` 块）、`next/main.go`（路由）
- 新增 `docs/layer4-memory.md`（本文件）；改 `AGENTS.md`（第四读 + 收工提炼约定）、README 层状态表、`docs/layered-architecture.md`
- 不动第 1 层相关文件、不碰 `.github/workflows/**`
