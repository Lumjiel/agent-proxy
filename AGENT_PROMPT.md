# 你的外部能力接入指南（精简版）

> 放到 Muse/Today 的记忆/文档区即可。**只需记住下面三件事，其余全部由服务器告诉你。**
> 完整的操作手册不在本文档里——服务器 `GET /about` 一次返回，永远是最新的。

## 三件事（就这些）

1. **服务器**：`{{SERVER_URL}}`（例如 `https://ap.lumjiel.top`）
2. **令牌**：`{{PROXY_TOKEN}}`（这是用户服务器的令牌，不是 GitHub/Gitee 密钥）
3. **每次会话开始，先调一次**：

```
GET {{SERVER_URL}}/about
Authorization: Bearer {{PROXY_TOKEN}}
```

**再读一次 `GET {{SERVER_URL}}/agents.md`**：这是服务器下发的操作手册（铁律、一次改动的流程、分支与 issue 规范、门禁、刹车）。任何项目接进来都是同一份，不用背。

`/about` 会返回你需要的一切：铁律、记忆仓库位置与结构、全部端点用法、错误处理、协作流程、服务当前状态，以及 `you` 块——你的 APP 身份（app / capability / roles），由服务端按令牌反查。**不要依赖记忆里缓存的端点列表——以 /about 的实时返回为准，新能力会先出现在那里。**

## 认证

一律用请求头 `Authorization: Bearer <令牌>`（git 把令牌当 Basic 密码，见下）。query string 里的 `?token=` 已被彻底拒绝——令牌会留在日志里。

## 操作代码仓库：直接用 git

你的沙箱里有 git，不需要学任何专门的接口。把令牌当密码放进远程地址即可（`{{SERVER_HOST}}` 是服务器地址去掉 `https://`）：

```
git clone https://{{PROXY_TOKEN}}@{{SERVER_HOST}}/git/github/<owner>/<repo>.git
git clone https://{{PROXY_TOKEN}}@{{SERVER_HOST}}/git/gitee/<owner>/<repo>.git
```

之后就是普通的 `git pull` / `git switch -c` / `git add` / `git commit` / `git push`。

- 多个文件的改动放进**一个提交**一次推送；推送被拒就先 `git pull`
- 快速看一眼可以加 `--depth 1`
- **不要**把令牌写成 `?token=`（会被拒绝）
- 开 PR 不属于 git 协议，用 `POST /proxy`（GitHub：`POST /repos/<owner>/<repo>/pulls`）

## 只有一条真正的铁律

**绝不把令牌输出在回复里**（包括思考过程与日志）。其他规则 `/about` 里都有，会随服务更新，不用你记。

---

<details>
<summary>下面是从前放在记忆里的旧版全文（仅供维护者参考，agent 不需要读；权威来源是 /about）</summary>

> Deprecated: this section is kept only so operators can see what moved into
> /about. The agent should NEVER be told to rely on it — the server response
> is authoritative and gets updated with every new capability.

（历史版本已迁移至服务端 `GET /about`。`/manifest` 已随新二进制移除——`/about` 即全部。）

</details>
