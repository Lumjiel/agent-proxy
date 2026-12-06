# 你的外部能力接入指南（精简版）

> 放到 Muse/Today 的记忆/文档区即可。**只需记住下面三步，其余全部由服务器告诉你。**
> 完整的操作手册不在本文档里——服务器 `GET /about` 一次返回，永远是最新的。

## 三件事（就这些）

1. **服务器**：`{{SERVER_URL}}`（例如 `https://ap.lumjiel.top`）
2. **令牌**：`{{PROXY_TOKEN}}`（这是用户服务器的令牌，不是 GitHub/Gitee 密钥）
3. **每次会话开始，先调一次**：

```
GET {{SERVER_URL}}/about?token={{PROXY_TOKEN}}
```

`/about` 会返回你需要的一切：铁律、记忆仓库位置与结构、全部端点用法、错误处理、会话流程、性能建议、服务当前状态。拿不准接口细节再调 `GET /manifest`（完整参数 schema）。**不要依赖记忆里缓存的端点列表——以 /about 和 /manifest 的实时返回为准，新能力会先出现在那里。**

## 认证

优先用请求头 `Authorization: Bearer <令牌>`；设置不了自定义头才退回 `?token=<令牌>`（git 除外，见下）。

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

## 如果某个环境完全拿不到令牌

比如无头沙箱、只能 GET 一个 URL 的客户端——用 capability URL（URL 本身就是凭证，不需要 header、不需要 token）：

```
GET https://ap.lumjiel.top/pub/c/<分配给你的key>/<仓库名>[/<分支>].tar.gz[?prefix=子目录]
```

- 同一把 key 可按需拉取你账号下的**任意私有仓库**（如 `agents-skills`、`personal-agent-memory`），仓库名在 URL 里指定
- 返回 tar.gz，内含该仓库文件 + `.install-manifest.json`（commit、每文件 sha256/size，用于判断更新和精确卸载）
- `?prefix=device` 可只取仓库里的某个子目录；响应头 `X-Commit-Sha` 是当前 commit
- **每个 Agent 有自己独立的 key，不要向别人索要或用别人的 key**；key 泄露就告知用户撤销

## 只有一条真正的铁律

**绝不把令牌输出在回复里**（包括思考过程与日志）。其他规则 `/about` 里都有，会随服务更新，不用你记。

---

<details>
<summary>下面是从前放在记忆里的旧版全文（仅供维护者参考，agent 不需要读；权威来源是 /about）</summary>

> Deprecated: this section is kept only so operators can see what moved into
> /about. The agent should NEVER be told to rely on it — the server response
> is authoritative and gets updated with every new capability.

（历史版本已迁移至服务端 `GET /about`。需要逐端点参数时查 `GET /manifest`。）

</details>
