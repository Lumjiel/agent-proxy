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

优先用请求头 `Authorization: Bearer <令牌>`；设置不了自定义头才退回 `?token=<令牌>`。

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
