# 新容器接入 bootstrap

把一个全新容器接上代理，三步；令牌只走环境变量或 0600 凭据文件，不进仓库、不进文档。

## 1. 注入令牌

把 `AGENT_PROXY_TOKEN` 设为该 APP 的代理令牌。可选：

- `AGENT_PROXY_BASE`：代理地址，默认 `https://ap.lumjiel.top`；
- `AGENT_PROXY_APP`：身份名，默认 `doubao`。

## 2. 安装客户端脚本

```sh
curl -fsSL "${AGENT_PROXY_BASE:-https://ap.lumjiel.top}/client/install" | sh
```

安装器（幂等）做三件事：

- 下载 `ap` 到 `~/.local/bin/ap`（0755）；
- 下载取票 helper 到 `~/.config/agent-proxy/git-credential`（0700）；
- 设全局 `git config --global credential.helper` 指向该 helper。

环境里有 `AGENT_PROXY_TOKEN` 时，同时写 0600 凭据文件（`BASE`/`TOKEN`/`APP`）并打印令牌指纹前 8 位；没有票就只装脚本，之后在 clone 里跑 `ap setup`。

## 3. 克隆即可 push

```sh
git clone https://<broker>/git/github/<owner>/<repo>.git
```

git 经全局 helper 取票；helper 只在主机名与凭据文件里的 `BASE` 一致时才出票，主机名对不上绝不吐票。

## 公开客户端端点

- `GET /client/ap`：`ap` 客户端脚本原文；
- `GET /client/git-credential`：取票 helper sh 脚本；
- `GET /client/install`：本安装器。

三者都不需要令牌，响应体里不含任何凭据。
