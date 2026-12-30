# fugare

fugare 是一个自托管的 SSH / Nginx 暴力破解防护系统，由 **center**（管理面板、规则与事件中心）和 **agent**（部署在每台 Linux 主机上的执行端）组成。

- 读取 sshd、Nginx（含 Docker / Kubernetes 容器日志）、journald 日志，按规则窗口检测暴力破解与扫描行为。
- 命中后在本机通过 nftables 自动封禁来源 IP，到期自动解封；支持白名单、熔断和离线队列补传。
- 多台 agent 通过出站 WebSocket 接入 center，在面板统一查看服务器、事件、封禁决策与审计，并可下发规则和日志源配置。
- 内置可选的 AI 只读助手：可查询状态、回放日志并生成规则草案，规则需管理员人工审批。
- 支持 center 与 agent 的面板内更新/手动确认更新。

## 环境要求

- 构建：Go 1.26、Node.js（仅构建前端时需要，无 npm 依赖）
- 运行 agent：Linux + systemd + nftables，需要 root（或 `CAP_NET_ADMIN`）
- 本地开发可用内存 Enforcer，不需要 nftables

## 构建与本地运行

```sh
make dev          # 构建前端并以 :7261 启动 center，数据库 ./fugare-center.db
make test         # go test ./...
make center       # 构建 dist/fugare-center（内嵌 Web 面板、双架构 agent 与安装脚本）
```

本地运行后访问 `http://127.0.0.1:7261`。首次启动会自动创建管理员 `admin`：

- 初始密码优先取环境变量 `FUGARE_ADMIN_PASSWORD`；未设置时随机生成并只在启动日志中打印一次。用户名可用 `FUGARE_ADMIN_USERNAME` 覆盖。
- 常用参数：`-listen`（默认 `:8080`，环境变量 `FUGARE_LISTEN`）、`-db`（默认 `fugare-center.db`，环境变量 `FUGARE_DB_PATH`）、`-version`。

`make dev` 可用 `DEV_LISTEN=:9090 DEV_DB=./dev.db` 覆盖默认值。

## 一键安装（Linux 服务器，center + 本机 agent）

1. 构建发布包并上传到自己的下载地址（目录结构与上传说明见 `deploy/` 安装脚本）：

   ```sh
   make release VERSION=v1.0.0 DOWNLOAD_BASE=https://dl.example.com/fugare
   ```

2. 在目标 Linux 服务器执行：

   ```sh
   curl -fsSL https://dl.example.com/fugare/install-center.sh | sudo sh
   ```

脚本会安装 `fugare-center` 和 systemd 服务、生成并打印初始管理员密码，并默认接入本机 agent。常用参数：`--listen :7261`、`--admin-user` / `--admin-password`、`--no-agent`、`--auto-update`、`--uninstall`。

## 在其他 Linux 主机安装 agent

1. 在面板的服务器页创建一次性注册 token（默认 24 小时有效，明文只显示一次）。
2. 在目标主机执行：

   ```sh
   curl -fsSL http://CENTER:8080/install.sh | sudo sh -s -- \
     --center-url http://CENTER:8080 --token "$ENROLL_TOKEN"
   ```

安装脚本会自动探测 sshd 日志、宝塔/nginx 访问日志与容器日志，写入 `/etc/fugare/agent.json` 并启动 `fugare-agent.service`。之后也可以在面板中修改该主机的日志源。卸载：`sudo sh install.sh --uninstall`。

也可以手动注册和运行：

```sh
fugare-agent enroll --center-url http://CENTER:8080 --token "$ENROLL_TOKEN" --token-file /etc/fugare/agent-credentials.json
fugare-agent run --config /etc/fugare/agent.json
```

## 常用命令

```sh
fugarectl                                  # 交互菜单：重置管理员密码 / 查看账号
fugarectl passwd --db /var/lib/fugare/fugare-center.db
fugarectl token create --db /var/lib/fugare/fugare-center.db
fugarectl update --config /etc/fugare/update.json --check
fugare-agent update --config /etc/fugare/agent.json --check
```

其余构建目标：`make web`、`make agent`、`make ctl`、`make release`、`make clean`。更新配置与安装脚本见 `deploy/`。
