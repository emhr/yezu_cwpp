# Yezu CWPP v0.5

学习版主机健康监控平台。Go Agent → gRPC / Protobuf → Go Server → MongoDB → 内嵌中文管理页。资产保存最新快照，告警支持历史回看和确认。暂未实现入侵检测和外部通知。

## 更新内容

- v0.5 安全事件与告警中心。记录控制台管理员登录成功和失败，失败合并计数，5 分钟无新失败自动结束。每 15 秒检查最新心跳，离线时不把上次资源异常标为恢复。相同主机、同类持续告警只保留一条，确认后仍跟踪，恢复后再次触发会生成新记录。MongoDB events 集合保留已结束事件约 30 天。页面最多展示 300 条，活动告警优先。控制台登录审计不包含宿主机 SSH 日志。
- 软件包采集默认关闭，若需要可在 Agent 环境中指定 PLUGINS=process,port,container,software。

- v0.2 采集插件注册表。通过 PLUGINS 配置启用的内置插件，逗号分隔，默认 process,port,container，可选 software。新插件需编译进 Agent，不支持动态加载。
- v0.3 心跳和资产快照独立使用 gRPC 一元调用。协议见 wire/agent.proto。旧 HTTP Agent 需要同步升级。
- v0.4 登录、退出和主机资产详情。点击「查看资产」切换进程、TCP 监听、Debian/Ubuntu 软件包和 Docker 容器。每两分钟更新一次，每类最多 3000 条。低权限时端口所属 PID 可能缺失。非 Debian 系系统不支持 dpkg 盘点。
- 适用于学习与隔离测试。会话在内存中保存 8 小时，服务重启需重新登录。Web、gRPC 分别只映射到 127.0.0.1 的 8787、8788，禁止直接暴露到公网。

## 单机启动（Linux / macOS，Bash）

需要 Go 1.25+、Docker Compose v2、OpenSSL。先在项目目录生成一次凭据，已有 .env 请保留。MongoDB 只在首次初始化卷时读取初始密码。

```bash
umask 077
if [ ! -e .env ]; then
  printf 'AGENT_TOKEN=%s\nADMIN_PASSWORD=%s\nMONGO_PASSWORD=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 18)" "$(openssl rand -hex 24)" > .env
fi
docker compose up -d --build --wait
go build -o yezu-agent ./agent
export AGENT_TOKEN=$(sed -n 's/^AGENT_TOKEN=//p' .env)
./yezu-agent
```

打开 http://127.0.0.1:8787 ，账号 admin，密码见 .env 中的 ADMIN_PASSWORD。Agent 在宿主机运行，Ctrl+C 退出。docker compose down 停止服务并保留数据卷。已有 MongoDB 时可设置 MONGO_URI、ADMIN_PASSWORD 和 AGENT_TOKEN，直接 go run ./server。

## 多主机

每台机器单独运行 Agent，只分发 AGENT_TOKEN。首次启动在工作目录创建 agent.id，重启请保留，克隆主机时不要复制。也可显式指定 HOST_ID。每台机器用不同 ID，相同 ID 会覆盖同一条记录。IP 取第一个非回环 IPv4，多网卡时可能不是管理地址。

远端 Agent 通过 SSH 将本机 8788 转发到管理服务器的 127.0.0.1:8788，GRPC_ADDR 默认为 127.0.0.1:8788，仅接受回环 IP。远程浏览器同理转发 8787。当前版本没有内置 TLS，所有 Agent 共享上报令牌，持有者可覆盖其他主机记录。Compose 数据库使用初始化管理员账号。

## Docker 资产（可选，Linux systemd）

单独的 systemd 任务每分钟执行 docker ps -a，仅导出名称、镜像、状态。不给 Agent 授予 Docker 控制权限。以管理员身份执行以下步骤。运行 Agent 的用户需要 yezu-readers 补充组，重新登录或重启服务后生效。systemd DynamicUser 可在 Service 段添加 SupplementaryGroups=yezu-readers。

```bash
getent group yezu-readers || groupadd --system yezu-readers
install -m644 deploy/yezu-inventory.* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now yezu-inventory.timer
systemctl start yezu-inventory.service
```

## 阅读和验证

1. agent/main.go 每 30 秒采样，agent/plugins.go 独立采集资产。
2. server/rpc.go 校验令牌，按主机 ID 写入 yezu.hosts 和 yezu.inventory。保留最新快照。
3. core/model.go 超过 90 秒离线，CPU 或内存达到 85%、磁盘达到 90% 时告警。
4. server/login.go 处理会话，server/index.html 每 10 秒刷新主机，详情页重新打开可获取最新快照。
5. 运行 go test ./... 与 go vet ./...。准备好 .env 后在独立环境运行 sh smoke.sh（需要 curl、Python 3、Go 和 Compose），启动服务、上报测试主机并验证回读。脚本退出后保留服务与测试记录。
