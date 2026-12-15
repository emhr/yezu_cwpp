# Yezu CWPP

学习版主机健康监控平台。Go Agent → HTTP 心跳 → Go Server → MongoDB → 内嵌中文管理页。仅保存最新快照，告警随指标恢复自动消失。暂未实现入侵检测、历史事件和通知。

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

远端使用 HTTPS 反向代理并设置 SERVER_URL，例如 https://monitor.example.org（无末尾斜杠）。也可用 SSH 隧道转发远端 8787 到本机 8787。管理页默认仅绑定回环地址。演示版共享上报令牌，持有者可以覆盖其他主机的记录。Compose 使用 MongoDB 初始化管理员账户，仅建议在隔离的学习环境使用。

## 阅读和验证

1. agent/main.go 每 30 秒采样上报，CPU 采样窗口 1 秒，磁盘统计系统分区。
2. server/main.go 校验令牌和指标，按 ID 更新 yezu.hosts，以服务端接收时间为准。
3. core/model.go 超过 90 秒离线，CPU 或内存达到 85%、磁盘达到 90% 时告警。离线主机展示最后一次指标。
4. server/index.html 每 10 秒请求 GET /hosts。搜索主机名、IP 或 ID。
5. go test ./... 检查真实采样、鉴权、重复注册、离线边界和告警。go vet ./... 静态检查。
6. 在独立测试环境生成上述 .env 后运行 sh smoke.sh（另需 curl、Python 3）。脚本启动 Compose、重复上报一台模拟主机并检查 MongoDB 回读，保留测试记录和服务。
