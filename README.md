# Yezu CWPP v1.4.0

学习版主机健康监控平台。Go Agent → gRPC / Protobuf → Go Server → MongoDB → 内嵌中文管理页。资产保存最新快照，告警支持历史回看和确认。暂未实现入侵检测和外部通知。

## v1.4.0 使用指南

- **安全态势** 展示最近快照、待确认分布和七日新增告警。趋势按 UTC 首次触发时间统计，排除审计记录。事件列表和待确认统计最多取 300 条，活动告警优先。
- **资产中心** 按主机关联容器、镜像、进程和端口，支持分类、搜索和分页。镜像按容器引用计数，同一镜像可出现多次。进程数量受采集上限影响。
- **事件与告警 → 处置** 支持备注、误报、临时例外和撤销。误报和例外只影响本次告警 24 小时，期间继续检测。恢复后再次触发会生成独立记录。每条事件最多保留最近 100 条处置记录。
- **策略中心** 调整 CPU、内存和磁盘使用率阈值（1–100%）、心跳超时（60–3600 秒）、健康检查间隔（10–300 秒且不超过超时）。保存至 MongoDB settings 后触发重新评估。策略全局生效，Agent 采样周期不变。

### 离线报告

在「镜像安全」选择已有的 Trivy 镜像 JSON，查看软件包、漏洞和修复版本。未提供 Packages 的报告只能从漏洞记录提取关联包。可用以下命令为自有镜像生成报告，替换 IMAGE 为镜像名。

```sh
trivy image --format json --list-all-pkgs --output image.json IMAGE
```

在「Kubernetes」导入 Node 和 Pod 清单，查看节点就绪情况、Pod 归属、镜像及显式配置的特权、UID 0、hostPath 和宿主机命名空间共享。可在有读取权限的环境导出清单。

```sh
kubectl get nodes,pods -A -o json > cluster.json
```

两类文件均限 32 MiB，浏览器在本地解析，刷新后清空。控制台不执行扫描、不连接集群，导入结果不写入告警库。清单可能包含环境变量等敏感信息，请妥善保管并避免提交到 Git。

### 预览和测试

在项目根目录执行 `node preview.cjs` 后打开 yezu-preview.html。预览使用模拟数据，刷新即重置，无需连接 MongoDB。正式版可沿用 v0.7.1 Agent，更新服务端后刷新页面。

```sh
go test ./...
go vet ./...
node --test server/baseline.test.cjs server/console.test.cjs
```

运行 MongoDB 集成测试前，将 TEST_MONGO_URI 指向专用测试实例。

## v0.8 容器配置基线

在容器安全页按检查项或容器展开明细，支持按主机、容器和检查项搜索，按结果筛选，导出筛选后的 CSV。导出包含主机与容器标识，请控制文件访问范围。

沿用 v0.7.1 的六项配置规则，进程告警单独统计。每个运行中容器贡献六个检查结果，整体通过率等于通过项次除以有效总项次。过滤只改变明细和导出。计时依赖浏览器与服务器时钟，超过 150 秒、名单不全或升级前缺少结果的快照不计入。首次升级需等待新版服务端收到下一份 v0.7.1 Agent 完整快照。此功能只反映已有规则的检查情况，不代表完整 CIS 认证。

运行 go test ./... 与 node --test server/baseline.test.cjs 验证统计逻辑。

## v0.7.1 容器进程

打开「容器安全 → 容器进程 → 查看进程」，或从主机资产的运行中容器进入。按名称、宿主机 PID 或父 PID 搜索。每分钟更新快照，单个容器最多显示 1000 条，每台主机最多 8000 条，安全规则仍检查本轮所有进程。进程名由 Docker top 的 comm 字段提供，可能被系统截短，不包含命令参数和环境变量。PID 采用宿主机视角，与容器内部显示的值可能不同。仅保存最新快照，已停止容器没有历史进程列表。

## v0.7 容器安全

登录后选择「容器安全」或访问 /#docker。资产页列出全部容器，安全页只检查运行中的 Docker 容器，按容器和规则分别计数。共享宿主机网络可能是预期配置，请结合业务确认。进程名匹配仅作排查提示，不证明入侵，不会阻断进程或重启容器。

- 配置检查覆盖特权模式、共享宿主机 PID 和网络、额外 SYS_ADMIN 或 ALL 能力、常用 Docker 套接字路径和部分可写宿主机关键目录。
- 生命周期审计覆盖创建、启动、退出、重启、删除、OOM。按 3 分钟窗口读取 Docker 事件并去重。事件缓存容量有限，服务离线过久时可能缺失。每分钟检查进程名，可能漏掉短时进程。v0.7.1 上报进程名和宿主机 PID、父 PID，不上报进程参数、环境变量或完整挂载列表。
- 同一个容器的持续风险在新快照中合并。下一次完整扫描不再命中时关闭，停止容器也会导致对应告警关闭。快照超过 150 秒会提示过期，不能据此断言主机安全。
- 仅支持 Linux Docker Engine。先升级服务端、安装新版 Agent，再按下文配置主机安全及 Docker 资产任务。Agent 需同时设置 YEZU_SECURITY=1 和 YEZU_DOCKER_SECURITY=1，修改后重启 Agent。未开启 Docker 安全时不上传该快照。旧版 Agent 不提供安全扫描结果。
- 本地运行 go test ./...。可选集成测试在隔离测试环境设置 TEST_MONGO_URI 后执行 go test -count=1 ./server -run TestEventLifecycle。模拟样本验证告警和恢复，不执行任何可疑工具。

## v0.6 主机安全

在事件中心按 SSH 登录、文件变更、采集异常筛选。Linux Agent 默认不启用此模块。先升级服务端，再用新 Agent 覆盖 /usr/local/bin/yezu-agent。需要 systemd、journalctl 和 OpenSSH。以下命令以管理员身份在项目目录执行，假设已安装 yezu-agent.service，且当前系统采用 systemd-journal 组。

```bash
getent group yezu-readers || groupadd --system yezu-readers
install -m644 deploy/yezu-ssh.service /etc/systemd/system/
mkdir -p /etc/systemd/system/yezu-agent.service.d
printf '[Service]\nSupplementaryGroups=yezu-readers\nEnvironment=YEZU_SECURITY=1\n' > /etc/systemd/system/yezu-agent.service.d/security.conf
systemctl daemon-reload
systemctl enable --now yezu-ssh.service
systemctl restart yezu-agent
```

独立的临时账号拥有 journal 读取权限，服务隔离网络，每 30 秒读取 ssh.service 和 sshd.service 最近 5 分钟最多 2000 条日志。只解析标准 Accepted / Failed 记录。账号、来源 IP、时间和结果会存入受限快照及服务器审计记录，已结束事件保留约 30 天。无原始日志上报。主 Agent 不需要日志组权限。限流、非标准日志、时钟偏差和长时间离线可能造成漏报。每台主机同一来源 IP 在 5 分钟内累计失败 5 次触发告警，降到阈值以下自动恢复。

每 30 秒比对 /etc/passwd、/etc/group、/etc/hosts 和 /etc/ssh/sshd_config 的 SHA-256。首次上报建立基线，仅代表首次观察到的状态。内容恢复后告警自动关闭，确认告警不会重置基线。采样间短暂变化、文件权限和目录内其他配置不在监控范围。停用时移除 YEZU_SECURITY 环境设置、重启 Agent 并停止 yezu-ssh.service。

## 更新内容

- v0.5 安全事件与告警中心。记录控制台管理员登录成功和失败，失败合并计数，5 分钟无新失败自动结束。默认每 15 秒检查最新心跳，离线时不把上次资源异常标为恢复。相同主机、同类持续告警只保留一条，确认后仍跟踪，恢复后再次触发会生成新记录。MongoDB events 集合保留已结束事件约 30 天。页面最多展示 300 条，活动告警优先。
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

单独的 systemd 任务以 root 身份每分钟读取 Docker 资产、配置、进程名和事件，在 /run/yezu-inventory 生成受限快照。常驻 Agent 无需 Docker 控制权限。确保 /usr/local/bin/yezu-agent 是可信构建且仅管理员可写。以管理员身份执行以下步骤。运行 Agent 的用户需要 yezu-readers 补充组，重新登录或重启服务后生效。systemd DynamicUser 可在 Service 段添加 SupplementaryGroups=yezu-readers。

```bash
getent group yezu-readers || groupadd --system yezu-readers
go build -o yezu-agent ./agent
install -o root -g root -m755 yezu-agent /usr/local/bin/yezu-agent
install -m644 deploy/yezu-inventory.* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now yezu-inventory.timer
systemctl start yezu-inventory.service
```

## 阅读和验证

1. agent/main.go 每 30 秒采样，agent/plugins.go 独立采集资产。
2. server/rpc.go 校验令牌，按主机 ID 写入 yezu.hosts 和 yezu.inventory。保留最新快照。
3. core/model.go 默认超过 90 秒离线，CPU 或内存达到 85%、磁盘达到 90% 时告警。
4. server/login.go 处理会话，server/index.html 每 10 秒刷新主机，详情页重新打开可获取最新快照。
5. 运行 go test ./... 与 go vet ./...。准备好 .env 后在独立环境运行 sh smoke.sh（需要 curl、Python 3、Go 和 Compose），启动服务、上报测试主机并验证回读。脚本退出后保留服务与测试记录。
