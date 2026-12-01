# DSS V1.2 T04 只读操作与执行日志验收

本轮实现了固定只读调用、独立非 root Guard 和 HTTP Worker、受保护的执行日志以及 UTC 分日轮转。代码经独立审核及复核。**已验证下表中的隔离环境行为，目标机上的 P0/P1 生产门槛仍未通过。**

| 条款 | 已取得的证据 | 生产验收余项 |
| --- | --- | --- |
| F04、R09 · 系统只读 | 真实 SSH 通过固定 `dssctl` 入口调用不依赖 Broker 的非 root Guard。CPU、内存、磁盘、运行时长均返回实际 Ubuntu 输出。Guard 记录发起 UID、执行 UID、标准化 argv、状态及有界输出 | 锁定实机 GPU 查询字段、驱动和内核日志来源。两种内核日志及 GPU 的适配代码已实现，当前无目标机实测 |
| F04、S05、R10 · Docker 只读 | 真实 SSH 到 Broker，再经固定本机 Unix Socket 接入测试 Engine。检查容器范围、完整 ID、日志行数和读字节限额。日志凭据样本被移除，inspect 与 ps 只有显式字段，拒绝目标未调用 Engine | 未连接实际 Docker Engine。需要在目标机验证 API 版本、日志驱动、生产容器身份和出日志的数据分级 |
| F04、S08、R10 · HTTP | 真实 SSH 到 Broker，再到只接受 root 的独立非 root Worker。仅向批准的 IP、端口及路径发 GET，不读取或转发正文、不跟随重定向。拒绝不同策略世代及同世代改写的端点文件，拒绝普通 UID 直连 Worker | 真实业务 health/TLS 环境和操作系统网络限制待 P5。端点 SHA-256 写入批准清单，T05 负责协调端点文件和策略的实际发布 |
| F19、R21、S21 · 日志 | Linux 与源树测试覆盖私有目录、0600 分区、不可符号链接、UTC 跨日、保留最近 30 个日分区、锁等待上限和模拟部分写入失败回退。结构化检查结果和有界 stdout/stderr 均留在本机，截断时省略未完成行。真实 Guard 审计文件对 devops 不可读，日志目录失去保护时不向调用方返回查询输出 | 启用并实测 systemd 轮转任务、生产日志容量与告警。任意业务日志可能含未标记凭据，需要数据源审查。F15 独立验收原生 lshell 输出采集 |
| S19 · 后端失败 | 假 Docker 和本地 HTTP 短读测试覆盖提前结束。捕获后端超时时，日志记录机器可读错误、未知的后端退出状态且不回显内部诊断。请求读取和 TLS 握手使用剩余期限 | 目标机 cgroup、会话生命周期和真实负载的超时边界仍需验收 |

当前 Docker 只读实现直接使用 [Docker Engine API v1.44](https://docs.docker.com/reference/api/engine/version/v1.44/) 的固定本地端点。检查 Docker Python SDK 7.2.0 实现时发现，其流式日志助手会关闭底层 Socket 超时并按日志帧声明的长度执行读操作。因此这里实现了有界、只读的 HTTP 适配器，没有在 Broker 内开放 SDK 客户端或通用 Engine 路由。

## 验证

```bash
PYTHONPATH=shared/src:client/src python -m pytest -q shared/tests client/tests tests/integration
docker compose -f tests/e2e/compose.yaml -p lshell-dss-p0 run --build --rm ssh
```

- 源树 **76 项通过，1 项跳过**。Ubuntu 夹具 **57 项通过，1 项跳过**。macOS 环境缺 Linux 对端凭据，Ubuntu root 测试进程由实际非 root 场景补证。两套包含重复用例，数量不相加。
- 构建并重新安装 Client wheel，复验了只读入口、工作进程入口及分日留存任务打包。E2E 使用预绑定的真实 Linux Socket 和临时 UID，通过启动器模拟 systemd 交接，未实际启用目标机单位。
- 独立审核发现的部分敏感行、锁等待、HTTP 提前 EOF、TLS 时间预算、跨世代请求、同世代端点漂移和夹具误运行风险均已处理。

## 下一步

按计划推进 T05。优先把候选生成、配置与端点摘要、管理员预览、受控账户暂停、旧会话撤销、应用回执和可验证回滚接成一条流程。生产能力登记依然关闭，直至目标机 GPU、内核日志、原生 F15 与部署隔离条件具备实测证据。
