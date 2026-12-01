# DSS V1.2 T03 本地执行边界验收

**检查点结论**　固定 CLI、用户与管理员 IPC 隔离、独立策略校验，以及非特权 Guard 的固定执行、有界采集和跨进程配额有测试证据。T03 的目标主机会话管理、AppArmor、cgroup 和网络隔离仍待验证。P0、P1 的生产门槛仍未通过。

| 条款 | 已验收证据 |
| --- | --- |
| R02/R12 · 固定入口 | Ubuntu OpenSSH 实际执行编译器显式放行的 `/opt/dss/bin/dssctl status`，收到 Broker 的 JSON 状态。未知命令和重复 `--tail` 结构化拒绝。CLI 不接受通用执行或任意 Socket 参数。正式 wheel 可安装运行 `dssctl --help` |
| S04/S09 · 对端身份 | Linux `SO_PEERCRED` 提供 PID、UID、GID。服务先判断 UID，随后按限时限帧解析请求。实际创建不同 Linux UID 验证，未授权 UID 即使能连接也不会进入分派。管理员 Socket 为 root 独立入口，普通账户在文件权限层被拒绝 |
| R05/R06/R13 · 决策与审批 | 默认 DisabledProvider 返回 `AUTHORIZATION_UNAVAILABLE`。启用的 Provider 也要等能力、参数、约束和稳定资源 ID 校验后才收到申请。本阶段不会执行审批操作，也不会把 managed 视作 standalone 或让运行时快照覆盖产品硬禁止 |
| R07/R08 · 读取活动策略 | Guard/Broker 从保护目录读取。通过独立已批准摘要将运行文件绑定到同一 manifest 和世代。实测改动已批准文件后拒绝读取。实际应用 pin、暂停账户与跨入口回滚由 T05 实现 |
| S19/R24 · 有界执行 | Linux 普通 UID、调用线程的 `NoNewPrivileges`、固定绝对 argv、清洁环境。超时杀死本进程组，正常退出也清理同组测试后代；stdout 和 stderr 共用字节预算。预置按专用组隔离的保护文件后，root Broker 与非特权进程竞争同一配额槽，其他测试账户无法占用该配额 |
| R21/F15 · 日志边界 | E2E 在没有 Broker 时实测 Guard 提取退出状态、截断标志和输出，测试记录接收点为内存。默认 Guard 尚无受保护记录接收端，因此生产 CLI 拒绝相应命令。F15 的原生记录与 F19 的分日留存继续分别验收 |
| R25 · 服务边界 | 隔离环境实际启动 Broker 入口两次，SIGTERM 停止后清理两个 Socket。异常退出留下旧 Socket 时目前拒绝覆盖，由后续服务安装及监控层验证安全恢复。当前服务不注册业务 Handler 或管理员变更操作 |

## 复现与审核

```bash
PYTHONPATH=shared/src:client/src python -m pytest -q shared/tests client/tests tests/integration/test_policy_publication.py
docker compose -f tests/e2e/compose.yaml -p lshell-dss-p0 run --build --rm ssh
```

源树测试 **61 项通过，1 项跳过**，跳过的是 macOS 上不可用的 Linux 对端凭据。Ubuntu 真实夹具 **43 项通过，1 项跳过**。Ubuntu 夹具不在 root 测试进程运行普通用户 Guard 的单元测试，同等行为由 `runuser` 驱动的真实非特权测试覆盖。已重新构建共享及 Client wheel，在隔离环境验证入口。

独立审核和复核提出的提前拒绝未授权 UID、审批前稳定资源解析、活动 manifest 与世代核验、重复选项拒绝、Linux 权限、同组进程清理及配额文件的跨用户访问问题已经修复并回归。生产安装仍须验证专用组成员、目标机资源和网络隔离。

## 下一步

进入 T04，先实现受保护的目标机执行日志、脱敏和 UTC 分日留存，再用可验证的固定只读 Handler 接入受控入口。随后由 T05 将活动策略 pin、受控账户暂停与旧会话撤销接入。计划中仍需明确的目标主机事项包括生产环境的 Guard 启动方式和 cgroup、AppArmor、会话限制、GPU、内核日志源及 F15。
