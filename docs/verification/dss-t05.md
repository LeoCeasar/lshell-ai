# DSS V1.2 T05 本地策略管理验收

Standalone 管理命令、发布准入、旧会话撤销和回滚已接入 Client。以下证据来自隔离 Ubuntu OpenSSH 夹具。P0 生产门槛和 P1 阶段门槛继续按各自报告验收。

| 条款 | 本轮证据 |
| --- | --- |
| F16、E25 · 管理命令 | 使用真实管理员 CLI 验证查看默认值与当前值、改草稿、校验、差异预览、发布、解释、历史、回滚和暂停。越过本地日志上限被拒，放宽权限时改变候选会使旧确认失效。普通 UID 不能进入管理命令。回滚内容按当前边界重算，以新世代发布 |
| S27、E14 · 会话及进程撤销 | 使用真实 SSH 登录 devops，在同一会话执行固定查询并启动夹具中的受控子进程。收紧后确认会话和子进程退出，重连使用新世代。三条独立会话允许，第四条拒绝，紧急暂停主动关闭现有会话。使用同一上游 lshell 的 aiops 保持原行为，管理员访问可用 |
| S30、E06 · 失败和恢复 | 上游 `policy-show` 校验失败发生在暂停之前。中断进程分别发生在写入第一个活动工件之后、候选已验证但准入尚未恢复时。SSH、Broker、Guard 和 HTTP Worker 对中途发布的状态拒绝执行。新世代验证后恢复。手工改动独立 lshell 生效配置时，新 SSH 会话被拒绝 |
| R07/R08 · 版本与审核 | 发布锁和持续暂停标记由 root 控制。执行锁仅供 `dss-runtime` 的受信服务访问。历史保留失败的发布尝试，未恢复准入的候选不可作为回滚点。通过 SSH 和 sudo 发布时分别保留原始 Linux 登录 UID 及执行 UID |
| R10 · 健康端点 | 预览及发布都核对允许的服务范围和端点数据。缺少对应端点拒绝，合格健康配置按世代和摘要安装，独立 Worker 仍在每次请求时复核 |

实现选择是用 `/opt/dss/bin/dss-shell` 校验准入和已批准配置，再执行固定 lshell。专用配置写入 `/etc/dss/lshell-devops.conf`，避免被上游共享 Include 当作其他账号的默认规则。`dss-admin policy edit --file PATH` 读取受保护的草稿文件，无参数时从标准输入读取。`diff` 提供本次确认摘要，`apply --confirm DIGEST` 接受匹配的摘要。新装默认权限保持关闭。

## 复现

```bash
PYTHONPATH=shared/src:client/src python -m pytest -q shared/tests client/tests tests/integration
docker compose -f tests/e2e/compose.yaml -p lshell-dss-p0 run --build --rm ssh
docker run --rm --init --network none -e DSS_P0_FIXTURE=1 lshell-dss-p0-ssh \
  python3 -m pytest -q tests/e2e/test_policy_sessions.py -k distinguishes
python -m build --wheel --no-isolation --outdir /tmp/dss-wheels client
```

源树 **84 项通过、1 项跳过**，Ubuntu 常规夹具 **66 项通过、2 项跳过**。管理员归因另在独立容器验证两位管理员的真实 SSH 与 sudo，**1 项通过**。常规夹具启用 `NoNewPrivileges`，因此跳过 sudo 单例，另有一项由非 root 实环境覆盖。独立环境中重新安装了 Client wheel，并验证 `dss-admin policy --help`。

## 阶段边界和下一项

- [P0](dss-p0.md) 仍需 F15 原生结果日志、目标 GPU 和内核日志源证据。T05 的 SSH 测试使用固定合成规则验证版本切换，生产注册表继续保持关闭。
- T10 在目标环境验收独立程序与服务的安装、`dss-runtime` 成员、OpenSSH 生效配置、专用 Linux UID 和安装事务。T09 承接中心策略验证、Managed 下本地收紧以及中心应用回执。
- 下一项是 T06。先用可控时钟、并发 SQLite 和可计数的 Docker 替身验证本地批准、短码、消费前撤销、策略换代失效及崩溃恢复。真实专用容器重启用于 P2 验收，生产启用仍受 P1 阶段门槛约束。

## 独立模式开闩收据与紧急暂停

发布在移走原暂停票据前先持久化释放屏障。SSH 与 Socket 在候选开闩收据同步后才解除该屏障。故障注入覆盖目录同步和假定回退写入均不可用，重建门闩对象后入口仍拒绝；基于已保存票据的恢复可重新开闩。此前已开闩的候选通过世代、清单摘要和受保护归档补记最终历史。真 SSH 用例覆盖最终历史写失败后立即暂停、同时损坏活动工件、发布下一版和继续回滚的组合。开闩前中断的候选保持未应用。

紧急暂停遇到正在执行的发布时，最多等待 35 秒取得发布锁。已处于暂停时，即使票据权限损坏导致更新失败，也会结束旧 SSH 会话并排空，再报告票据错误。普通策略写入继续沿用即时锁竞争检查。

本轮独立复核后用真实 SSH 运行故障专项，**6 项通过**。Ubuntu 真 SSH 全量夹具 **88 项通过、9 项跳过**，Client wheel 构建成功。
