# DSS V1.2 无 GPU 试用发布验收计划

## 范围

在 Ubuntu 24.04 隔离环境验收 DSS Client、中心和 Nginx。中心使用正式容器制品。Client 使用最终离线 wheel，依赖内核的用例在 Docker 启动的 Ubuntu 来宾机运行。试用范围包括 SSH 强制入口、会话内逐命令授权、系统只读查询、限定测试容器的审批重启、审计、部署和恢复。只读查询与容器范围由测试策略限定。

[V1.2 设计](../DSS_开发设计方案_V1.2.md) · [发布验收记录](../verification/dss-release.md) · [现场交接](../verification/dss-target-host-handoff.md)

## 验收步骤

| 步骤 | 执行与通过条件 | 用例与入口 |
| --- | --- | --- |
| 1. 固定候选 | 保存源码快照、上游 lshell 版本与 wheel、Client 和 Shared 及依赖的 `SHA256SUMS`、中心与 Nginx 镜像标识。记录架构、部署脚本来源及测试策略和容器范围。每份测试报告对应同一源码快照，版本切换专用衍生 wheel 单独记录。 | T11 · `tests/acceptance/test_traceability.py` |
| 2. 验证 SSH 和权限 | 干净环境与已有 SSH 配置各用正式预检和安装入口。对照已有及新建的管理员 SSH，检查同一受控会话中先允许、再拒绝、再允许。核对非交互 SSH、独立管理员、sudo 拒绝、Docker Socket 隔离和审计。 | F02、F03、F14、S05、S08 · `test_client_preflight.py`、`test_policy_sessions.py`、`test_os_boundary.py` |
| 3. 验证激活及重启 | 从冻结 wheel 安装、激活来宾机。重启后复查 systemd、AppArmor enforce 和开机准入，核对平台检查失败时受控入口关闭并保留管理员入口。 | S31、E16、E17、E23 · `test_client_boot_admission.py` |
| 4. 验证升级及回滚 | 在干净环境和已有 SSH 配置中运行正式升级和回滚，核对当前服务版本、既有及新建的管理员 SSH、策略摘要、账本 inode 和撤销记录。回滚后重启，并核对原配置和原有暂停状态。 | F03、F14、F18、E15、E16、E23 · `test_client_release_commands_kernel.py` |
| 5. 验证中心与审批 | 用打包中心和真实 Nginx 执行安装、TLS、备份和恢复。双 Client 使用独立身份和测试资源。核对网页批准与短码兑换只在获准的容器各执行一次，断网、过期、越界和重复动作无额外调用。检查策略发布、回滚及有效只读查询。 | F06–F13、F17、F19、E03、E15、E21–E23 · `test_lifecycle.py`、`test_managed_tls.py`、`test_managed_two_clients.py` |
| 6. 核对投用条件 | 逐项核对实测记录，固定实际站点批准的能力、参数与资源范围。对拟接管的入口复查独立管理员 SSH、账号权限、目标内核和制品架构。记录跳过、失败、缺失证据及评审结果。 | T11 · [发布签收](../verification/dss-release.md#候选签收) |

随包能力清单保持默认拒绝。试用夹具通过专用测试策略授权。完整 V1.2 的 79 项验收、GPU、实际内核日志源、业务 Docker 查询和业务 API 证据按原发布记录继续跟踪。

## 候选复验后的处理顺序

1. 修复原版 lshell 对登录日志模式的影响。已在 Docker 中验证 root 持有、专用 `devops` 组可写的测试文件保持 `0620`，且原版 lshell 成功记录命令。下一候选需验证日志的安装和迁移、可信所有权标记、两份 AppArmor 日志规则、升级回滚和旧日志保留。用同一原版 wheel 验证允许的命令写入日志以及日志模式检查结果。
2. 在单独的来宾机复跑断电或中断后的激活恢复，收集本地 SQLite 竞争的触发点和时序。先验证 SSH 源检查、独立管理员和平台准入，再完成真实重启后的回执复核。
3. 单独复跑双 Client 的过期查询和在线策略应用，记录中心失败的响应码、Client 生效版本和失败时间。核对旧授权和旧短码均无额外 Docker 执行，再签收双 Client 矩阵。
4. 以同一修订后的源码快照和最终制品在两类 Ubuntu 24.04 来宾机执行安装、激活、升级、回滚和重启。保存结果后按发布验收记录提交试用范围签收。

## Ubuntu 22.04 兼容验收

Ubuntu 22.04 使用系统 Python 3.10 和默认的 OpenSSH `ssh.service`。Ubuntu 24.04 使用系统 Python 3.12。独立管理员以 root 安装 Client。验收沿用现有的账号隔离、SSH 和开机准入要求。

1. 用官方 Ubuntu 22.04 镜像确认默认 Python、OpenSSH、systemd 与 AppArmor 版本，运行当前预检，并只编译三份 AppArmor 策略记录差异。
2. 为 Python 3.10 构建离线 wheel，验证文件校验、离线依赖解析、默认 SSH 单元及 PAM 切换。Jammy 使用 AppArmor ABI 3.0 和 systemd 管理的 Broker Socket。核对编译策略与内核导出的策略摘要，以及实际执行、文件和 Unix Socket 隔离。安装失败时受控准入保持关闭。
3. 在 Ubuntu 22.04 amd64 来宾机复跑预览、激活、同会话逐命令检查、原生执行、管理 SSH、重启、升级、回滚和紧急停用。在 Ubuntu 24.04 复跑相同基线，两个平台制品各自固定。
4. 按[发布验收记录](../verification/dss-release.md#2026-12-02-ubuntu-2204-兼容验收)汇总两个平台的证据。L20 正式切换仍需使用实际管理员通道和目标环境证据。
