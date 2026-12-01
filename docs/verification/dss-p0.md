# DSS V1.2 P0 验证报告

**F15 已通过 Ubuntu 实验室签收，P0 生产验收待完成。** DSS 登录器使用未修改的 lshell wheel，独立写入器将结果保存到本机。实际站点仍需核对本机的 SSH 和 AppArmor 配置、GPU 以及内核日志源。

| 验证对象 | 本轮取值 |
| --- | --- |
| lshell 候选 | `0.12.0rc1`，仓库基线 `05fad5bbd5e7ba38d50971a7dc461852c81ca216`，源码树中未修改 lshell |
| 隔离环境 | Docker Desktop 的 Linux arm64 容器，Ubuntu 24.04.5 LTS，基础镜像摘要 `sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b` |
| SSH 与 Python | OpenSSH Server `1:9.6p1-3ubuntu13.20`，Python 软件包 `3.12.3-0ubuntu2.1` |
| 测试边界 | 容器无外部网络和对外端口。临时 SSH 主机密钥、用户密钥及合成账户用于本轮测试。原始规则与受控规则由不同回环端口提供对照 |

## 复现与证据

```bash
docker compose -f tests/e2e/compose.yaml -p lshell-dss-p0 run --build --rm ssh
PYTHONPATH=client/src python3 -m unittest discover -s client/tests -p test_shell_integration.py -v
```

Ubuntu 夹具运行结果为 **28 项通过**，包含 22 项 SSH 实环境行为测试及 6 项配置单元测试。另在同一 Linux 镜像运行了 lshell 解析器、执行流程及策略合并的 39 项回归用例，全部通过。拒绝用例保留允许正例与明确拒绝信号。候选配置的生产网段通过 OpenSSH 的有效配置查询验证，真实连接则用容器内两种回环源地址验证。目标服务器仍须对自己的 Include、Match 顺序和实际来源做验证。

仓库根目录直接执行 pytest 仍运行上游 `test/`。DSS 验证使用上述独立命令，后续由 T11 将该套件接入 DSS CI。

| 设计门槛 | 实测证据与状态 |
| --- | --- |
| F02、F03 · 正常入口 | `df -h`、`free -h` 经真实 SSH 交互和远程命令运行。模拟管理员及 aiops 在加入受控规则前后的登录输出一致。本轮夹具通过，真实既有部署升级测试留到 P5 |
| S01 · 认证和来源 | 默认公钥模式验证成功及拒绝路径，显式启用公钥或密码后，两种认证方式均可登录允许来源，错误来源仍被拒。目标网段规则有 `sshd -T -C` 证据 |
| S03 · 子系统和转发 | 外部 SFTP、默认 SCP、旧式 SCP 和 TCP 转发对受控账户按配置拒绝，外部 SFTP/SCP 对 aiops 仍可用。拒绝传输时关联了本次连接的拒绝记录。候选预检拒绝有效配置中的内置 SFTP 或未验证的 ForceCommand。内置子系统不纳入支持部署 |
| S25 · GPU | 夹具没有 `nvidia-smi` 和 GPU。固定查询候选及附加参数的限制必须在目标 GPU 主机验证。此项待验证 |
| S26 · 命令边界 | `df -h` 使用逐字固定白名单。遗漏参数、其他参数、重复参数、绝对路径和带引号的变体均实测不放行，交互与非交互一致。其他领域操作需要各自的参数验收 |
| F15、S32 · 原生输出与结果 | 上游 ECS 日志记录授权决定。DSS 在隔离 Docker 中用独立写入器另存 stdout、stderr 和退出码。正式安装版按 S32 拒绝启用未经验证的原生路由 |
| 内核日志来源 | 容器里 `dmesg` 的实际读取被拒绝，未装 `journalctl`。因此仍需在目标 Ubuntu 上验证受控特权读取及两者可用性，当前不能锁定日志源 |

### 上游公开制品对照

在同一隔离 Ubuntu OpenSSH 夹具离线安装 PyPI 的 `limited_shell-0.12.0rc1-py3-none-any.whl`，移除容器内的源码副本，并确认实际加载路径来自已安装制品。wheel SHA-256 为 `61ddccb9a9a92a2e31b833072515ae8d5fafbe2321269fd9e1a6e0a46f703eb3`，发布来源为上游提交 `415fb36259870054e36b6ee1007db83e2e1fcdab`。这是独立于 `05fad5b` 源码夹具的对照。[PyPI 制品及发布证明](https://pypi.org/project/limited-shell/0.12.0rc1/#files)

首轮上游 OpenSSH 回归 **22 项通过**。真实 SSH 收到 `df -h` 输出和退出状态，目标机的原生日志只有授权事件。DSS 对 `direct_exec` 的验证使用其专用夹具。

再次核对同一 wheel 的摘要和 `lshell/utils.py`，外部命令仍经 `bash -c` 启动。生产候选的登录 AppArmor 规则依赖固定程序的执行边界，F15 需要同时取得上游制品下的安全执行和可信结果采集证据。单独接收 SSH 输出只能证明客户侧可见结果。查询公开 PyPI 版本时，`0.12.0rc1` 仍是最高候选，GitHub 上游默认分支仍指向已检查的 `05fad5b`。[PyPI 发布记录](https://pypi.org/project/limited-shell/#history) · [上游源码](https://github.com/ghantoos/lshell/tree/05fad5bbd5e7ba38d50971a7dc461852c81ca216)

### F15 专项 Docker 复验

修复前在无外网 Ubuntu 24.04 arm64 容器中，两个固定查询均有 SSH 结果和上游授权事件，两个查询的 UTC 日分片新增记录数均为 0。修复后同样离线安装并校验原版 wheel，移开工作树的 lshell 副本。通过真实 SSH 执行预先批准的固定命令，独立 root 进程核对 Socket 对端 UID 与批准快照。夹具内无 Broker、Guard 或中心。

| 固定只读命令 | SSH 退出状态与输出 | UTC 日志验证 |
| --- | --- | --- |
| `/usr/bin/df -h` | 退出码 `0`，stdout 有 `Filesystem` | 关联启动与结果记录，参数、状态及脱敏输出一致 |
| `/usr/bin/df -h /usr/bin/dss-f15-missing` | 退出码 `1`，stderr 指向夹具中不存在的路径 | 关联启动与结果记录，参数、状态及脱敏输出一致 |

同一上游制品的既有 SSH 回归 **23 项通过**。另在隔离的 systemd 容器正式准备 Client，确认其为 Standalone，停止已启动的 Broker 并检查 Socket 已移除。在夹具中登记仅含 native 的 `system.disk_usage` 路由后，实际 `dss-admin policy set` 仍拒绝启用。草稿、批准策略摘要、正式 lshell 配置和管理 SSH 通过复核，S32 拒绝对照 **1 项通过**。现有日志与策略单元回归 **26 项通过**，含 UTC 日分片、滚动 30 天保留、输出脱敏与限长。复验分别证明上游 SSH 执行、正式策略拒绝和日志组件功能。

原版 wheel 的真实 SSH 专项与上游 SSH 回归合计 **25 项通过**。复验还覆盖写入器缺失、PTY 和复合命令拒绝，`devops` 读取 root 私有日志文件时被拒绝。组件用例覆盖启动落盘失败、启动确认后暂停、输出超限、退出超时、断连及结果落盘失败。日志复用现有 UTC 日分片、脱敏和滚动 30 天保留逻辑。

Docker 夹具绕过 AppArmor 标签检查并保留 seccomp。在 Ubuntu arm64 来宾机的 Linux `6.8.0-151-generic` 中，原版 lshell 用独立的 enforcing 配置执行同样的固定查询。受保护的参数入口接收上游的 `-c` 调用，只执行本次获准的 `df` 参数。实际子进程无法直接执行系统 Bash、运行未获准的程序或连接审计 Socket。[AppArmor 专项用例](../../tests/e2e/test_f15_native_kernel.py)

`dss-native-audit.service` 独立于 Broker。写入器校验受控 UID、GID 和专用 AppArmor 请求标签，从自身创建的进程采集结果。部署依赖专用 UID 的 SSH 准入控制，站点须保证同 UID 无 unconfined 的本地进程。服务使用 cgroup v2 回收实际查询及后代，轮转复用 root 日志任务。Linux 来宾机验证了服务重启、SSH 断连、查询超时和策略撤销。正式生产路由维持关闭，直到同一候选在目标 Ubuntu 完成签收。[Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)

Ubuntu 24.04 的 systemd 255 在显式设置 `User=root` 和启用 seccomp 沙箱时会提前移除 `CAP_SETUID`。写入器使用 system service 的默认 root 身份保留启动所需能力，查询启动器切换到专用非特权 UID 并验证结果。[systemd 255 源码](https://github.com/systemd/systemd/blob/v255/src/core/exec-invoke.c#L4477-L4490)

将原版 wheel 放在 `F15_WHEELHOUSE` 指向的目录，在仓库根目录执行。历史故障复现可使用 `DSS_F15_STOCK=1` 运行 `test_f15_requires_a_daily_native_execution_record`，该用例直连上游 lshell，预期报告两条缺少原生执行记录的失败。

```bash
docker build -f tests/e2e/Dockerfile -t dss-f15-recorded:local .
docker run --rm --init --network none --security-opt no-new-privileges \
  -e DSS_P0_FIXTURE=1 -e DSS_F15_CAPTURED=1 -v "$F15_WHEELHOUSE:/fixture-wheel:ro" \
  --entrypoint /bin/sh dss-f15-recorded:local -ec '
    cd /fixture-wheel
    echo "61ddccb9a9a92a2e31b833072515ae8d5fafbe2321269fd9e1a6e0a46f703eb3  limited_shell-0.12.0rc1-py3-none-any.whl" |
      sha256sum -c -
    python3 -m pip install --break-system-packages --no-index --no-deps --force-reinstall \
      ./limited_shell-0.12.0rc1-py3-none-any.whl
    mv /src/lshell /tmp/lshell-checkout-disabled
    cd /src
    python3 -c "import lshell; assert lshell.__file__.startswith(\"/usr/local/lib/\")"
    exec /bin/sh /src/tests/e2e/start-sshd.sh python3 -m pytest -q --tb=short \
      tests/e2e/test_ssh.py tests/e2e/test_f15_native.py -k "not installed and not requires_a_daily"
  '
DSS_T10_RELEASE_PREVIEW_IMAGE=dss-f15-final-release:local \
  python -m pytest -q tests/e2e/test_f15_native.py -k installed_client
```

SSH 回归镜像摘要为 `sha256:10b9201650e915195079358470e43281e725ed096632b6a92cfbbe6cd041c846`。Linux 单元、组件和集成回归 **571 项通过**。安装夹具的构建步骤见 [Client 平台发布工作流](../../.github/workflows/dss-tests.yml)。

### F15 离线打包候选复验

Ubuntu arm64 来宾机从同一个离线 wheel 清单安装 Client、Shared、原版 lshell 和依赖。清单的 SHA-256 为 `9d052145d64af3a535805fdb3d5886deb0309328a4256c8cee8ae163dc8c2850`。测试逐项校验 wheel 摘要并比较实际安装的 lshell 文件。来宾机按原样加载包内 AppArmor 和 systemd 资产，发布仅供夹具使用的固定查询策略，并以真实 SSH 得到退出码 `0` 和 `1`。同 UID 的普通进程和直接运行的请求入口都没有产生执行记录。

写入服务重启后仍可记录结果。日志目录失去私有权限时拒绝执行，轮转删除第 30 天之前的分区。断连、超时和撤销分别确认已经 `setsid()` 的子进程退出，检查执行 UID、GID、附加组和有效能力。独立 Ubuntu VM 专项 **1 项通过**，同一 wheel 清单的准备安装及 S32 拒绝对照 **1 项通过**。测试仅对固定 `df` 能力签收隔离证据。

```sh
DSS_F15_KERNEL_IMAGE=dss-f15-final-kernel:local DSS_F15_KERNEL_WHEELS=1 \
  F15_WHEELHOUSE="$F15_WHEELHOUSE" \
  python -m pytest -q tests/e2e/test_f15_native_kernel.py -k writer
```

来宾机镜像摘要为 `sha256:982d5763fd2b9cad4b9f28f6c3376f6a4f826eac2a4f6e366a801bbf9f217ba3`。目标部署仍须签收全机重启时的服务启用、站点原有管理 SSH、专用执行 UID 的站点入口及既有安装的升级或恢复。当前安装默认策略关闭原生路由。

### F15 Ubuntu 实验室签收

本次签收候选使用原版 `limited-shell 0.12.0rc1`。离线 wheel 清单的 SHA-256 为 `e0bd0a1ca56e15c7cf2448a296ad4d98b66c1d0b922e841879f13bf9c9772616`。首次升级预检复现原版 lshell 在只读沙箱中调用 `tempfile.gettempdir()` 失败。诊断命令改用沙箱已挂载的私有诊断目录后，发布预检和安装侧 S32 拒绝对照通过。

Ubuntu 24.04.5 arm64 QEMU 来宾机使用 Linux `6.8.0-151-generic`，整机重启前后启动 ID 不同。验收启动配置加载 AppArmor，自动启动独立写入器和 OpenSSH。复核站点 Include、既有审计记录及候选摘要后，管理账号可重新 SSH 登录，固定查询在无 Broker 的情况下返回 `0` 并写入新的启动和结果记录。原版 SSH 回归 **25 项通过**，同一候选的干净及既有 SSH 配置安装用例 **2 项通过**，Linux 单元、组件和集成回归 **571 项通过**。

升级和回滚使用安全资产布局相同的 `0.0.9` 验收前序包和 `0.1.0` 候选。两次交换均校验安装摘要、授权数据库 inode、策略批准摘要、本机审计分片及站点 OpenSSH Include。升级和回滚期间，同一 `aiops` 管理会话持续完成读写，另外复验 root 和 `aiops` 新登录。该前序包由同一 Client wheel 改版本元数据生成，用于复验兼容布局下的发布事务。Ubuntu 容器和 QEMU 来宾机的整套版本交换各 **1 项通过**。

```sh
DSS_F15_KERNEL_IMAGE=dss-f15-signoff-kernel:local DSS_F15_KERNEL_WHEELS=1 \
  DSS_F15_SYSTEM_REBOOT=1 F15_WHEELHOUSE="$F15_WHEELHOUSE" \
  python -m pytest -q tests/e2e/test_f15_native_kernel.py -k writer
DSS_T10_RELEASE_PREVIEW_IMAGE=dss-f15-acceptance-release:local \
  DSS_F15_RELEASE_KERNEL_IMAGE=dss-f15-signoff-release-kernel:local \
  python -m pytest -q tests/e2e/test_f15_release_acceptance.py
```

本次签收覆盖上述离线候选、隔离 Ubuntu 环境和兼容布局版本交换。生产原生路由仍关闭。实际站点配置及跨安全资产布局迁移留待对应现场验收。

## 审核与下一步

独立审核提出的关键修订已纳入测试：拒绝与传输异常分开判断、其他账户做基线对照、密码模式实际测试、逐次读取授权日志，并预检内置 SFTP 和 ForceCommand。夹具及候选配置都不能替代生产安装器的系统权限检查。

1. 在目标 Ubuntu/GPU 环境验证 GPU、实际来源和内核日志源，再冻结首发资源及参数清单。固定形式的只读命令已经验证可经 lshell 分派，但尚无生产级原生执行日志证据。
2. 在不启用未验证原生入口的前提下，下一项可独立推进 T02 的共享请求和策略契约，以及以受控替身验证 Guard 的输出采集。将通过验收的固定或动态只读命令登记到对应后端。
3. P0 的剩余证据补齐前，原生规则和目标平台支持范围保持候选状态。P1、审批、中心模式及生产发布仍分别按 [开发计划的阶段门槛](../plans/2026-11-30-dss-v1.2-development.md) 验收。
