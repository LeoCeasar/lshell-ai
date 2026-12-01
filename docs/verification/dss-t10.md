# DSS V1.2 T10 部署与恢复验收

## 中心制品检查点

在 Docker Desktop 的 Linux arm64 容器中运行候选中心和实际 Nginx。两个探测器使用独立的管理来源地址，按测试 PKI 校验 HTTPS。每次恢复使用独立的 Compose 项目、状态卷和预置的替换信任锚。

| 范围 | 验收证据 | 当期结果 |
| --- | --- | --- |
| E23 · 安装与网络 | 预览未建容器。重复安装保留同一容器。中心无网络及 Docker Socket 挂载，入口通过 HTTPS 转发后才就绪。管理页面与审核接口对允许来源正常，拒绝来源携带有效管理员凭据、mTLS 凭据或伪造来源头仍返回 403。拒绝来源可使用符合约定的登记和机器接口 | Docker 隔离验收通过 |
| E15 · 升级、回滚和卸载 | 两个本地镜像实际 ID 不同，入口分别加载不同发布目录，真实 HTTPS 响应证明已切换入口配置。旧标签改指、选择另一份管理配置和原 CIDR 文件内容漂移均在变更前拒绝。候选启动失败时，旧制品与原入口配置恢复。回滚前后原请求仍为 `CONSUMED`。卸载保留状态、备份及 PKI，重新安装不能改用其他数据库路径 | Docker 隔离验收通过。正常升级镜像复用同一应用版本 |
| E15 · 不兼容迁移 | 候选夹具提交高一版 SQLite schema 后退出。中心拒绝自动恢复和手工回滚，核实中心及 HTTPS 入口均保持停机。随后按手册从备份恢复到新项目 | Docker 故障注入通过 |
| E15 · 旧授权恢复 | 分别在批准、消费与撤销相关时点取证。真实 HTTPS 快照后消费原申请。恢复至新项目后，旧管理员会话、机器证书和退役凭据失效，原批准为 `UNKNOWN`，且新绑定默认拒绝。单测还核对旧快照的短码、撤销、已知执行结果、真实浏览器会话及失败时原子无覆盖。旧库读取和检查不落迁移 | Docker 隔离验收及恢复单测通过 |
| E12、E15 · 入口证书换发 | 更换入站证书和私钥卷，通过真实 TLS 观察已生效的证书序列号，原站点信任继续连接，错误信任根被拒。原机器证书仍可读取策略，管理拒绝规则和消费状态继续生效 | Docker 隔离验收通过 |
| E15 · 协议协商 | 已安装中心的 V1 与仅支持其他版本的测试 Client 无交集，真实 Broker 执行器没有产生本机提交标记、Handler 调用或中心消费，本机保留失败原因。恢复兼容后可补传 `FAILED` 摘要。对照组实际消费后丢回执保持 `UNKNOWN`。真实 TLS 服务器还覆盖协商后主动关闭和耗尽总时限，两者均没有业务 POST | HTTPS/mTLS 专项通过 |
| E23 · 中心审核留存 | 真实制品的留存命令删除截止前事件，保留范围内事件、审核清理记录和消费状态。受控时钟验证恰好等于截止时刻的事件保留，授权与去重所需记录继续存在 | Docker 隔离验收及组件验收通过 |

独立审核指出入口配置需要随发布版本保留、协商完成后还需复核剩余时间，以及明确未发出的请求应保留已知失败。修订保留各版本部署目录，新增真实入口切换、协商超时及断开、执行器和摘要状态的负例。

## 复现

```sh
PYTHONPATH=shared/src:client/src:server/src:server/tests \
  python -m pytest -q shared/tests client/tests server/tests tests/integration
docker build -f server/deploy/Dockerfile -t dss-center-t10:local .
DSS_T10_CENTER_IMAGE=dss-center-t10:local \
  PYTHONPATH=shared/src:client/src:server/src:server/tests \
  python -m pytest -q tests/e2e/test_lifecycle.py tests/e2e/test_managed_tls.py
```

合并回归 **167 项通过、1 项跳过**。跳过项需要 Linux `SO_PEERCRED`。真实 Compose 演练 **1 项通过**，真实 TLS/mTLS 专项 **5 项通过**。已构建中心镜像、Client 和 Shared wheel。现场 Docker 网段冲突时，为夹具设置空闲的 `DSS_T10_SUBNET`，其地址段至少能容纳两台探测器和 Compose 服务。

## Client 安装预检检查点

在 Ubuntu 24.04 Linux arm64 容器中构建 Client、Shared、固定的 `limited_shell-0.12.0rc1` 及传递依赖 wheel。运行预览时容器无网络，并使用实际 OpenSSH、NSS、sudo 和 pip。干净主机预览待创建的受控账户。已有账户和 SSH 配置的场景保留控制账户及其规则。

| 范围 | 已核对的条件 |
| --- | --- |
| E23 · 制品 | 校验清单与制品集合一致，负例覆盖未知或缺失依赖、校验值变化、直接 URL 依赖及系统 pip 配置指定的制品目录。删除 wheel 后即使外部目录有同一文件也不能通过依赖检查 |
| F03、E16 · 现有账户 | 使用实际 sudo 拒绝结果。特权组、直接 sudoers 授权和只有写权限的 Docker Socket 各自导致拒绝。干净主机在创建锁定账号后复验生效权限，真实夹具证明预先写给账号名的 sudoers 规则会在创建后生效 |
| F14、E23 · SSH 配置 | 保留原主配置与 Include，只生成临时候选。对照 root、aiops 和指定管理账号的生效配置。拒绝内部 SFTP、相冲突的 Include、网段中部及第二监听端口的冲突，以及排除受控账号的允许用户或组规则 |
| E23 · 预览写入边界 | 每个成功或拒绝场景比较 SSH、账户、sudoers、wheel 和 Python 字节码文件的权限与内容摘要。预览未创建 DSS 配置、运行时、持久状态或日志目录 |

独立审核要求按 Unix Socket 实际写权限、OpenSSH 的模式和监听端口、pip 全局配置以及临时文件边界收紧。变更后的验证命令如下。

```sh
docker compose -p lshell-dss-p0 -f tests/e2e/compose.yaml build ssh
docker build -f tests/e2e/Dockerfile.client-deploy -t dss-client-preflight:local .
DSS_T10_CLIENT_IMAGE=dss-client-preflight:local \
  PYTHONPATH=shared/src:client/src python -m pytest -q tests/e2e/test_client_preflight.py
```

Client 预览组件测试 **7 项通过**，真实 Ubuntu 预览矩阵 **1 项通过**。本轮合并回归 **174 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。安装事务、服务生效和两类目标 VM 仍需验收。

## Client systemd 服务检查点

候选 Client 从 wheel 离线安装到独立虚拟环境。Ubuntu 24.04 Linux arm64 容器在私有 cgroup 名字空间内启动真实 systemd，运行时使用隔离网络。静态校验使用打包后的单元和 tmpfiles 文件。

| 范围 | 实测证据 |
| --- | --- |
| E16、E17 · 身份与 Socket | Broker 运行于 root，Guard 与 HTTP Worker 以不同的非 root UID 运行。读取五个实际 Socket 的属主与权限，对照 devops 能连用户接口、无法连接管理和 HTTP 接口，aiops 无法连接 Guard。UID 重号或其他账号共用 devops、dss-runtime 主组时，systemd 拒绝启动；移除冲突后恢复 |
| E17 · 运行限制 | 检查实际进程的 `NoNewPrivileges`、非 root Worker 的有效能力、Guard 的独立网络名字空间，以及运行中 cgroup 的 CPU、内存、进程数限制 |
| F04、F19 · 执行与输出 | 发布专用验证策略后，用制品 CLI 运行真实 `uptime` 和一次回环 HTTP 健康请求。日志核对原请求 UID、Guard 或 HTTP Worker 独立 UID 和操作结果。启动两个轮转服务，核对旧日分区被删除、当日分区保留 |
| S27、E17 · 中断与停止 | 在目录和运行槽发布前分别注入失败，重试能建齐缺失项并保留已有 inode。错权限或软链接槽被拒。真实 systemd 先暂停准入，再停止 target 并等待运行服务和 Socket 完全退出；重启保持原暂停与现有运行槽 |

```sh
docker build -f tests/e2e/Dockerfile.client-deploy -t lshell-dss-t10-client-runtime-wheels:local .
docker build -f tests/e2e/Dockerfile.client-runtime -t dss-client-systemd:local .
DSS_T10_RUNTIME_IMAGE=dss-client-systemd:local python -m pytest -q tests/e2e/test_client_runtime.py
docker compose -p dss-runtime-linux -f tests/e2e/compose.yaml run --build --rm ssh \
  python3 -m pytest -q tests/e2e/test_os_boundary.py tests/e2e/test_read_services.py
```

真实 systemd 专项 **1 项通过**，Linux Socket 与读取执行回归 **11 项通过**。独立审核修复了运行准备中断、身份重号、主组共享及轮转的停止边界。该证据使用本地 Linux 账号。NSS 无法完整枚举目录用户的宿主机仍需单独证明 UID/GID 独占。生产 GPU 需在目标机核对批准的设备节点和服务权限后启用。

## Client 初装准备检查点

候选 wheel 在无外网的 Ubuntu 24.04 Linux arm64 容器中，由实际 OpenSSH 和 systemd 完成两种安装初态的演练。独立复核发现 HUP 可能延后执行、重载期间的进程信息可能跨越重新执行，以及首次操作锁可能留下半成品。修订后等待同一执行实例的稳定监听身份，完成属组、权限和同步后再发布操作锁。锁的初始化由独立的 root 专用文件串行化，并设等待上限。

| 范围 | 实测证据 |
| --- | --- |
| F03、F14、E23 · SSH 与账号 | 干净主机从实际 SSH Socket 启动服务。已有账户场景拒绝仍沿用旧 `-f` 参数的监听器。暂停监听器处理 HUP 后，安装等待重新执行才开始接管，并以新日志游标确认仍使用原 Shell 的 `devops` 在认证阶段被拒绝。接管后原 `devops` 会话退出，原 `aiops` 连接继续传输，root 和 aiops 可新建连接 |
| E16、E17 · 服务与准入 | 从校验后的 wheel 离线安装。检查五个 Socket 的权限和所属组，并通过保护边界验证 Broker、Guard 和 HTTP Worker 都返回 `POLICY_PAUSED`。首次策略和本地账本为 `standalone/disabled`，准备结束仍保持 SSH 及本地准入暂停 |
| S30、E15、E23 · 中断与续作 | 在接管后、首次操作锁权限写入前、策略 pin 已写但 SQLite 未提交三处中断。重跑后同一发行制品可续作，保留 SSH 备份、活动策略和授权账本。aiops 无法取得初始化锁。修改 SSH 主配置后重跑会拒绝并保留管理员改动 |

```sh
docker compose -p lshell-dss-p0 -f tests/e2e/compose.yaml build ssh
docker build -f tests/e2e/Dockerfile.client-deploy -t lshell-dss-t10-client-install-wheels:local .
docker build -f tests/e2e/Dockerfile.client-install -t lshell-dss-t10-prepared:local .
DSS_T10_CLIENT_IMAGE=lshell-dss-t10-client-install-wheels:local \
  DSS_T10_INSTALL_IMAGE=lshell-dss-t10-prepared:local \
  python -m pytest -q tests/e2e/test_client_preflight.py tests/e2e/test_client_install.py
```

最终候选合并回归 **180 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。Ubuntu 预检和两种初装场景 **3 项通过**，同一批 wheel 的 systemd 服务回归 **1 项通过**，独立复核定向测试 **9 项通过**。该检查点限于安装准备。正式激活、目标机 AppArmor、auditd、网络约束及两类 VM 仍按下表验收。

## Client 专用 UID 网络限制

通过离线候选 wheel 安装 `dss-network.service` 和 nftables 模板。Ubuntu 24.04 arm64 夹具的 Linux 6.12 内核使用独立网络名字空间，nftables 为 1.0.9。用 `inet` 输出链匹配发包 Socket 的 UID。规则存放在独立 `dss_devops` 表。[nftables 手册](https://netfilter.org/projects/nftables/manpage.html)

| 范围 | 实测证据 |
| --- | --- |
| R04、S08、S31 · 直接连接 | 同一 `devops` 在安装规则前可访问 IPv4、IPv6 回环 TCP 和 UDP。规则生效后，每组目标都未收到数据，丢包计数增加。root、aiops 和 dss-http 均可访问相同目标，devops 仍可通过 DSS Unix Socket 得到 `POLICY_PAUSED` |
| E17、E23 · 搭载及重复运行 | 启动前已存在同名表时保留原表并报错。篡改制品模板加入无关表操作时，内核未出现无关表或 DSS 表。重复启动保留同一规则和旁路防火墙表。并发创建和读取以准确的 UID 与链规则为准，实测覆盖读取间并发创建的时序 |
| E17 · 规则缺失或漂移 | 单元处于 active 时移除 DSS 表，直接检查报错，明确重启后可重新加载。追加非预期规则后，检查和重启均报错，保留现场。网络单元无 SSH 启动依赖，安装准备期间受控准入保持暂停 |

```sh
docker build -f tests/e2e/Dockerfile.client-deploy -t lshell-dss-t10-client-install-wheels:local .
docker build -f tests/e2e/Dockerfile.client-install -t lshell-dss-t10-prepared:local .
docker build -f tests/e2e/Dockerfile.client-network -t dss-client-network:local .
DSS_T10_NETWORK_IMAGE=dss-client-network:local DSS_T10_INSTALL_IMAGE=dss-client-network:local \
  DSS_T10_CLIENT_IMAGE=lshell-dss-t10-client-install-wheels:local \
  python -m pytest -q tests/e2e/test_client_network.py tests/e2e/test_client_install.py tests/e2e/test_client_preflight.py
```

最终候选合并回归 **183 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。Ubuntu 网络、初装与预检 **4 项通过**，同批制品的 systemd 服务回归 **1 项通过**。独立复核确认模板校验、启动依赖和并发重读修订，最终定向测试 **3 项通过**。正式激活前须用目标 VM 验证宿主防火墙重载、主机启动和规则丢失时的持续隔离，并与 AppArmor、auditd、实际 SSH 准入和反向测试一起验收。

## Client SSH 进程网络隔离

`dss-shell` 在进入 lshell 前安装 Linux seccomp 过滤，并为后代保留相同限制和 `NoNewPrivs`。Unix Socket 仍可用于 DSS 协议。准备阶段由实际 `devops` UID 加载过滤器，并通过 Broker 与 Guard 确认准入暂停。安装主机使用系统的 `libseccomp.so.2`。[libseccomp 公开接口](https://github.com/seccomp/libseccomp/blob/v2.5.5/include/seccomp.h.in)

| 范围 | 实测证据 |
| --- | --- |
| S08、S31、E17 · 重载期间 | Ubuntu 24.04 arm64 容器使用实际 OpenSSH、systemd 和系统 `nftables.service`。在测试专用 SSH 和批准策略下启动受控会话，重载宿主防火墙并确认 UID 表确实被清除。已建立和新建立的 DSS 会话仍拒绝创建 IPv4/IPv6 TCP、UDP Socket。两者都能通过 Unix Socket 得到 Broker `client.status` 的 `OK` 回执 |
| F14、E16 · 对照与失败 | 已有 aiops SSH 继续传输，新建 aiops 连接成功，root 对照登录成功。带入额外 Socket 描述符时，exec 后该描述符不会继承。Socket 占用标准描述符时拒绝。注入 libseccomp 不可加载，真实登录入口报错，测试指令未执行 |

复用上述候选制品和网络镜像，运行 `DSS_T10_NETWORK_IMAGE=dss-client-network:local python -m pytest -q tests/e2e/test_shell_network.py`。同批制品的 Ubuntu SSH 网络、UID 网络、预检和初装 **5 项通过**，扩展后的 SSH 网络负例单独复跑 **1 项通过**。原有 Linux SSH 策略切换和 OS 边界回归 **21 项通过、1 项跳过**。合并回归 **183 项通过、1 项跳过**，合并回归的跳过项需要 Linux `SO_PEERCRED`。

此证据覆盖正常进入 `dss-shell` 的 SSH 进程树。目标 VM 还须验收其他本地进程入口、Unix Socket 可达范围与 AppArmor、auditd。

## Client SSH PAM 用户环境

Ubuntu 24.04 的默认 SSH PAM 配置含 `pam_env user_readenv=1`。部署器验证 OpenSSH 启用了 PAM，扫描 sshd 的显式包含项与 Linux-PAM 的 `other` 回退，再把这一条默认调用替换为按账号分流的子栈。`devops` 只读取站点配置。其他账号仍执行原 PAM 环境调用。[Ubuntu `pam_env` 手册](https://manpages.ubuntu.com/manpages/noble/man8/pam_env.8.html) · [Linux-PAM 子栈与回退](https://man7.org/linux/man-pages/man5/pam.d.5.html)

| 范围 | 验收证据 |
| --- | --- |
| F03、F14、E16 · 启动环境 | 修订前真实 Ubuntu SSH 能将 `devops` 的 `.pam_environment` 标记传到 Python 启动之前。准备后的真实 SSH 启动器只收到站点标记，aiops 继续同时收到用户和站点标记，root 和 aiops 仍可登录。继承环境、Unix Socket 及防火墙重载同时回归 |
| E23 · 事务与中断 | 预览比较 SSH、PAM 和账户文件摘要。准备在 SSH hold 后保存原始 PAM 字节与权限，再发布子栈和替换主配置。强制结束进程于子栈落盘后，核对主配置仍是原始版本、devops 仍被拒绝、管理账号可重新建立连接。重跑保留子栈 inode 并完成切换 |
| E17、E23 · 配置漂移 | 递归验证纳入 `other` 回退、默认和显式环境文件、Ubuntu 官方 locale 软链接及新增账号选择模块。嵌套用户环境、方括号引起歧义、重复参数和已记录的配置变更有拒绝用例 |

复用上述安装镜像，运行 `DSS_T10_NETWORK_IMAGE=dss-client-network:local python -m pytest -q tests/e2e/test_shell_network.py`。PAM 变更由 `client/deploy/pam_cutover.py` 实现。合并回归 **192 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。Ubuntu SSH、网络和部署回归 **5 项通过**，独立复核定向 **19 项通过**。现在仍保持受控准入暂停。正式激活还须验证 `pam_systemd` 用户服务、linger、其他本地入口、AppArmor 和 auditd。

## Client systemd 用户管理器

`--prepare` 在实际 SSH hold 生效后，按 `devops` 的数字 UID 屏蔽 `user@UID.service`，停止原实例并关闭 linger。只向系统 D-Bus 发布该账号的 `SetUserLinger` 拒绝规则。总线在线时以实际账号和补充组执行幂等检查，要求总线明确拒绝。原有状态和策略指纹记录在 `/var/lib/dss-install/user-manager-cutover.json`。[systemd PAM 会话](https://www.freedesktop.org/software/systemd/man/255/pam_systemd.html) · [D-Bus 策略](https://dbus.freedesktop.org/doc/dbus-daemon.1.html#configuration-file)

| 范围 | 验收证据 |
| --- | --- |
| F03、E16、E17 · 实际用户服务 | Ubuntu 24.04 arm64 环境安装 `libpam-systemd` 和 polkit，启用真实 systemd-logind，并让 devops 与 aiops 的两个真实用户管理器通过 linger 启动。准备后 devops 原管理器停止、再次启动被拒，linger 被撤除。同一方法对 aiops 仍允许，原管理器 PID 保持，root 和 aiops SSH 可用 |
| S31、E17 · 启动和配置边界 | 以实际 SSH 登录测试准入后，`pam_systemd` 未启动 devops 管理器。容器 systemd 重启后验证已加载的持久 mask、总线已运行但 logind 尚未启动时的拒绝，以及 logind 启动后 aiops 正常恢复。加入站点强制允许规则时，`--prepare` 拒绝签收且保留原站点配置 |
| S30、E23 · 中断和站点覆盖 | 加载 mask 后、旧进程停止前强制结束安装。重跑识别旧实例与 PID，停止该实例并继续安装。存在不支持的本地单元覆盖时，保留配置、原 Shell 与两个管理器的 PID，受控 SSH 仍处于 hold。启动依赖该管理器的站点服务时，准备也拒绝停止，并保留站点服务与原 PID |

```sh
docker build -f tests/e2e/Dockerfile.client-logind \
  --build-arg DSS_LOGIND_INSTALL_BASE=dss-client-network:local -t dss-client-logind:local .
DSS_T10_LOGIND_IMAGE=dss-client-logind:local \
  python -m pytest -q tests/e2e/test_shell_network.py -k logind
```

最终候选合并回归 **201 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。Ubuntu logind 专项 **1 项通过**，同批制品的基础部署回归 **5 项通过**，独立复核定向 **12 项通过**。证据覆盖 Ubuntu systemd 用户管理器与系统 D-Bus 支持分支。

## Client 非 SSH 入口和计划任务

`client/deploy/local_entries.py` 验证受支持的 Ubuntu PAM 服务先经过 `common-account`，随后安装只匹配 `devops` 的账户规则。Ubuntu Vixie cron 和 `at` 的提交权限按各自的实际 ACL 读取路径处理，已排队任务由调度器自身的 PAM 检查拒绝。Ubuntu Vixie cron 在两个列表均缺失时允许普通用户，`at` 在相同条件下仅允许管理员。旧配置和权限保存在 `/var/lib/dss-install/local-entry-cutover.json`。[Ubuntu Vixie cron 手册](https://manpages.ubuntu.com/manpages/noble/pl/man1/crontab.1.html) · [Ubuntu at 源包](https://packages.ubuntu.com/source/noble/at)

| 范围 | 实测证据 |
| --- | --- |
| F03、E16、S31 · PAM 入口 | Ubuntu 上运行实际 `su`，同一有效测试密码在准备前允许，准备后在账户检查阶段拒绝。用 PAM 客户端分别核对 `login`、`su`、`su-l`、`cron` 和 `atd` 拒绝 devops、允许 aiops。sshd 的 PAM 账户检查允许进入后续 SSH 准入流程，准备状态仍保留 SSH hold |
| S31、E17 · 提交与执行 | 使用真实 `crontab`、`at` 排队两名用户的任务，确认准备过程未修改队列。准备后 devops 提交被拒，cron 和 atd 各自记录该用户的 PAM 拒绝，两个 aiops 任务都产生实际文件。覆盖已有 `cron.allow`、缺省 cron 列表、有效 `at.allow` 或 `at.deny`，以及 root 可读但 daemon 不可读的 `at.allow` 拒绝 |
| S30、E23 · 重试与保留 | PAM 修改后、调度权限文件写入前中断，在同一安装日志下可续作。保留既有非目标名单、队列和管理员文件漂移。Ubuntu `atd` 到期处理时会移除原任务文件，即使 PAM 最终拒绝，也可能留下 `=` 处理中标记。测试按任务 ID 和原文件验证该行为。还原配置无法恢复已到期的一次性任务 |

```sh
docker build -f tests/e2e/Dockerfile.client-scheduler \
  --build-arg DSS_SCHEDULER_BASE=dss-client-logind:local -t dss-client-scheduler:local .
DSS_T10_SCHEDULER_IMAGE=dss-client-scheduler:local \
  python -m pytest -q tests/e2e/test_client_local_entries.py
```

最终候选合并回归 **205 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。Ubuntu 计划任务与 PAM 专项 **2 项通过**，同批制品的基础部署回归 **5 项通过**，装有调度器的 logind 和实际 SSH 回归 **1 项通过**。正式激活仍须验收目标 VM 的 AppArmor、auditd、站点自定义入口和生产 SSH 切换。

## Client 内核拒绝审计

使用 Ubuntu 24.04.5 arm64 来宾机、Linux 6.8.0-151-generic 和 auditd 3.1.2。QEMU 来宾机使用独立内核和持久测试磁盘，关闭外部网络。用实际 Client wheel 完成 `--prepare` 后启动审计验收。

| 范围 | 验收证据 |
| --- | --- |
| R21、S09 · 内核拒绝归因 | 制品用实际 `devops` UID 连接真实 Broker 的 `/run/dss/admin.sock`，内核返回 `EACCES`。按事件时间和序号关联 `SYSCALL` 与 `SOCKADDR`，同时核对实际进程、UID、拒绝和 Socket 路径。核对探针期间内核丢失计数无新增 |
| E17、E23 · 最小变更和失败 | 安装前检查失败。仅在现场规则和拒绝探针通过后原子创建 root 专用持久文件。重复运行保留 inode 和现场独立规则。文件内容漂移、同名冲突、规则加载失败、探针失证和现场规则漂移均有拒绝用例 |
| E17 · 跨重启 | 实际重启同一 Ubuntu 来宾机并核对启动 ID 已变。系统自带 auditd 启动流程重新加载持久规则，仅运行 `--check` 即获得新的拒绝证据。独立站点规则同时得到保留 |

复跑前沿用上一节的调度器镜像构建命令，并让其包含同一批候选 wheel。

```sh
docker build -f tests/e2e/Dockerfile.client-kernel \
  --build-arg DSS_KERNEL_INSTALL_BASE=dss-client-scheduler:local -t dss-client-kernel:local .
DSS_T10_KERNEL_IMAGE=dss-client-kernel:local \
  python -m pytest -q tests/e2e/test_client_kernel.py
```

内核审计与重启专项 **1 项通过**，候选合并回归 **210 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。真实拒绝证据覆盖 arm64 原生 `EACCES`。兼容 ABI、`EPERM` 与 x86_64 多路复用规则仍随目标架构和站点配置复验。AppArmor 独立探针观察到 enforce 标签、允许的 Unix Socket、被拒绝的对照 Socket 及文件读取。第二个探针设置 `NoNewPrivileges` 后启动许可脚本，子进程继承 enforce 标签并保留带空格和引号的参数，同时内核拒绝直接执行解释器。DSS 登录程序和子进程的产品配置仍按正式激活门槛验收。[Ubuntu auditctl 手册](https://manpages.ubuntu.com/manpages/noble/man8/auditctl.8.html) · [Ubuntu AppArmor 规则语法](https://manpages.ubuntu.com/manpages/noble/man5/apparmor.d.5.html)

## Client AppArmor 登录

Ubuntu 24.04.5 arm64 来宾机使用 Linux 6.8.0-151-generic。安装事务从 wheel 数据文件发布固定的 Python 隔离启动器。lshell 在 DSS 配置中直接执行规范化并鉴权后的参数。正式激活和开机复验见下一节。

| 范围 | 测试证据 |
| --- | --- |
| F03、S31、E17 · 启动与权限 | 登录器只接受 `dss-login (enforce)`。真实 SSH 验证 profile 缺失和 complain 时均拒绝，root、aiops 对照可用。注入 `PYTHONPATH` 的启动探针未执行。直接执行复用 canonical authorizer，替换脚本探针通过真实 SSH `-c` 和交互入口保留引号、空格及转义 |
| F04、S08、S31 · 系统边界 | 真实 Broker 状态与 Guard `uptime` 可用。DSS 允许两条跨 systemd 挂载命名空间的 Socket 路径。子进程继承 enforce，文件读取、Shell 与 Python 解释器直接执行、文件系统与抽象 Unix Socket、可写文件的可执行映射均被内核拒绝。lshell 补充记录写入预置文件，权威执行记录由 Broker 和 Guard 保管 |
| E17、E23 · 安装与漂移 | 使用固定 parser 配置编译，通过现场摘要后原子创建持久文件。重复安装保留 inode，同名冲突及同名规则摘要漂移报错。重启用例对照两次启动 ID，并通过 Ubuntu 启动加载链验证现场摘要 |

复用上一节的内核夹具构建命令，使用同一批候选 wheel 运行 `DSS_T10_APPARMOR_IMAGE=dss-client-kernel:local python -m pytest -q tests/e2e/test_client_apparmor.py`。

完整离线 wheel 安装后的 AppArmor SSH 与重启专项 **1 项通过**。合并单元、属性和集成回归 **512 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。Linux 原有 SSH 与 OS 边界回归 **30 项通过**，SSH 策略切换 **14 项通过、1 项跳过**，网络与 PAM 定向回归 **1 项通过**。另一次 macOS 扩展回归的失败用例均在未改动的仓库基线上复现。实际目标机、站点自定义 AppArmor、原生路由 F15 继续按对应门槛复验。

## Client 正式激活和开机准入

正式激活由 `client/deploy/activate-client.sh` 进入，重启由 `dss-platform-admission.service` 复验。持久标记证明当前安装完成过激活。运行回执绑定本次启动，策略发布与平台回执分别核对。只启用 `ssh.socket` 的 Ubuntu 主机先核对 SSH 输入和 PAM，再主动启动监听器。管理 SSH 可照常由系统 socket 激活。

| 范围 | 实测证据 |
| --- | --- |
| F03、E16、E17 · 初装和实际 SSH | 发布首发策略后仍关闭应用准入。从允许来源运行受限 `dssctl status` 并核对活动世代、运行模式及禁用授权状态。从拒绝来源取得实际 sshd 认证拒绝记录。默认公钥和显式启用密码分别验证。现有独立管理连接继续传输数据，并由该账号建立新连接 |
| F14、E23 · 失败与中断 | 错误凭据导致激活回退、受控登录关闭。临时回执期间，精确的查询探针可用，交互入口及其他命令拒绝。强制结束激活进程后，临时回执立即失效。持久激活记录写入后中断，重跑可重新验证并补发当前启动回执 |
| R04、R21、S09、S31、E17 · 重启与失效 | 两条路径的重启前后启动 ID 及回执内容均不同。五个 Socket 使用对应授权身份验证存活，残留文件、损坏的操作锁与 AppArmor complain 分别阻止再次发放回执。恢复 Broker 或操作锁后重新发放。定向测试核对应用策略原有暂停继续生效 |

Ubuntu 24.04.5 arm64 来宾机使用 Linux 6.8.0-151-generic。同一份 `dss_client-0.1.0` wheel 的 SHA-256 为 `0defa602d1c93d5769c9e2293cabc7930de12b02b1a8439d130af0ead7bbdbf6`。两条正式激活、故障及重启矩阵 **2 项通过**。同批制品在干净初态和已有账号初态下的 Linux 安装回归 **2 项通过**。合并回归 **520 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。最终增量独立复核 **17 项通过**。

使用候选 wheel 按内核验收的镜像说明构建夹具，再运行 `DSS_T10_BOOT_IMAGE=dss-client-kernel:local python -m pytest -q tests/e2e/test_client_boot_admission.py`。目标 VM 的正式上线验收沿用下表。

## Client 紧急停用

同一份 `dss_client-0.1.0` wheel 在 Ubuntu 24.04.5 arm64 来宾机的干净初态与已有账户及 SSH Include 初态均通过。候选 SHA-256 为 `1f9ed823d739863ed14fe6431cee315a03ac884f9f5562d05df163f87faded57`。

| 范围 | 实测证据 |
| --- | --- |
| R27、S27、E14 · 停用与旧会话 | 在真实 `devops` SSH 终端成功查询后停用。部署暂停先于回执撤销，已有回执仍在时 SSH 和 Broker 均拒绝新请求。锁争用且 lshell 可执行文件缺失时，仍终止旧受控终端。完整停用锁定并立即过期本地账户，将 Shell 改为 `/usr/sbin/nologin`，并验证旧公钥在认证阶段被拒绝 |
| F14、E23 · 持久状态及管理员 | 强制结束进程于部署暂停标记落盘后，重跑完成收口。已有配置分支同时注入 Include 漂移和产品 D-Bus 模板缺失，核对站点字节保留并确认账户已锁定。完成后重跑保留暂停标记 inode 及既有授权账本。独立管理员旧连接保持可用，并成功建立新连接 |
| E16、E17 · 重启 | 核对真实启动 ID 已变，账户仍为禁用、独立管理员可登录、旧公钥仍触发 SSH 拒绝。开机复验拒绝重新签发准入回执，Broker 仍返回 `POLICY_PAUSED`。取证仅使用当前启动周期的 SSH 日志 |

复跑使用同一候选 wheel 和内核验收夹具，运行 `DSS_T10_DISABLE_IMAGE=dss-client-kernel:local python -m pytest -q tests/e2e/test_client_disable_kernel.py`。两类紧急停用与重启矩阵 **2 项通过**，最终制品的 Linux 安装回归 **2 项通过**。合并回归 **528 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。最终增量独立复核 **29 项通过**。

## Client 卸载

同一份 `dss_client-0.1.0` wheel 在 Ubuntu 24.04.5 arm64 来宾机的干净初态、已有账户和站点 SSH 配置初态通过。候选 SHA-256 为 `c0b0c00cadfa5b412b655cd4e3baea81358536c9c15b5430135a3359874a5f02`。

| 范围 | 实测证据 |
| --- | --- |
| F03、F14、E16、E23 · 最小停机范围 | 拒绝带站点 `Upholds` 依赖的停机请求，`devops` 已安全停用。协调该依赖后，仅撤下产品归属的单元、tmpfiles 和实际启用链接。相同字节的预存站点单元、站点启用链接和 SSH Include 保留，独立管理员现有连接及新连接均可用 |
| F14、E23 · 中断与重复运行 | 分别中断于停机记录落盘后、归档生效前。仍在原位置的已核验单元意外重启后可再次停止。重复命令检查运行单元和 Socket 已停、`/opt/dss` 已移入 root 专用归档。定向回归验证搬移中断后可归还被并发替换的站点文件 |
| R21、R27、E15、E17 · 重启与保留 | 启动 ID 改变后，`devops` 仍过期、锁定并使用 `nologin`，旧公钥认证被拒，独立管理员可登录。已撤销授权与执行日志仍可查询，既有 cron 和 at 队列文件内容保留。cron 的受控重启任务没有生成执行标记 |

使用候选 wheel 和内核验收夹具，运行 `DSS_T10_UNINSTALL_IMAGE=dss-client-kernel:local python -m pytest -q tests/e2e/test_client_uninstall_kernel.py`。两类卸载与重启矩阵 **2 项通过**，最终制品的 Linux 安装回归 **2 项通过**。真实 Linux 服务重启后续作演练通过。合并回归 **543 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。最终增量独立复核 **27 项通过**。

## Client 版本制品预检与程序目录交换

Ubuntu systemd 夹具离线安装 `dss_client-0.1.0`，分别运行独立构建的兼容候选 `0.1.1` 和不兼容夹具 `0.1.2`。兼容候选 wheel 的 SHA-256 为 `0a06f2b9a45ce6f455121e1388dd0f29cde16558fd893177099fac0bb87cec74`。

| 范围 | 实测证据 |
| --- | --- |
| T10.5 · F14、F18、E15 | 候选读取已提交的 SQLite WAL 一致副本。Standalone 的历史撤销记录和受保护配置保留。Managed 验证机器凭据、签名租约、实际世代与应用回执。损坏签名、候选改写副本授权均被拒绝，实时库与原 SSH 配置保持原状态。夹具验证候选位于独立文件系统及 PID 命名空间，无法访问活库及生产 Socket |
| T10.6 · 程序目录交换检查点 | 候选启动器实际使用 `/opt/dss/bin/python`，登录入口由正式安装同一逻辑生成。独立 Linux 进程在原子交换后、同步目录前退出。重跑识别当前目录位置，执行候选启动器并核对版本，再反向交换，重复执行保持幂等。日志同步失败、交换锁已持有、同目录启动器变更及替换目录均拒绝交换。SSH 配置、站点规则、批准策略 pin 和实时数据库保持原 inode 与内容 |
| T10.6 · 准入维护边界 | 实际候选程序识别版本维护标记，常规策略写入被阻断。专项验证版本维护期间的新会话准入被挡住，策略急停和账号紧急停用仍可落盘，清除版本维护标记后继续阻断准入 |

```bash
docker build -f tests/e2e/Dockerfile.client-release-preview \
  --build-arg DSS_PREVIEW_RELEASE_BASE=lshell-dss-t10-client-install-wheels:local \
  --build-arg DSS_PREVIEW_SYSTEMD_BASE=dss-client-scheduler:local \
  -t dss-client-release:local .
DSS_T10_RELEASE_PREVIEW_IMAGE=dss-client-release:local python -m pytest -q \
  tests/e2e/test_client_release_preview.py tests/e2e/test_client_release_switch.py
```

两个基底需来自同一旧版 wheel 集合。本次使用此前卸载验收留存的 `lshell-dss-t10-uninstall-isolated-wheels:local` 和 `lshell-dss-t10-uninstall-isolated-prepared:local`。隔离 Ubuntu 验证 **2 项通过**。合并回归 **549 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。程序目录交换的测试在受控准入已暂停且相关服务已停止的夹具上执行。独立复核确认交换中的制品身份、日志持久化和锁边界，提出的策略急停入口回归已补专项测试。

## Client 制品切换前的停机与恢复

该检查点使用旧版在用制品，单独验证实机切换前的维护步骤和取消维护时恢复同一版本的路径。

| 范围 | 验收断言 |
| --- | --- |
| F03、F14 · 早期中断与停机 | 旧版在正式激活标记被置为维护状态后，即使原 SSH 和开机回执尚在，也拒绝已有准入并且开机命令不能重签。撤回准入后确认 sshd 的实际拒绝、原有管理员连接和新连接，复验服务、进程和五个 Socket 已停止 |
| F18、E15 · 持久状态 | 停机只触及受控入口和服务，源制品、策略、账本和站点文件分别核验。停机后使用当前事务标识重新获取只读策略和账本副本。普通预检和错误标识均不能获取该维护期间的副本 |
| F14、E14、E23 · 恢复中断 | 使用旧版读取账户和程序树绑定。提交前中断仍拒绝受控入口，正式放行后中断仅补记完成。控制目录同步失败时保留活跃事务记录，后续重跑再归档。已有策略急停和账号紧急停用保持有效，过期回执在进入维护前即拒绝 |
| E15 · 控制器锁交接 | 父进程的安装锁描述符可由同一事务的子进程继承。子进程退出不释放父锁。错误文件的描述符与另行打开同一文件的描述符均不能越过父锁 |

授权账本的快照只在私有目录中打开 SQLite。目录无活动连接时，预检不生成源库的 WAL 或共享内存文件。独立 SQLite 进程持有写事务时，捕获等待 Unix VFS 锁或在时限内拒绝，连接退出后可重新捕获。[SQLite WAL 锁说明](https://www.sqlite.org/walformat.html)

Ubuntu 容器专项 **3 项通过**。Ubuntu 24.04.5 arm64 来宾机使用 6.8.0-151 内核，干净安装和已有站点 SSH 配置加手工急停两类场景均通过，共 **2 项**。两类均验证放行前后中断、重跑、真实 SSH 和重启，已有站点场景还验证手工急停跨恢复和重启持续有效。合并回归 **553 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。独立复核覆盖激活落盘与恢复、控制目录同步、锁继承，以及 SQLite 主库锁和独立快照进程。

用于复验的容器与 QEMU 来宾机分别运行以下用例。两个来宾机场景串行运行。

```bash
DSS_T10_RELEASE_PREVIEW_IMAGE=dss-client-release:local \
  python -m pytest -q tests/e2e/test_client_release_preview.py tests/e2e/test_client_release_switch.py
DSS_T10_RELEASE_KERNEL_IMAGE=dss-client-kernel:local \
  python -m pytest -q tests/e2e/test_client_release_maintenance_kernel.py
```

## Client 正式升级与回滚

`upgrade-client.sh` 和 `rollback-client.sh` 在同一安装锁内编排停机、选取制品、启动验证及准入恢复。当前检查点使用独立构建的 `0.1.0` 与 `0.1.1`，以及自有 Guard 和 Broker 单元内容有差异的 `0.1.3`。候选读取当前账本一致副本。最终校验、停止状态核对及目录交换在同一策略发布锁内完成。

| 范围 | 复验断言 |
| --- | --- |
| F03、F14、E15、E23 · 正式命令及续作 | 兼容版本升级、回滚和重复执行可验证所选程序。分别在程序交换后和解除服务屏蔽时强制结束，另模拟候选已启动但验证失败。受控准入保持关闭，独立管理连接可用。从同一入口重跑或显式回退后，服务使用验证过的版本 |
| F18、E15 · 活跃账本和策略 | 回滚继续读取同一实时账本。升级前后产生的撤销记录仍存在，已消费及撤销申请拒绝再次批准，提交计数保持不变。不兼容候选拒绝换入。停机后发现当前数据不兼容时，源版本只有通过验证才重新开放准入 |
| F14、E16 · 自有单元和站点资产 | 交换期间用持久化 systemd 屏蔽阻止服务启动，仅在选中程序和受支持单元核验后解除。变更 Guard 单元后读取已加载配置，回滚恢复原 inode。中断后重新核验被移动的文件，并归还并发替换的站点文件 |
| F18、E15 · Managed 状态 | 使用夹具签发的实际机器证书和签名策略运行正式升级、回滚。管理员状态、机器标识、绑定世代、应用回执、实时账本与本地收紧配置均保持一致。旧世代已签发短码的申请保持撤销，消费拒绝且提交为零。实际中心连接另取证 |

最新部署代码的 Ubuntu systemd 容器专项 **7 项通过**。镜像为 `sha256:4d9423c3a04012bc5df84868d1f176aec40245795b2231300705fb2e5dc4429a`。合并回归 **555 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。

Ubuntu 24.04.5 arm64 来宾机的正式版本切换基线 **2 项通过**。在干净安装和已有 SSH 配置加手工暂停两种场景执行 `0.1.0 → 0.1.1 → 0.1.0`，检查真实 SSH、已有及新建管理连接、账本、策略摘要和回滚后的重启。已有站点场景的暂停在重启后仍生效。本轮基线使用安全资产一致的制品，部分单元交换后的重启单独验收。基线镜像为 `sha256:059df43a9b2a0e9395ffbd7e17f1c316d5b9809826fbeae7cdcd22ba6bdfc8a1`。

部分单元交换重启专项在干净安装和已有站点 SSH Include 两类来宾机上各通过 **1 项**。程序切到 `0.1.3`，在两份单元只换入一份时强制结束进程并重启。启动后 Broker 和 Guard 持续屏蔽，进程、Socket 及准入回执均未恢复。受控 SSH 被拒绝且独立管理账号可登录。重跑正式升级后两份单元均加载，受控 SSH 恢复。随后回滚到 `0.1.0`，服务及两个 SSH 入口复验通过。已有站点场景在重启和回滚后均核对了原 Include 的内容与 inode。镜像为 `sha256:3e4e82085025e6ea880c4b56a79036661c47cc783fe11686a4fb381c698c06f4`。

```bash
DSS_T10_RELEASE_PREVIEW_IMAGE=dss-client-release:local \
  python -m pytest -q tests/e2e/test_client_release_preview.py \
  tests/e2e/test_client_release_switch.py tests/e2e/test_client_release_commands.py
docker build -f tests/e2e/Dockerfile.client-release-kernel \
  --build-arg DSS_CLIENT_RELEASE_WHEELS=dss-client-release:local \
  --build-arg DSS_KERNEL_RUNTIME_BASE=dss-client-kernel:local \
  -t dss-client-release-kernel:local .
DSS_T10_RELEASE_COMMAND_KERNEL_IMAGE=dss-client-release-kernel:local \
  python -m pytest -q tests/e2e/test_client_release_commands_kernel.py \
  tests/e2e/test_client_release_masks_kernel.py
```

### Managed Client 与真实中心之间的版本切换

在隔离 Ubuntu systemd 容器用正式安装、升级和回滚入口执行 `0.1.0 → 0.1.1 → 0.1.0`。中心运行独立打包的 Server 和 Nginx，通过真实 HTTPS 签发机器证书并通过 mTLS 接收心跳及策略回执。升级和回滚均更换 Broker 服务实例。每次换版后，测试先从中心数据库观察到新心跳，再从客户端查询状态。两份 Client 制品从同一源码分别构建，测试专用能力模板仅登记两个模拟 Docker 目标。

中心在候选运行期间发布收紧策略，将允许目标从两个收窄到一个。当前策略版本、摘要、实际生效的允许范围和本地配置在回滚后保持一致。带当前机器凭据的新请求可提交给中心。旧目标经安装版 Broker 的授权逻辑拒绝，旧世代已签发的短码在原有效期内就被 Client 和中心拒绝。目标机的提交账本保持零提交，中心保存撤销终态且无执行结果。这一容器分支用探针请求授权，SSH 处于安装 hold。真实 SSH 与 Docker Engine 结果见下节。

Managed 版本切换及 mTLS 合并专项 **6 项通过**。Client 夹具镜像为 `sha256:b2ef2ae4eec23754c5503b76b9bf5ca05a819ab948669be7f2dde7994427bf8d`，独立 Server 镜像为 `sha256:dac7847cac618027d11f68483ffdf71588de4eb34f504bee647446848a5888ed`。另用缺少协议协商接口的旧 Server 镜像演练，Client 在协商阶段返回 `CENTER_PROTOCOL_INCOMPATIBLE`，未进入注册调用。

```bash
docker build -f server/deploy/Dockerfile -t dss-center-release:local .
docker build -f tests/e2e/Dockerfile.client-release-preview \
  --build-arg DSS_PREVIEW_MANAGED_FIXTURE=1 \
  --build-arg DSS_PREVIEW_RELEASE_BASE=lshell-dss-t10-uninstall-isolated-wheels:local \
  --build-arg DSS_PREVIEW_SYSTEMD_BASE=lshell-dss-t10-uninstall-isolated-prepared:local \
  -t dss-client-managed-release:local .
DSS_T10_MANAGED_RELEASE_IMAGE=dss-client-managed-release:local \
DSS_T10_CENTER_IMAGE=dss-center-release:local \
PYTHONPATH=shared/src:client/src:server/src:server/tests:. \
  python -m pytest -q tests/e2e/test_client_release_managed_center.py tests/e2e/test_managed_tls.py
```

Docker 默认地址池耗尽时，`DSS_T10_MANAGED_RELEASE_SUBNET` 可指定本机 Docker 尚未使用的私有子网。

### 真实 SSH、Managed 中心及 Docker 联合验收

启用内核夹具的隔离网络选项，来宾机通过固定转发连接测试中心、受限 Docker 中继和用于初始化来宾时钟的宿主时钟端点。来宾机沿用 TLS 证书与租约有效期校验。Broker 经私有 Unix Socket 调用受限中继。宿主侧只有在完整容器 ID、名称和本轮夹具标签都匹配时才转发 Docker 操作。[QEMU 用户网络](https://www.qemu.org/docs/master/system/invocation.html#network-options) · [systemd Socket 转发](https://www.freedesktop.org/software/systemd/man/latest/systemd-socket-proxyd.html)

Ubuntu 24.04.5 arm64 内核夹具的中心 TLS/协议协商与完整联合用例共 **2 项通过**。干净安装经正式激活，以真实 SSH 提交申请。源版 `0.1.0` 通过中心直接批准重启第一个容器。升级到 `0.1.1` 后，中心收紧策略，旧短码在有效期内经真实管理终端拒绝兑换。正式回滚后仍保留收紧策略、已成功结果和被撤销记录。新申请经人工兑码后重启第二个容器。

中心审核恰好记录两次授权消费，来宾机审核恰好记录两次提交，宿主 Docker 中继的调用顺序和完整容器 ID 一致。两个专用容器的 `StartedAt` 均发生变化。旧策略请求重复批准返回 `403/POLICY_DENIED`，当前策略下已完成请求重复批准返回 `409/INVALID_REQUEST_STATE`。复用已消费短码被拒绝。独立管理 SSH 复验通过。来宾镜像为 `sha256:fa7613a173b61403568e5902ec6803a0654c2670de9fc1ec8e628fc32a71bf2a`，中心镜像沿用上节。已有站点配置及来宾系统重启由前面的专项分别验证。

```bash
docker build -f tests/e2e/Dockerfile.client-release-kernel \
  --build-arg DSS_CLIENT_RELEASE_WHEELS=dss-client-managed-release:local \
  --build-arg DSS_KERNEL_RUNTIME_BASE=lshell-dss-t10-uninstall-isolated-kernel:local \
  --build-arg DSS_MANAGED_KERNEL_NETWORK=1 -t dss-client-managed-kernel:local .
DSS_T10_MANAGED_RELEASE_KERNEL_IMAGE=dss-client-managed-kernel:local \
DSS_T10_CENTER_IMAGE=dss-center-release:local \
PYTHONPATH=shared/src:client/src:server/src:server/tests:. \
  python -m pytest -q tests/e2e/test_client_managed_release_kernel.py
```

### AppArmor 持久规则与开机缓存

Client 自动换版仅选取 DSS 已登记归属的专用 `dss-login` 规则。候选必须使用固定 ABI、附着路径和 enforce 模式。持久规则与依赖的内核摘要分别校验。换版期间使用原有维护闩，产品服务保持屏蔽，受控 SSH 持续关闭。

真实 Ubuntu arm64 的首轮换版在规则文件已换、内核仍运行旧规则后中断，重启后续作恢复了受控 SSH。回滚在原规则已装入内核后再次中断。第三次启动命中新版开机缓存，受控 SSH 保持关闭。最小复现实测 `Cache hit`，并确认活动内核摘要等于候选版本，文件已是旧版本。开机解析器按 `mtime` 判定是否使用缓存。[Ubuntu AppArmor 解析器手册](https://manpages.ubuntu.com/manpages/noble/man8/apparmor_parser.8.html)

修复在文件交换前核对实际启动解析器报告的缓存路径，将待选 inode 的修改时间持久化到比已探测缓存和当前公开文件更新。定向测试 **34 项通过**，覆盖原 inode 及单硬链接、站点冲突、无效缓存路径、缓存父目录校验、中断续作和已准入回执复验。

最终夹具的真实 Ubuntu 24.04.5 arm64 双重启矩阵 **1 项通过**。`0.1.0 → 0.1.4` 在磁盘已换、内核仍运行旧规则时中断。重启期间受控 SSH 继续关闭，独立管理账号可登录。重跑升级后，受控 SSH 恢复。`0.1.4 → 0.1.0` 在旧规则已重新载入内核后中断，确认原文件 inode 的时间戳已晚于新版开机缓存。再次重启后，旧文件和活动内核摘要一致，重跑回滚后受控 SSH 恢复。原规则 inode、SSH 配置内容及实时授权库 inode 均复验通过。

```bash
DSS_T10_APPARMOR_RELEASE_KERNEL_IMAGE=lshell-dss-t10-apparmor-release-kernel-cache-verified:local \
  python -m pytest -q tests/e2e/test_client_release_apparmor_kernel.py
```

夹具镜像为 `sha256:9e4275b3637f8b759a6333270bb795daba6e0ce62f5a7bd948c0311b9ee962bc`，运行时间为 926.17 秒。覆盖范围为该 Ubuntu 启动解析器与来宾机内核。两类目标 VM 的站点配置及实际发布组合继续按 T10.8 复验。

### auditd 规则换版

`kernel_audit.py` 先校验发行模板和真实内核规则。换版和回滚复用 `owned_rule_file.py` 记录单硬链接规则文件的归属并保留原 inode。持久文件选定后，内核先加入缺少的目标规则，再以完整条件删除旧版规则。规则模板保留原 UID、ABI、syscall、失败结果及审核键。内核已锁定时，能继续使用与活动内核相符的既有版本，改变内核规则的换版须协调启动。

Ubuntu 24.04.5 arm64 的独立内核探针通过。内核同时保留基础规则和额外带 `success=0` 的等价规则，按完整条件删除基础规则后，带失败限定的目标规则继续存在。独立复核发现站点规则优先级和保留键归属问题，补查了持久文件和活动规则。只有显式声明且先于 `-S` 的 ABI 才用于按 syscall 名排除重叠，UID 对照使用有效的规范十进制值。

同一来宾机上的正式命令双重启矩阵 **1 项通过**。`0.1.0 → 0.1.5` 在新规则写入内核后中断。新旧 DSS 规则同时可见，重启加载已选持久规则，重跑升级后受控 SSH 恢复。`0.1.5 → 0.1.0` 在删除新版规则后中断。再次重启并重跑回滚后，原规则文件 inode、内容和活动规则均匹配，真实管理 Socket 拒绝事件通过复验。两个中断点的受控 SSH 均保持关闭，独立管理账号均可登录。站点规则文件、内核规则、SSH 配置及实时授权库连续性均核对通过。

来宾机预检分别拒绝了同键站点文件、尚未加载的重叠规则和已加载的重叠规则。真实内核 `enabled=2` 时，正式升级命令在进入维护前拒绝，当前规则、版本、站点配置和两个 SSH 入口均通过复验。普通发布命令容器回归 **7 项通过**。本机合并回归 **588 项通过、1 项跳过**，跳过项需要 Linux `SO_PEERCRED`。

```bash
DSS_T10_AUDIT_RELEASE_KERNEL_IMAGE=lshell-dss-t10-audit-release-kernel-verified:local \
  python -m pytest -q tests/e2e/test_client_release_audit_kernel.py
```

夹具镜像为 `sha256:6c9c1d653e9227db7e9b33d624f98c0989fea8cadfd3e0881cf33bf9267f73c4`，运行 1077.12 秒。证据覆盖标准 Ubuntu `augenrules` 和 arm64 原生拒绝。x86_64、兼容 ABI 及目标机站点加载器继续按 T10.8 验收。

### nftables 规则换版

换版以安装保留的专用链、规则句柄和内核规则集世代为前提。在真实 Linux 网络命名空间使用同一个句柄提交过期世代，内核拒绝提交并保留现有规则。使用当前世代可原子换版与回退。双栈隔离网络还验证了另一个网络命名空间的实际 TCP 和 UDP 目标。受控 UID 在源版、候选及回退后均触发拒绝，其余两个 UID 可以访问相同目标。开机检查与维护续作使用同一归属信息。[Linux nftables Netlink 规范](https://www.kernel.org/doc/html/latest/networking/netlink_spec/nftables.html)

真实 Ubuntu 24.04.5 arm64 来宾机的 `0.1.0 → 0.1.6 → 0.1.0` 重启专项 **1 项通过**。在内核批次已提交时结束维护进程。重启时站点规则由站点服务恢复，受控 SSH 保持暂停。以原命令续作后恢复准入，回退后核对真实 IPv4 和 IPv6 回环流量、可用的 DSS Unix Socket、独立 SSH 管理账号、授权账本及站点规则。跨启动比较站点规则内容，同次启动内同时核对内核句柄。夹具镜像为 `sha256:21309e5c9ad55377db86101b7cc6c2e8b3e16ae57206b391b61bc1217328852e`，运行 909.83 秒。

### tmpfiles、D-Bus、OpenSSH 与 PAM

Ubuntu systemd 容器发布回归 **11 项通过**。tmpfiles 使用 `0.1.0 → 0.1.7 → 0.1.0` 验证实际权限切换和原 inode、日志内容保留。初装在保留所有权后中断，执行启动时的 tmpfiles 规则仍不会抢建未登记的日志，原安装命令可续作。站点相同路径的日志或配置冲突会拒绝，并保留其内容及权限。

真实 Ubuntu 24.04.5 arm64 的 tmpfiles 重启专项 **1 项通过**。在新版配置已落盘、日志模式还在 `0640` 时停止维护进程并重启。来宾机保留旧模式、受控 SSH hold 及独立管理入口。重跑升级设为 `0600` 并恢复准入，正式回退还原 `0640`。日志内容、日志 inode、安装归属、tmpfiles 配置原 inode、授权账本和站点目录均通过核对。夹具镜像与 nftables 重启专项相同，运行 892.87 秒。

D-Bus 使用 `0.1.0 → 0.1.8 → 0.1.0` 验证真实重载及故障后的续作。换版与回退均核对 linger 拒绝。受控 UID 的 `ListSessions` 在候选版拒绝、回退后可用，独立账号及其站点策略保持可用。同字节站点替换会在进入维护之前拒绝。归属以原 inode、持久规则和生效检查共同确认。[D-Bus 守护进程手册](https://dbus.freedesktop.org/doc/dbus-daemon.1.html)

OpenSSH/PAM 联合容器专项 **1 项通过**。在 `0.1.0 → 0.1.9 → 0.1.0` 对照保活间隔 300 和 240 秒。两版的有效配置限定相同来源、认证方式和转发边界，独立管理账号沿用已有站点 Include。PAM 子栈交换后注入进程退出，受控 SSH 保持暂停。重跑和回退保留 PAM 主配置及原子栈 inode，两个版本均对受控用户设置 `user_readenv=0`。该专项覆盖准备状态及真实 OpenSSH 解析。[Ubuntu pam_env 手册](https://manpages.ubuntu.com/manpages/noble/man8/pam_env.8.html)

前两项夹具镜像为 `sha256:cc00eec25d15895754586ea87de1259299b5b269d2507aca1ff6182fe334fe80`，OpenSSH/PAM 夹具镜像为 `sha256:2d49178030344d18c60672028de03a68e37456387eec1e45d78c07e8c73f0bc4`。

真实 Ubuntu 24.04.5 arm64 的激活后联合重启专项 **1 项通过**。以 `0.1.0 → 0.1.11 → 0.1.0` 一次切换 OpenSSH、PAM 和 D-Bus。在 SSH 配置已写入、监听器重载前停止进程，旧监听器继续拒绝受控账号，独立管理账号可连接。重启后受控命令仍未获准，独立 SSH、站点 Include 和新版 D-Bus 规则均通过复验。重跑升级恢复受控 SSH，回退恢复源版的 SSH 保活、PAM 与 D-Bus 子栈原 inode，以及受控账号原有的会话查询行为。授权库和独立管理配置连续。夹具镜像为 `sha256:0df799a106912f7bd14d7bc32e1713d951d95c3ef84333f1003fd1d253f87932`，运行 977.41 秒。

相应来宾机镜像按上文发布内核夹具的构建方式生成。各可执行入口如下。

```bash
DSS_T10_NFT_RELEASE_KERNEL_IMAGE=dss-client-release-kernel:local \
DSS_T10_TMPFILES_RELEASE_KERNEL_IMAGE=dss-client-release-kernel:local \
DSS_T10_LOGIN_CUTOVER_RELEASE_KERNEL_IMAGE=dss-client-release-kernel:local \
  python -m pytest -q tests/e2e/test_client_release_network_kernel.py \
  tests/e2e/test_client_release_tmpfiles_kernel.py tests/e2e/test_client_release_login_cutover_kernel.py
```

### 可选 systemd 单元与发布回归

可选单元覆盖新增、手工启动、移除、同一 inode 回退和内容交换。初装及换版都拒绝同字节但无产品归属的站点单元。测试在发布单元后和交换公开 inode 后分别中断。维护屏蔽仍在时放入同名低优先级站点片段，续作拒绝且保留站点 inode。清除夹具冲突后恢复原事务和管理连接。系统路径通过 PID 1 的实际配置和标准查找目录校验。自动发布范围为已登记的只读诊断及静态单元。[systemd 单元查找文档](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html)

按 CI 新构建链运行的本地发布容器回归 **14 项通过**，使用镜像 `sha256:88606e5bb017353213945036ad876a2898cb5dfb9191f5c6b00ab232f19632d6`，运行 242.74 秒。macOS 合并回归 **611 项通过、1 项跳过**。同一组合在 Linux arm64 以非 root、`NoNewPrivileges`、无外网及只读源码运行 **612 项通过**，覆盖 `SO_PEERCRED` 分支。Linux 测试环境镜像为 `sha256:66b773ba3302ffb75fa746466f48fdaf0cc6ea81ee74ba8c735a2ab74b2d2fee`。构建与测试命令见工作流，GitHub 托管运行需绑定候选提交。[Client 平台发布工作流](../../.github/workflows/dss-tests.yml)

## 尚需验收

| 项目 | 所需证据 |
| --- | --- |
| E15 · 正式版本兼容矩阵 | 当前发行协议为 V1。不兼容版本及向前迁移由测试夹具注入。后续每一对独立发布的 Client 与中心制品需复跑相应兼容和拒绝用例 |
| R04、R21、S09、S31、E17 · Client 正式激活 | 在目标 VM 使用同一候选制品验证 DSS 登录 enforce 标签、文件和 Socket 隔离、持久审计、受控来源边界与管理通道。故障后检查受控准入暂停且原管理通道可用 |
| F03、F14、F18、S30、E15、E16、E17、E23 · Client 部署 | 两类目标 VM 分别演练制品预检、预览、安装、幂等升级、回滚、紧急停用和卸载，核对受控账户、原有管理员与其他账户、SSH 配置、系统资源与强制隔离 |
| T10.6 · Client 升级和回滚 | 两类目标 VM 用同一套最终制品复验，含已有站点配置的 Managed、SSH 与 Docker 联合场景。AppArmor、auditd、nftables、tmpfiles 和登录资产已有真实 Ubuntu 来宾机换版证据。可选 systemd 单元已有 systemd 容器证据。目标机逐项核对正式激活、重启、站点覆盖与回退 |
| 目标环境 · 实机与上线 | F15 原生执行与输出、GPU、内核日志源，以及业务 Docker 查询和 API health 需目标环境取证。用同一套候选制品在目标环境重跑发布门槛 |

[运维手册](../runbooks/dss-operations.md) · [开发及验收计划](../plans/2026-11-30-dss-v1.2-development.md)
