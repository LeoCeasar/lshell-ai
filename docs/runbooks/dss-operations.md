# DSS V1.2 运维手册

## Client 安装预检

在 Ubuntu 24.04 上，以管理员身份从受保护的 Client 发布目录运行预览。制品目录包含当前平台的 Client、Shared、锁定版 lshell 及完整依赖 wheel。发布方提供同目录的 `SHA256SUMS`，每行为 SHA-256、两个空格及 wheel 文件名。目标机的 pip 只从这些 wheel 解析依赖。

```sh
sudo client/deploy/install-client.sh --preview --user devops \
  --wheelhouse /opt/dss-releases/wheels \
  --source 192.168.10.0/24 --source 10.7.0.0/24 \
  --ssh-control-user operator
```

预览对照现有 SSH 主配置和 Include 的实际结果，输出候选差异与待创建资源。指定当前管理入口涉及的其他账户。非默认端口和监听地址可通过 `--ssh-port` 和 `--ssh-local-address` 纳入探针。新增账号在安装事务中须先锁定，再按实际 UID 复验 sudo、组、Socket 和 SSH。预览结果供安装事务使用，服务启动、第二管理连接和受控登录另行验收。

站点需要在 sshd 层指定强制入口时，在预检前将以下规则加入管理员维护的 SSH 配置，并以 `sshd -T -C` 核对 `devops` 和独立管理账号的生效值。

```sshconfig
Match User devops
    ForceCommand /opt/dss/bin/dss-shell --ssh-session
Match all
```

安装器仍会将 `devops` 的登录 Shell 设置为 `/opt/dss/bin/dss-shell`。强制入口在显示提示符或处理远程命令前检查准入。进入交互 Shell 后，每条命令由生效的 lshell 策略检查，`dssctl` 请求再由对应的执行服务检查。验收时，在同一会话中依次执行允许、未允许、允许的查询，并核对暂停期间的新会话被拒。已准备或激活的安装会核对现有 SSH 配置摘要，站点变更需安排在安装切换流程中。

含原生规则的策略发布时，DSS 会从同一批准世代生成 `/etc/dss/lshell-session.conf`。交互登录及非原生远程请求使用这份配置。获准的原生固定查询继续走非交互审计入口。如果现有原生策略早于此功能，升级后须通过正式入口重新发布该策略，生成会话配置后才能开放普通会话。

## Client 初次安装准备

在使用发行版默认 OpenSSH systemd 单元的 Ubuntu 24.04 上，预览通过后保留现有管理会话，用同一候选制品和参数执行准备。准备期间 `devops` 的 SSH 登录暂停，已有 `devops` 会话会退出。

```sh
sudo client/deploy/install-client.sh --prepare --user devops \
  --wheelhouse /opt/dss-releases/wheels \
  --source 192.168.10.0/24 --source 10.7.0.0/24 \
  --ssh-control-user operator
```

`/var/lib/dss-install/ssh-cutover.json` 由 root 保管，保存原 SSH 主配置、权限和账号身份。准备成功后从第二条管理连接确认原有管理账号可登录，并确认 `devops` 仍在 SSH 认证阶段被拒绝。Client 服务保持本地准入暂停，首次策略为 `standalone/disabled`。正式开放要在目标机验证安全配置与登录路径后单独验收。

安装中断后使用相同命令、制品和参数续作。发现 SSH 主配置、权限或 Include 发生变化时，安装器会保留现场并报错。由管理员对照原始备份、当前配置和故障日志，再决定如何协调改动。

准备过程会检查 sshd 的 PAM 主栈、包含项、`other` 回退和环境文件。若使用 Ubuntu 默认的用户环境调用，安装器会为 `devops` 禁止读取 `.pam_environment`，其余账号沿用原调用。站点 locale 仍由管理员配置。`/var/lib/dss-install/pam-cutover.json` 保存原 PAM 配置、权限和依赖指纹。续作报 PAM 漂移时，先对照原始备份和当前路径。

准备阶段会停掉并屏蔽 `devops` 的 systemd 用户管理器，关闭其 linger，并在系统总线在线时验证该账号无法通过 D-Bus 更改 linger。原状态保存在 `/var/lib/dss-install/user-manager-cutover.json`。遇到不支持的用户管理器覆盖或更高优先级的 D-Bus 站点规则时，准备会报错并保留现场，受控 SSH 继续暂停。

D-Bus 换版核对 `/var/lib/dss-install/login-bus-policy.json` 和实际文件 inode，重载后以受控 UID 验证规则生效。系统总线或查询结果异常时，修复站点问题后用同一命令续作。临时的 linger 探针使用无法执行状态变更的参数格式。

准备阶段也会限制 `devops` 的非 SSH PAM 账户入口及 Ubuntu cron/at 提交。`/var/lib/dss-install/local-entry-cutover.json` 保存原 PAM 和调度权限文件。`--prepare` 保留当时的调度队列。`atd` 在一次性任务到期时移除原队列文件，即使 PAM 拒绝该任务。维护前确认这类任务的处置，恢复配置不会重建已到期任务。

Client 服务单元和目录模板随 wheel 安装，服务集合为 `dss-client.target`。维护前先暂停受控准入，再停止服务集合。确认 Broker、Guard、HTTP Worker 和运行准备服务均已退出，且 `/run/dss` 下的相关 Socket 已移除后，才能替换制品或更改账号。使用外部目录账号的宿主机还需在验收中确认 DSS UID 和 GID 独占。GPU 能力启用前需核对目标机设备节点、服务权限及实际查询。

tmpfiles 自动换版支持补充 Shell 日志的 `0640` 与 `0600` 权限切换。安装器为新建日志保留所有权凭据，后续在原 inode 上更新权限并保存已有内容。站点日志、副文件、扩展 ACL 和缺少凭据的安装需要先协调部署。避免把更换日志 inode 的轮转方式用于此类自动换版。

可选 systemd 单元使用 `dss-extra-*.service`，仅运行登记的手工诊断。制品换版期间，所选和保留版本的相关单元都受维护屏蔽。移除后回退可恢复原有文件。保留的同名单元采用不同内容再次发布时，需要先协调其归属和保留版本。

### Client 网络限制检查

目标机备有 nftables 时，可在 `--prepare` 后、受控准入仍暂停时加载和验证专用规则。

```sh
sudo systemctl start dss-network.service
sudo /opt/dss/bin/dss-network --check
```

规则按安装后的 `devops` 数字 UID 丢弃 IPv4 和 IPv6 发包，包括回环 TCP 和 UDP。本机 DSS Unix Socket 仍由文件权限控制。规则只写入独立的 `inet dss_devops` 表。同名表存在且内容不匹配时，命令报错并保留现场。维护或重启服务后用 `--check` 检查内核，`systemctl is-active` 仅反映单元状态。包含 `flush ruleset` 的宿主防火墙重载会清除该表。

支持规则换版的安装使用 `/var/lib/dss-install/nftables-owner` 生成专用链名。升级和回退会核对链名、活动规则及制品的布局声明。既有站点提供的等效 `output` 链可继续满足日常检查，其规则换版需由站点管理员协调。内核发现规则集世代变化时会拒绝过期批次。遇到此错误，先核对站点防火墙和当前内核表，再用原制品与命令续作。正式恢复准入前会重新核对所选版本的活动专用链。

DSS Shell 通过系统 `libseccomp.so.2` 限制登录进程及其子进程。`--prepare` 以实际 `devops` UID 试加载过滤器并检查本地 DSS 服务访问。正式激活前还须验证主机启动、PAM 启动环境、其他本地入口，以及规则缺失时的受控准入。

### Client 内核拒绝审计

目标机先安装并按站点策略运行 Ubuntu 的 `auditd`。Client 服务和管理 Socket 启动后，在 `--prepare` 暂停状态中安装 DSS 专用规则。

```sh
sudo /opt/dss/bin/dss-kernel-audit --install
sudo /opt/dss/bin/dss-kernel-audit --check
sudo ausearch --input-logs --raw -k dss_ipc_denied -ts recent
```

`--install` 仅向内核追加缺失的 DSS 规则，待验证通过后才创建受保护的 `/etc/audit/rules.d/40-dss-client.rules`。若主机锁定内核审计规则且缺失 DSS 项，由站点管理员安排维护窗口。安装中断后可对照现场规则重新执行。遇到同名冲突或持久文件漂移时保留现场并报错。站点审核规则和审核模式由站点维护。[Ubuntu auditctl 手册](https://manpages.ubuntu.com/manpages/noble/man8/auditctl.8.html)

`--check` 验证持久文件、内核规则、auditd 进程和实际拒绝事件。检查以 `devops` 身份尝试连接 `/run/dss/admin.sock`，在同一个内核审计事件中核对 UID、拒绝结果和 Unix Socket 路径。每次检查都会生成一条预期的拒绝记录。正式验收须在目标机重启后直接运行 `--check`，确认其审计加载器生效。变更站点审计配置后重跑。检查失败时保持受控准入暂停，并查看 auditd、早于 DSS 的过滤规则和事件丢失计数。目标机系统事件留在受保护的 auditd 日志中。DSS 每日执行日志及中心审核各自保留。

### Client AppArmor 登录检查

使用 Ubuntu 24.04 的 AppArmor 内核和加载服务。在 `--prepare` 暂停期间，以管理员身份加载并检查候选制品中的 DSS 专用 profile。

```sh
sudo /opt/dss/bin/dss-apparmor --install
sudo /opt/dss/bin/dss-apparmor --check
```

`--check` 比较发行模板、持久文件和内核编译摘要，并要求 enforce 模式。系统重启后再执行一次，验收站点启动加载链。遇到同名内核规则、持久文件漂移或站点的禁用标记时，保留现场并暂停准入。运行中的受控登录依赖该 profile，维护前须先暂停准入并终止现有受控会话，再重载或移除规则。[Ubuntu AppArmor 手册](https://manpages.ubuntu.com/manpages/noble/man7/apparmor.7.html)

Ubuntu 24.04 制品把 `dss-login` 安装到 `/etc/apparmor.d/opt.dss.bin.dss-shell`。受控登录器使用隔离的 Python 启动，并要求内核报告该 profile 处于 enforce。lshell 追加写入预置的 `/var/log/dss/shell/devops.log`，该文件是登录补充记录。Broker 和 Guard 分别保管权威执行日志。跨 systemd 挂载命名空间的 Unix Socket 规则只允许 Broker 和 Guard，目标主机须保留 `/dss-apparmor-disconnected` 这个内核匹配前缀供 DSS 使用。[Ubuntu AppArmor 规则语法](https://manpages.ubuntu.com/manpages/noble/man5/apparmor.d.5.html)

### Client 正式激活

在 `--prepare` 完成、首发策略和授权账本仍为 `standalone/disabled` 时执行。先安装 AppArmor、auditd 规则并启动 DSS 网络限制。保留当前管理连接。为已授权的 `devops` 和独立管理账号提供探针私钥，路径必须绝对、由 root 保管且权限为 `0600` 或更严格。将经独立核验的本机 OpenSSH 公钥写入探针 known_hosts 文件，主机别名为 `dss-client-activation`。目标地址须绑定于本机。两个来源地址须分别落在允许和拒绝范围，并能从本机完成真实连接。

```sh
sudo /opt/dss/bin/dss-platform-admission --verify
sudo /opt/dss/share/dss/deploy/activate-client.sh \
  --probe-host 192.168.10.25 --probe-source 192.168.10.25 --denied-source 192.168.30.25 \
  --known-hosts /root/dss-probes/known_hosts --devops-key /root/dss-probes/devops \
  --control-user operator --control-key /root/dss-probes/operator
```

若准备时另启用密码认证，提供 root 专用的 `--password-file`，激活分别测试公钥和密码。激活先从拒绝来源取得 sshd 认证拒绝记录，并使用独立管理账号建立新连接。允许来源的探针暂时只可查询 `dssctl status`，还须与当前激活进程和启动周期一致。全部探针通过后才签收正式激活，后续开机由 `dss-platform-admission.service` 复验。正常失败会恢复 SSH 暂停块并终止受控会话。若进程异常退出，探针准入立即失效，使用相同制品和参数重跑以恢复切换。[Ubuntu sshd 配置手册](https://manpages.ubuntu.com/manpages/noble/man5/sshd_config.5.html)

启动或安全配置变更后，可用 `sudo systemctl start dss-platform-admission.service` 触发复验。此操作会撤销上一次准入及现有受控会话，检查 SSH、PAM、AppArmor、auditd、网络、操作锁和策略账本。五个服务 Socket 都须以对应的授权账号正常返回暂停状态。既有策略暂停继续生效。复验失败时查看 `journalctl -u dss-platform-admission.service`。

### Client 紧急停用

保留一条独立管理员 SSH 连接或控制台，以 root 执行已安装制品中的停用命令。部署暂停标记先关闭新 SSH 会话和 Socket 请求，随后恢复针对 `devops` 的 SSH hold，锁定并过期本地账户，将登录 Shell 设为 `/usr/sbin/nologin`，终止既有受控会话并等待已进入的操作结束。

```sh
sudo /opt/dss/share/dss/deploy/disable-client.sh
getent passwd devops
```

部署暂停跨重启保留，常规策略发布期间仍然有效。本地审核、授权账本和执行日志继续供管理员核查。若安装锁争用或站点配置漂移导致命令报错，保留现有管理连接，按错误核对该步骤后重跑。检查已有 `devops` 公钥的登录被拒绝，并从独立账号建立第二条管理连接。

### Client 卸载

保留独立管理员连接，并从 `/opt/dss` 之外的受保护发布目录执行。卸载先完成紧急停用，再核对并停止 DSS 服务和定时器。运行路径 `/opt/dss` 被移入同一文件系统的 root 专用 `/opt/dss-retired/<制品摘要>`，供管理员核查和中断恢复。

```sh
sudo /opt/dss-releases/current/client/deploy/uninstall-client.sh
```

保留 `/var/lib/dss`、`/var/log/dss`、`/etc/dss` 和已有授权历史。`devops` 继续过期、锁定并使用 `nologin`，原有 SSH hold、PAM、用户管理器和调度限制继续生效。系统 AppArmor 和 auditd 的站点侧配置也保留。卸载只撤下已记录归属的 DSS 单元文件、tmpfiles 文件和开机启用链接。

中断后从同一发布目录重跑。若有站点单元依赖 DSS、正在启用的单元及链接归站点所有，或记录与现场文件不一致，先按报错核对该单元及依赖。安全配置继续保持停用状态。在第二条管理连接及重启后核对 `devops` 认证拒绝、DSS 服务状态和历史记录。

### Client 版本制品预检

从 `/opt/dss` 之外的 root 专用发布目录运行预检。准备离线 wheel 集合及对应的 `SHA256SUMS`，宿主机须有正在运行的 systemd。

```sh
sudo /usr/bin/python3 -I -B \
  /opt/dss-releases/next/client/deploy/release_preview.py \
  --preview --wheelhouse /opt/dss-releases/next/wheelhouse
```

核对返回的候选制品摘要、当前策略世代、运行模式、可用中心协议和安全资产差异。预检使用受保护的授权账本和运行策略副本，运行的服务及 SSH 继续使用当前制品。预检通过是实际版本切换的一项输入。[验收记录](../verification/dss-t10.md)

### Client 升级与回滚

从同一个受保护发布目录执行，保留独立管理连接。升级所用的 wheel 集合须通过制品预检，并包含可从现行数据库和策略启动的独立版本。回滚会选回本次升级保存的程序、已登记的 systemd 单元和 AppArmor 规则。

```sh
sudo /opt/dss-releases/next/client/deploy/upgrade-client.sh \
  --wheelhouse /opt/dss-releases/next/wheelhouse
sudo /opt/dss-releases/next/client/deploy/rollback-client.sh
```

命令会暂停受控准入，撤销旧会话并停服务，随后在同一策略写锁下复检当前账本、策略及候选。交换程序前持久屏蔽产品单元。验证所选程序、持久安全资产和活动 AppArmor 规则后再启动服务，校验服务及 SSH 后恢复先前的准入状态。手工急停、账号紧急停用和实时账本继续受原边界约束。

自动切换支持已登记的 systemd 单元、AppArmor 和 auditd 规则。systemd 单元更新须保留 `[Unit]` 和 `[Install]` 的配置项，并通过 `systemd-analyze verify`。AppArmor 更新限 DSS 专用 `dss-login`，须保留附着路径和 enforce 模式，模板独立于站点 include。切换前核对 `/var/lib/dss-install/apparmor-profile.json` 与公开规则文件的归属，并复验内核规则摘要。含续行的单元、单元增删、其他类型安全资产，以及站点自管或缺少归属回执的规则变更均需协调部署。命令会报告受影响的资产。

AppArmor 换版在交换前把待选规则文件的修改时间持久化到比已探测的开机缓存更新。后续调整启动解析器配置或内核时，重新运行 `sudo /opt/dss/bin/dss-apparmor --check`，并复验受控 SSH 和独立管理连接。[Ubuntu AppArmor 解析器手册](https://manpages.ubuntu.com/manpages/noble/man8/apparmor_parser.8.html)

auditd 自动切换使用标准 Ubuntu 的 `augenrules` 布局。切换前核对 `/var/lib/dss-install/auditd-rules.json` 与 `/etc/audit/rules.d/40-dss-client.rules`，并检查同键站点文件和可能改变首条匹配结果的重叠规则。模板支持调整规则顺序、注释和在原有失败条件中显式使用 `success=0`。维护中先补齐目标规则，再按完整条件逐条删除旧版规则。audit 内核锁定、站点冲突和自定义加载器需要协调部署及开机复验。恢复受控 SSH 前运行 `dss-kernel-audit --check` 验证实际管理 Socket 拒绝事件。[Ubuntu auditctl 手册](https://manpages.ubuntu.com/manpages/noble/man8/auditctl.8.html) · [Ubuntu augenrules 手册](https://manpages.ubuntu.com/manpages/noble/man8/augenrules.8.html)

发生中断时，从同一发布目录重跑原命令。失败的候选已被选入时，可从同一目录发起回滚，旧版本还须通过对当前账本和策略的兼容校验。站点文件发生冲突时，按命令报告核对公开路径及保留副本。维护标记仍在时，先完成原操作或回滚，再复验受控登录与独立管理连接。完整门槛见 [T10 验收记录](../verification/dss-t10.md)。

## 中心部署准备

在中心宿主机准备 Docker Compose、Python 3 和本地已导入的中心、Nginx 发布制品。中心通过 Unix Socket 与入口通信，不挂载 Docker Socket。部署命令把中心和入口解析成当前 Docker 上的不可变镜像 ID，并针对同一项目串行执行。每次发布将 `server/deploy/` 和环境文件存放在新的受保护版本目录，保留正在运行和待回退版本的原路径与内容。

1. 从 [center.env.example](../../server/deploy/center.env.example) 创建 `center.env`。设置 HTTPS 外部地址、监听 IP、端口和两个 PKI 卷。默认监听回环地址。让其他机器访问时选定中心宿主机的管理或业务接口，并用防火墙控制可达范围。
2. 从 [management.sources.example](../../server/deploy/management.sources.example) 创建管理来源文件，每行一个 `CIDR 1;`，例如 `10.20.30.0/24 1;`。文件和父目录应由部署管理员或 root 管理，禁止组或其他用户写入。入口用实际传输来源判定。网段外仅接受指定的机器接口、登记及退役接口，各自仍需有效凭据。
3. 由管理员预置两个外部命名卷。中心卷包含 `client-ca.pem`、`client-ca.key`、独立的 Ed25519 `policy-signing.key`、独立生成的 32 字节 `enrollment.key` 和 `short-code.key`。中心目录属主 UID 101，权限 `0700`，文件可统一为 `0600`。入口卷含 `server.pem`、`server.key` 及同一机器 CA 的公开 `client-ca.pem`。把入口卷保留给受信的 Nginx 容器和部署管理员。服务端证书的 SAN 应覆盖 `DSS_WEB_ORIGIN` 的主机名。

## 安装、升级、回滚与卸载

从仓库根目录运行。以下示例的环境文件路径可替换为绝对路径。先运行预览，再从实际管理网段检查页面和管理 API，从一台绑定机器验证 HTTPS/mTLS 心跳。

```sh
server/deploy/install-server.sh --project dss-center --env-file center.env --preview
server/deploy/install-server.sh --project dss-center --env-file center.env
server/deploy/upgrade-server.sh --project dss-center --env-file next.env --previous-env-file center.env
server/deploy/rollback-server.sh --project dss-center --env-file center.env
server/deploy/uninstall-server.sh --project dss-center --env-file center.env
```

安装和升级等待 Unix Socket 与实际 HTTPS 转发通过。升级比对正在运行的两份镜像，先用候选中心检查现有数据库，再用旧版本生成一份升级前备份。若候选启动失败，先停止候选，再验证旧版本可读取当前数据库后恢复服务。介质或 schema 不允许旧版本读取时，保持停机并走恢复流程。回滚沿用项目的 `center.sqlite3` 和状态卷，授权消费、吊销及审核继续使用当前记录。卸载保留状态、备份及外部 PKI 卷。

入口配置随版本变更时，给升级传入 `--bundle /opt/dss/releases/next/deploy` 及 `--previous-bundle /opt/dss/releases/current/deploy`。同时使用各自的环境文件。上次部署目录必须是运行实例实际绑定的发布目录。手工回滚用 `--bundle /opt/dss/releases/current/deploy` 指定目标版本。管理网段变更也使用新的来源文件，由升级或回滚显式切换。

### Client 与中心的升级顺序

当前中心 REST 支持 V1。新 Client 在验证站点 TLS 后，沿同一连接调用 `GET /api/compatibility`，并以双方选中的版本提交请求。协商明确不兼容时，Broker 无提交并记录 `FAILED/CENTER_PROTOCOL_INCOMPATIBLE`。消费已发出但响应丢失时仍记录 `UNKNOWN`。已有 V1 Client 仍可按旧的版本化路径访问这版中心。先更新中心并验证协商，再更新 Client 制品。

### HTTPS 入口证书换发

为入口新建外部挂载卷，放入签发后的 `server.pem`、匹配的 `server.key` 和当前机器 CA 的公开 `client-ca.pem`。新站点叶证书继续由 Client 已信任的站点 CA 签发。将新卷名写入新版本环境文件的 `DSS_INGRESS_PKI_VOLUME`，以上一版本环境文件作为回退依据运行 `upgrade-server.sh`。从客户端连接实测站点主机名、证书序列号和 mTLS 机器请求，从管理网段外确认管理入口继续返回 403。需要更换站点信任根时，先单独规划客户端信任更新。机器 CA 或策略签名键的灾难恢复切换见下节。

## 中心管理、备份与审核留存

下面的命令通过中心控制台运行。创建管理员和设置二次认证需要交互终端。登记凭据用独立受保护的渠道交给目标机管理员。

```sh
dss_compose() {
  docker compose --project-name dss-center --env-file center.env -f server/deploy/compose.yaml "$@"
}
dss_compose exec center dss-server create-admin operator
dss_compose exec center dss-server setup-totp operator
dss_compose exec center dss-server enroll target-01
dss_compose exec -T center dss-server check-state
dss_compose exec -T center dss-server backup /var/backups/dss-center/before-maintenance
dss_compose exec -T center dss-server prune-audit --retention-days 90
```

备份目录须为新路径。将完整目录复制到独立、加密且限制访问的备份介质，目录内含中心私钥。保留 `manifest.json`、SQLite 快照和 PKI 文件，核对目标副本的校验值。保留天数由部署方确定，示例中的 90 天只清理中心审核事件。目标机的分日执行指令与输出由 Client 留存。

## 从旧备份恢复到新中心

1. 停止故障中心的入口和服务，持续隔离旧中心及 PKI 卷。恢复生效后仍保留隔离，避免旧中心被重新部署到原入口。检查目标机正在执行的操作及其本地日志。备份时间之后的执行结果可能无法由中心确认。
2. 准备新的 Compose 项目和 `recovery.env`。预置新的机器 CA、策略签名键、短码和登记密钥，以及对应的 TLS 入站材料。在恢复过程中将受控备份卷只读挂入临时容器。下例使用旧中心的备份卷。若从异机恢复，先以同样的目录结构将备份导入一个只读使用的受保护卷。

```yaml
# restoration.yaml
services:
  center:
    volumes:
      - recovery-source:/var/backups/dss-restore:ro
volumes:
  recovery-source:
    name: dss-center_backups
    external: true
```

```sh
docker compose --project-name dss-recovered --env-file recovery.env \
  -f server/deploy/compose.yaml -f restoration.yaml run --rm --no-deps -T initialize
docker compose --project-name dss-recovered --env-file recovery.env \
  -f server/deploy/compose.yaml -f restoration.yaml run --rm --no-deps -T center \
  restore /var/backups/dss-restore/before-maintenance
server/deploy/install-server.sh --project dss-recovered --env-file recovery.env
```

3. 使用恢复项目的 Compose 配置创建新用户名和新的二次认证，核对 `center_restored` 审核事件及正常、拒绝两个网段的访问。在 Client 管理入口显式解绑，按新中心下发的信任锚重新登记。新机器绑定从默认拒绝策略开始，核对目标清单后再发布需要的权限。
4. 核对备份中已知的执行结果。恢复保留已知终态，快照中仍可能执行的申请会进入 `UNKNOWN`。原会话、登记凭据、短码、机器证书与退役凭据全部失效。遇到 `UNKNOWN`，从目标机执行日志和实际资源状态对账，确认结果后按常规申请流程处置。

Client 制品安装、目标机系统约束和中心证据记录在 [T10 验收记录](../verification/dss-t10.md)。
