# DevOps Secure Shell（DSS）开发设计方案

| 文档属性 | 内容 |
| --- | --- |
| 版本 | V1.2（权限体系修订整合版） |
| 日期 | 2026-11-30 |
| 状态 | 开发设计基线，待实现及验证 |
| 目标环境 | Ubuntu/Linux、GPU 服务器、Docker Compose |
| 基础组件 | lshell、OpenSSH |
| 组件划分 | DSS Client（必装）、DSS Server（可选） |

> 本文完整整合并替代 V1.0 与 V1.1。V1.2 修订默认权限、执行后端、策略生效、审批与执行、中心解绑及日志留存。仅维护本版本作为开发基线。

## 1. 项目背景与目标

DSS 是面向 AI Agent 的安全运维 Shell 与动态授权系统。AI 使用独立的 Linux 账户登录服务器，通过受控 Shell 查询系统、GPU、RDMA、Docker 和模型服务，并在管理员授权后执行有限的生产变更。

项目不向 AI 授予完整 root、sudo 或 Docker Socket 权限，不要求改造现有 Docker Compose 部署，也不影响现有管理员及 aiops 账户。

核心目标：

- 使用 lshell 接管 `devops` 的默认登录 Shell，支持交互式及非交互式 SSH。
- 在目标服务器本地实施命令、参数、资源、文件及接口级权限控制。
- 支持客户端独立运行，不依赖中心服务。
- 支持本地管理员授权，以及可选的中心 Web 授权和一次性密码。
- 实现具体操作的一次性授权、超时失效、防重放、审计及撤销。
- 支持多台服务器统一策略管理、授权及中心审核查询，执行日志保留在目标机。

### 1.1 设计原则

1. 默认拒绝、最小权限、服务端强制执行，不依赖 AI 遵守提示词。
2. 登录身份与操作授权分离；人工授权不等于提权登录。
3. 复用 lshell，不修改其核心源码；已验证的普通只读命令由 lshell 直接放行，需动态参数校验时使用本地非特权代理，需要特权、敏感数据处理或审批时由独立 Broker 执行。
4. 客户端拥有最终执行权，中心服务不能直接运行任意 Shell，也不能突破客户端的本地安全边界。
5. 独立模式与集中模式必须显式配置；网络故障不得导致权限放宽。
6. 所有审批类操作在执行前重新校验并原子消费授权；无法确认执行结果时禁止自动重复执行。

## 2. 总体架构与组件边界

```mermaid
flowchart TD
    AI[AI Agent / SSH Client] --> SSH[OpenSSH: 身份与来源限制]
    SSH --> LS[lshell: 受控登录 Shell]
    subgraph CLIENT[DSS Client - 目标 Linux 服务器，必装]
        LS --> CLI[DSS CLI / 受控命令代理]
        LS --> BASIC[原生直通：固定只读命令]
        LS --> GUARD[本地非特权参数校验]
        GUARD --> BASIC
        P --> COMPILER[策略编译及安全发布]
        COMPILER --> LS
        COMPILER --> GUARD
        CLI --> B[本地 Broker]
        B --> P[本地安全边界与有效策略]
        B --> A[Authorization Provider]
        A --> LOCAL[本地管理员授权]
        B --> HANDLERS[Docker / System / GPU / RDMA / HTTP Handlers]
        HANDLERS --> RES[目标系统和服务]
        B --> AUDIT[受保护的本地执行日志]
        BASIC --> AUDIT
    end
    subgraph SERVER[DSS Server - 独立管理服务器，可选]
        WEB[管理员 Web 页面] --> AUTH[授权及策略服务]
        AUTH --> DB[(SQLite)]
        AUTH --> SA[中心审核日志]
    end
    A -. HTTPS / mTLS .-> AUTH
    P -. 签名策略分发 .- AUTH
    B -. 执行状态摘要 .-> SA
```

### 2.1 DSS Client（必装）

客户端安装在每台目标 Linux 服务器上，是完整的本地安全执行组件，而非仅用于访问远程 API 的 HTTP 客户端。

| 模块 | 职责 |
| --- | --- |
| OpenSSH + lshell | 身份认证、来源限制、交互式 Shell、基础命令限制 |
| `dssctl` | 用户命令入口、请求提交、状态及结果查询 |
| Policy Engine / Compiler | 本地安全边界、运行策略、参数和资源校验；生成 lshell 用户配置与非特权代理规则 |
| Native / Local Guard | 固定只读直通和动态参数本地校验。要求在线确认的能力由 Guard 或 Broker 执行 |
| Broker / Handlers | 本地受控执行 Docker、系统日志、GPU、RDMA、HTTP 操作 |
| Authorization Provider | 禁用授权、本地授权或远程授权 |
| `dss-admin` | 本地管理员配置、审批、人工短码输入、服务端注册及紧急控制 |
| Audit | 本地权威执行日志、独立模式的本地审核记录、集中模式的状态摘要上报 |
| OS Security | Linux DAC、AppArmor、网络限制、资源隔离、auditd |

客户端不需要安装 DSS Server 的 Web 应用、数据库服务或管理界面即可运行。

### 2.2 DSS Server（可选）

| 模块 | 职责 |
| --- | --- |
| Web 管理端 | 服务器管理、权限策略、审批页面、审计查询 |
| Client Registry | 机器注册、身份认证、心跳及状态 |
| Policy Service | 策略版本、签名分发、回滚 |
| Authorization Service | 操作申请、网页批准、一次性密码、消费、撤销 |
| Audit Service | 中心审核日志、状态摘要、查询及告警 |
| Database | 管理员、机器、策略、申请、授权和执行记录 |

服务端不代理 SSH 流量、不保存目标服务器的 root 密码或 SSH 私钥、不直接执行 Docker 或 Linux 命令。目标服务器主动连接服务端；服务端只能授权预定义操作。

## 3. 客户端运行模式（核心边界）

运行模式必须由受保护的本地配置显式决定，而非通过连接状态自动推断。

| 模式或状态 | 授权来源 | 普通受控查询 | 审批类操作 | 审计 |
| --- | --- | --- | --- | --- |
| Standalone / disabled（默认） | 无 | 本地策略允许时执行 | 拒绝 | 本地 |
| Standalone / local | 独立本地管理员 | 本地策略允许时执行 | 本地审批后执行 | 本地 |
| Managed / 中心可用 | DSS Server | 按有效集中策略和本地边界执行 | 远程审批并在线消费 | 中心审核，本地执行 |
| Managed / 中心不可用 | 绑定保留，远程授权不可用 | 有效集中策略仍适用，仅执行无需在线确认的受控查询 | 拒绝新执行，等待中心恢复 | 本地记录，恢复后补传状态摘要 |

### 3.1 未配置服务端

默认安装使用 `standalone` + `disabled`。SSH、lshell、本地权限、GPU 查询、受控系统日志、Docker 查询及接口健康检查均不需要服务端。

- `ALLOW`：在本地安全边界内直接执行。
- `RESTRICT`：符合本地参数、资源及运行限制时执行。
- `APPROVAL`：未启用本地授权时直接拒绝，返回 `AUTHORIZATION_UNAVAILABLE`。
- `DENY`：当前策略拒绝，不可用授权码绕过；管理员可在已支持能力和安全边界内修改默认决策。
- `HARD_DENY` 或未支持操作：不可通过普通权限编辑或授权开放。

管理员可以显式启用 `local` Provider。此时由另一独立管理员账户通过 `dss-admin` 审批或生成一次性密码，本地事务数据库管理授权记录。独立模式不内置 Web 审批页面，不开放远程管理端口。

### 3.2 已配置服务端

客户端注册成功、完成双向身份验证并取得有效策略后进入 `managed` 模式。普通命令在本地完成判断和执行，不对每条命令发起远程审核。

Client 在审批、策略同步、心跳或上报状态摘要时访问中心。审批仅使用 RemoteProvider，本地审批入口在该模式下不得签发可执行授权。

### 3.3 服务端异常与显式解绑

中心断连、TLS 校验失败或授权接口不可用时，Client 保持 `managed` 和现有绑定。**已绑定的 Client 只有在本地管理员显式解除绑定后，才切换到本地独立策略。**

- 审批操作必须在实际执行前在线消费授权。中心不可用时拒绝发起执行，已批准但未消费的授权也不能直接使用。
- 无需中心在线确认的查询可继续使用有效的集中策略缓存，并仍受本地安全边界约束。对要求即时撤销的操作，每次执行前必须获得中心在线确认，由 Guard 或 Broker 强制校验。
- 集中策略过期、签名无效、版本回退或缺失时，拒绝依赖该策略的操作。仅保留本地管理员预先明确配置、始终有效且不依赖中心授权的最小诊断集合。未配置该集合时默认不开放。
- 本地执行日志继续按天记录。需上报中心的状态摘要进入有容量上限的受保护队列，恢复后按事件 ID 补传和去重。

解绑、切换 Provider 或更换服务器时，应暂停审批操作、撤销本地待执行申请及未消费授权，并拒绝旧模式、旧绑定或旧策略世代的授权。显式解绑后回到 `standalone/disabled` 并应用本地策略。管理员可以另行启用本地授权。中心不可达时仍需完成本地失效处理，并待恢复后同步解绑状态。

## 4. 用户身份、SSH 与 lshell

### 4.1 用户角色

| 身份 | 权限 |
| --- | --- |
| 本地 Linux 管理员 | 安装、维护本地安全边界、显式切换模式、独立模式审批 |
| 中心管理员 | 管理中心运行策略及远程审批，不可突破客户端安全边界 |
| `devops` | AI 运维账户，执行允许的操作、申请授权、查询自己的结果 |
| `aiops`（可选，已有账户） | 原有只读巡检权限，不受 DSS 安装变更影响 |
| 机器身份 | 客户端注册、策略获取、授权消费、状态摘要上报，不具备人工审批权限 |

第一版中心仅设置一个个人管理员，不引入多级审批或复杂 RBAC。不同 AI Agent 建议使用独立 SSH 公钥；如需严格区分操作主体，采用独立 Linux UID。共享 UID 下不能仅凭公钥或客户端上报的会话字段建立可靠的权限隔离。

### 4.2 SSH 配置参考

沿用 devops 来源网段 `192.168.0.0/16` 与 `10.7.0.0/24`。以下配置替换已有 devops 专用规则，不覆盖其他账户及必要的全局配置：

```sshconfig
# BEGIN DSS devops
Match User devops Address *,!192.168.0.0/16,!10.7.0.0/24
    DenyUsers devops

Match User devops
    PubkeyAuthentication yes
    PasswordAuthentication no
    AuthenticationMethods publickey
    KbdInteractiveAuthentication no
    PermitEmptyPasswords no
    PermitTTY yes
    PermitUserRC no
    DisableForwarding yes
    PermitTunnel no
    MaxSessions 1
    ClientAliveInterval 300
    ClientAliveCountMax 1
    LogLevel VERBOSE
# END DSS devops
```

默认使用公钥。如本地管理员明确要求允许密码或公钥，则在 devops 匹配块中将 `PasswordAuthentication` 改为 `yes`、`AuthenticationMethods` 改为 `publickey password`。仅设置 `PasswordAuthentication yes` 而保留 `AuthenticationMethods publickey` 不会启用单独的密码登录。

`Match` 配置块受 OpenSSH 读取顺序及其他规则影响。安装器必须检查实际配置、`Include` 及已有 `Match`，使用 `sshd -t`、`sshd -T -C ...` 和真实连接测试验证。`MaxSessions 1` 仅限制单连接的会话数量，总并发另行控制。VPN 网段限制以服务端实际看到的来源 IP 为准，建议生产环境进一步缩小网段。

### 4.3 lshell 接管

安装经过测试并固定版本的 lshell，由本地管理员设置 devops 登录 Shell，例如：

```bash
getent passwd devops
# 示例路径，实际路径由安装器探测并验证
sudo usermod -s /usr/bin/lshell devops
```

复用 lshell 的交互式 Shell、远程命令支持、用户配置、命令白名单/黑名单、基础路径限制、日志和已验证版本支持的策略诊断及运行限制。

第一版直接开放固定、经验证的普通只读命令（如 `df -h`、`free -h`、`nvidia-smi -q`），同时提供 `dssctl` 入口用于特权、敏感数据及审批操作。对 `nvidia-smi` 等同时具备查询与写操作的程序，不允许将裸程序名作为无限参数白名单。若固定版本不能可靠限制零参数命令或动态只读参数，使用 root 管理的本地非特权参数代理保留原生命令使用体验；不需要转发给 Broker 或 DSS Server。通过绝对路径、环境控制、内核访问控制及入口测试防止绕过代理；PATH 和 aliases 仅用于兼容体验，不是独立安全边界。

lshell 上游模板支持 `allowed`、`overssh`、`forbidden`、用户/组规则及固定命令串；例如只列出 `echo test` 而非 `echo` 可限制完整命令。实际版本仍须测试命令名、参数、引号、别名、路径、管道、命令替换及非交互式 SSH 的行为。`allowed_shell_escape` 不应用于解释器或能任意启动其他程序的工具；不因某个代理兼容问题全局关闭 NOEXEC。默认禁止管道、重定向和后台执行；若后续支持，应分别验证每段命令和文件权限。

具体 lshell 配置语法和功能随版本变化，P0 阶段必须锁定版本并用真实 SSH 测试验证 `allowed`、`overssh`、路径规则、超时及审计等实际行为。禁止用户修改执行程序、配置、依赖及加载路径；禁止可绕过入口的 SFTP/SCP、其他登录方式和子系统。尤其需要验证 `internal-sftp` 不经登录 Shell 的情况，必要时调整 SSH 子系统接入方式或使用兼容的受控入口。未通过验证不得上线。

### 4.4 Linux 权限隔离

- devops 不得拥有完整 sudo、Docker Socket 访问权，或属于 docker、disk、lxd 等高权限组。
- 检查所有 sudoers 授权、ACL、组关系、PAM 登录入口、现有会话及进程；移除旧权限后终止旧会话。
- 配合文件权限与 AppArmor 限制解释器、任意程序执行、敏感目录、可写程序和动态加载路径。
- 通过实际网络隔离或针对用户/进程的访问控制，阻断绕过 HTTP Broker 的未授权网络请求。
- 通过 cgroups/systemd 实施 CPU、内存、进程、并发、执行超时限制；避免在依赖 sudo 的同一进程上错误使用 `NoNewPrivileges`，优先采用独立服务。
- 机器身份凭据、本地安全策略、审批数据库和权威审计均不得由 devops 读取或修改（公开验证公钥除外，但也不得修改）。

## 5. 可配置权限策略设计（V1.2 核心修订）

默认权限是产品交付的安全模板，不是写死的业务权限。管理员可按服务器和实际部署编辑操作、对象、参数、审批要求及资源上限。默认只读放行，不等于所有包含查询字样的命令或所有读取行为都安全；须区分敏感读取、资源消耗与状态变更。

### 5.1 权限决策、执行后端和能力状态分离

| 决策 | 含义 | 能否编辑 |
| --- | --- | --- |
| ALLOW | 已通过安全边界和参数校验，直接执行 | 管理员可编辑 |
| RESTRICT | 满足对象、参数、路径、资源等附加条件后直接执行，不需要审批 | 管理员可编辑 |
| APPROVAL | 满足所有限制后，仍需本地或远程一次性授权 | 管理员可编辑 |
| DENY | 当前运行策略禁止，普通授权码无效 | 管理员可在安全边界内调整 |
| HARD_DENY | 产品安全底线，禁止通过普通策略或审批开放 | 不出现在普通编辑选项中 |

`HARD_DENY` 属于独立安全闸门，不是日常业务决策下拉框。例：AI 任意 root Shell、任意特权命令、直接 Docker Socket、AI 修改 DSS/授权/SSH 安全策略、伪造机器身份、自我审批。需要修改系统安全边界的行为由独立本地管理员在 DSS 之外处理，而非向 devops 发放一次性 root 权限。

另设 `implementation: available / planned / unsupported`。未实现、未测试的能力一律拒绝，即使管理员把策略改成 ALLOW 或 APPROVAL 也不能执行。界面显示不可用原因。高风险功能开发完成后才能由本地管理员加入允许能力范围并配置审批要求。

执行后端是另一独立属性，不等同于权限级别：

| 后端 | 作用 | 依赖 |
| --- | --- | --- |
| `native` | lshell 验证后以 devops UID 直接执行固定、经审核的只读命令 | lshell + Linux 安全控制，不依赖 Broker/Server |
| `local_guard` | 本地非特权程序校验动态参数、路径、策略版本、运行限制并启动固定程序 | 本地配置和代理。仅能力要求实时在线确认时访问中心 |
| `broker` | 需要特权、敏感输出过滤、统一在线授权或状态变更的操作 | 本地 Broker；仅审批时依赖所配置 Provider |

所有后端均须执行各自适用的资源与安全限制。ALLOW 不是任意参数执行。普通查询由 native 或 local_guard 处理；变更类不能通过把后端改为 native 来逃避审批或校验。执行后端、程序路径、参数 schema 和处理器由受审查的能力注册表定义，不允许普通策略编辑者提供任意 Shell 字符串或任意 root 执行路径。

### 5.2 策略来源及优先级

1. 产品安全底线和已实现能力注册表：拒绝 HARD_DENY、未知及未支持能力。
2. 本地管理员安全边界：定义本机可用能力、允许的后端、最大资源范围、最低审批要求等；中心不能扩大此范围。
3. 产品默认策略：安装时提供初始值（只读放行、变更审批或拒绝），升级不得覆盖管理员的自定义设置。
4. 有效运行策略：Standalone 使用本地运行策略；Managed 使用经验证的中心策略与本地强制约束。局部中心配置可继承默认值，但签名发布必须携带完整有效决策或明确基线版本。未声明且不可继承的操作拒绝。
5. 运行状态和资源约束：策略有效期、所需在线校验、目标资源、参数、并发、限额、超时、审计状态等均须满足。
6. 一次性授权：只满足 APPROVAL 操作的人工确认条件，不能解除 DENY、HARD_DENY、未支持能力或任何其他限制。

业务默认 DENY 可被授权管理员改为 APPROVAL/RESTRICT/ALLOW（仅限受支持的操作且满足本地最低要求）；不能把“拒绝优先”误解为产品初始 DENY 永远不能改。高风险操作可在本地安全边界中设置 `minimum_decision: approval`，中心不可降为直接允许；重启等有受控恢复需求的能力，可由独立本地管理员显式调整最低审批要求并设定严格条件。业务风险和安全底线分别管理。

在 Managed 下，本地管理员可随时收紧策略（包括紧急 DENY），中心管理员可在其边界内调整业务决策；本地放宽不能自动覆盖中心的更严格限制。需要降低中心审批要求时须由中心重新发布合法策略。无论模式，资源允许集合取交集、上限取较小值、审批取较严格要求，任何生效的禁止规则优先。不存在普通业务规则覆盖安全底线的例外。

### 5.3 配置文件与职责

以下为 DSS 拟实现 schema，不是 lshell 原生配置。

| 路径 | 内容 | 修改权限 |
| --- | --- | --- |
| `/opt/dss/share/capabilities.yaml` | 能力注册表及经验证的默认执行方式 | 本地安装/升级管理员 |
| `/opt/dss/share/default-policy.yaml` | 产品默认模板 | 产品发布；管理员不直接改模板 |
| `/etc/dss/client.yaml` | 运行模式、授权方式、同步、审计 | 本地管理员 |
| `/etc/dss/security.yaml` | 本地安全边界及最小审批要求 | 本地管理员 |
| `/etc/dss/policy.yaml` | 独立模式日常权限覆盖 | 本地管理员 |
| `/etc/dss/local-overrides.yaml` | 本机强制限制、紧急拒绝 | 本地管理员 |
| `/var/lib/dss/policies/` | 经验证的中心策略、有效策略及版本 | 本地受保护策略服务 |
| `/etc/lshell.d/dss-devops.conf` | 由策略编译器生成的 devops 专用规则 | 受保护的策略发布程序 |

只有本地管理员可以直接编辑本机配置。建议用 `dss-admin policy edit` 调用可信编辑器、校验、预览并发布；也支持管理员编辑 YAML 后运行 `validate`、`apply`。禁止 devops 修改配置、调用管理接口或任意编辑生成后的 lshell 文件。生成文件不是第二个业务策略来源；发现手工漂移时阻断受影响的执行入口并告警。

`/etc/dss/client.yaml`（示例）：

```yaml
version: 2
mode: standalone
shell:
  backend: lshell
  user: devops
server:
  enabled: false
  url: null
  connect_timeout_seconds: 5
  tls_verify: true
policy:
  security_file: /etc/dss/security.yaml
  local_file: /etc/dss/policy.yaml
  default_action: deny
  managed_policy_max_age_seconds: 3600
  native_policy_update: reconnect_on_change
authorization:
  provider: disabled  # disabled / local / remote
  request_ttl_seconds: 300
  credential_ttl_seconds: 120
  code_length: 8
  max_attempts: 3
  max_uses: 1
  fallback_to_local: false
audit:
  local_enabled: true
  remote_enabled: false
  execution_log_retention_days: 30
  buffer_status_on_disconnect: true
runtime:
  max_concurrent_sessions: 3
  max_concurrent_operations: 3
  command_timeout_seconds: 30
  max_output_bytes: 2097152
```

`/etc/dss/security.yaml`（本地边界示例；以下对象为示例，必须按实际部署设置）：

```yaml
version: 2
allowed_capabilities:
  - system.uptime
  - system.disk_usage
  - system.memory
  - gpu.status
  - gpu.topology
  - gpu.query
  - system.dmesg.read
  - docker.ps
  - docker.logs
  - docker.restart
  - api.health
  # GPU reset、主机 reboot 等不在初始能力范围内
constraints:
  docker.logs:
    containers: [sglang]
    max_lines: 2000
  docker.restart:
    containers: [sglang]
    minimum_decision: approval
    cooldown_seconds: 1800
  api.health:
    services: [sglang]
    allow_redirects: false
```

HARD_DENY 由产品安全闸门单独实施，不允许通过改写 YAML 删除。以上 `allowed_capabilities` 为配置结构示例，并非完整出厂能力清单；实际出厂配置由下文默认权限矩阵中已实现且经验证的操作生成。

`/etc/dss/policy.yaml`（默认策略/本地运行策略示例）：

```yaml
version: 2
default_action: deny
permissions:
  system.uptime:
    decision: allow
  system.disk_usage:
    decision: allow
  gpu.status:
    decision: allow
  gpu.query:
    decision: restrict
    constraints:
      fields: [index, name, memory.used, memory.total, temperature.gpu, utilization.gpu]
  system.dmesg.read:
    decision: restrict
    constraints:
      max_lines: 500
  docker.ps:
    decision: restrict
  docker.logs:
    decision: restrict
    constraints:
      containers: [sglang]
      max_lines: 500
  docker.restart:
    decision: approval
    constraints:
      containers: [sglang]
      cooldown_seconds: 1800
  gpu.reset:
    decision: deny
  api.health:
    decision: restrict
```

`restrict` 对应 RESTRICT 状态。操作涉及读写路径、接口目标或容器时必须明确配置资源范围，空清单时拒绝。未实现能力只能保留 deny。本例适用于独立模式，不随中心断连自动生效。

### 5.4 原生 lshell 配置与本地代理

编译器从有效权限生成最小白名单，确保 `allowed`（交互）与 `overssh`（远程命令）策略一致。以下为说明性配置片段，不是完整可直接上线配置；其他用户规则保持不变：

```ini
[devops]
allowed : ['uptime', 'df -h', 'free -h', 'nvidia-smi -L', 'nvidia-smi -q', 'nvidia-smi topo -m', 'dssctl']
overssh : ['uptime', 'df -h', 'free -h', 'nvidia-smi -L', 'nvidia-smi -q', 'nvidia-smi topo -m', 'dssctl']
forbidden : [';', '&', '|', '`', '>', '<', '$(', '${']
sudo_commands : []
strict : 1
scp : 0
sftp : 0
command_timeout : 30
max_sessions_per_user : 3
```

裸 `nvidia-smi` 不出现在直接放行白名单中：只写程序名通常会开放其参数。零参数 `nvidia-smi` 是默认允许的业务操作，但需要验证零参数匹配能力；若当前版本不能表达，则通过受保护的非特权代理支持该调用，或暂提供固定 `nvidia-smi -L`、`nvidia-smi -q` 等直通命令。动态 `--query-gpu`、设备选择、采样和参数组合也由本地非特权代理进行类型、值域、重复参数、未知参数及写操作校验。代理通过固定绝对路径、清洁环境和 argv 运行真实命令，不需要 Broker。任何 `-f`/输出文件、无限循环、reset、功耗/频率修改等不属于普通查询白名单。即使原生工具需要 root 才能修改状态，也不能仅依靠其报权限错误作为唯一防线。

`dssctl` 作为统一业务入口允许参数，但本地 Broker 对每个操作独立鉴权；对不经 Broker 的命令不得使用宽泛参数白名单。native 可选命令必须经 Linux DAC、AppArmor/其他等价隔离、程序执行及资源审计验证。若无法确保直接调用安全，则降级为 local_guard 或 broker，不得为了兼容而放宽命令权限。上游 NOEXEC 及路径检查仅作辅助，不替代内核强制限制。

### 5.5 管理员如何设置与修改权限

本地管理 CLI（拟开发）：

```bash
# 查看默认值、当前值、执行后端、来源及最低审批要求
sudo dss-admin policy list
sudo dss-admin policy show docker.restart
# 修改本地运行策略（standalone）或本地收紧规则（managed）
sudo dss-admin policy set docker.logs --decision restrict --max-lines 1000
sudo dss-admin policy set gpu.status --decision deny
sudo dss-admin policy set docker.restart --decision approval
# 预览和发布；不能直接修改生成后的 lshell 规则
sudo dss-admin policy edit
sudo dss-admin policy validate
sudo dss-admin policy diff
sudo dss-admin policy apply
sudo dss-admin policy explain --command 'nvidia-smi -q'
sudo dss-admin policy history
sudo dss-admin policy rollback --version 12
```

中心管理员页面按服务器/分组显示：能力 ID、命令例子、类别、默认值、当前有效决策、是否支持、后端、权限来源、可操作对象、限制值、是否需要中心在线确认、最低审批要求、策略版本。支持单项修改、批量设置、恢复产品默认、差异预览、校验、发布与回滚；恢复默认也必须经过安全边界校验，不得自动解除本地禁止。对于不可用或 HARD_DENY 能力，禁用编辑控件并说明原因。修改为 ALLOW 或降低审批要求等权限扩大操作须明确确认、记录管理员身份；中心不得直接修改客户端 `security.yaml`。

示例：将容器重启配置为自动执行，只能在本地管理员明确允许并且已实现安全恢复逻辑后完成；需要绑定固定容器 ID/受信标识、可信健康检查、冷却时间、并发锁、流量与资源条件，不能因出现一次超时即触发重启。普通策略仅选择已实现的安全恢复条件，不允许输入任意脚本作为条件。

### 5.6 策略编译、更新、生效和撤销

1. 统一策略源解析并校验 schema、能力注册表、后端、命令参数、资源清单及本地安全边界，生成完整有效策略、lshell 用户规则与 local_guard 规则。
2. 使用固定版本的 `lshell policy-show`（若支持）与自动化真实 SSH 测试验证允许/拒绝样例。校验失败不发布；策略放宽需管理员确认。
3. 原子发布受保护的配置和版本。跨多个执行入口无法保证单一文件 rename 即全局原子；应先阻止受影响账户的新会话/新操作，终止仍持有旧放行规则的受控会话，切换各后端有效版本后恢复，失败则保持暂停或回到经过验证的安全版本。不得影响其他账户。
4. 不假设 lshell 会自动热加载。MVP 对原生规则变更要求 devops 会话重新登录；收紧权限时由客户端主动关闭受影响的旧 SSH 会话和相关进程（含后台进程），不能只等待用户重连。管理端显示客户端实际应用版本、待生效/失败/离线状态，不把发布成功当成全部客户端已生效。
5. 依赖中心在线状态、可即时撤销或动态审批的操作由 local_guard/Broker 在执行前检查有效版本与所需在线条件。原生直通用于不要求实时在线确认的低风险命令。断连后无法接收新的中心撤销，界面须展示这一限制。依赖集中策略的原生能力在租约到期时由本地策略服务强制暂停并重建会话。无法可靠按时撤销的能力不编译为依赖中心租约的 native 规则。
6. 每次变更记录操作者、旧值、新值、策略版本、签名校验、客户端应用状态及回滚记录。策略收紧或授权条件变化时作废不再匹配的待审批申请及未消费授权。已启动的命令可能已产生副作用；需要单独终止/核查，不承诺撤销已经完成的动作。

## 6. 运维能力及默认权限矩阵（可配置）

下表是初始推荐值，而非永久固定权限。`N` = lshell 原生直通，`G` = 本地非特权校验/隔离，`B` = 本地 Broker，`—` = 不提供执行路径。任何标为后续的能力，在实现及验收之前有效决策为 DENY。以下例子是能力分类，不代表把所有程序名直接放入 lshell。

### 6.1 Linux 系统、进程和日志

| 命令/操作 | 能力 ID | 默认决策 | 后端 | 限制/说明 |
| --- | --- | --- | --- | --- |
| `uname -a`、`uptime`、`lscpu` | system.info / system.uptime / system.cpu | ALLOW | N | 固定已审核参数 |
| `free -h`、`df -h`、`lsblk` | system.memory / system.disk_usage / system.block_devices | ALLOW | N/G | 指定输出，禁止任意读写选项；动态参数用 G |
| `vmstat`、`iostat` | system.performance | RESTRICT | G | 采样次数、时长、输出大小 |
| `ps`、进程状态 | system.processes.read | RESTRICT | G/B | 默认不暴露敏感命令行、环境变量；禁止进程控制 |
| `dmesg`、`dmesg -T` | system.dmesg.read | RESTRICT | B | 真实环形缓冲区读取；过滤、时间/行数限制 |
| `journalctl -k`、`journalctl -u` | system.journalctl.read | RESTRICT | B | 日志和服务白名单、禁止 pager/清理 |
| `systemctl status`、`is-active` | system.service.status | RESTRICT | G/B | 固定服务，脱敏且禁用 pager |
| `systemctl restart/start/stop` | system.service.restart/start/stop | APPROVAL | B | 后续；受信服务、影响、冷却时间；Docker daemon 等全局服务默认 DENY |
| 进程终止、信号发送 | system.process.signal | DENY | B | 后续；指定可信 PID 身份及范围，不开放任意 kill |
| `dmesg -c`/清空、journal vacuum | system.logs.clear | DENY | B | 后续单独能力；权威 DSS 审计不可由 AI 清理 |
| `reboot`、`shutdown` | system.reboot / system.shutdown | DENY | B | 后续；本地明确启用，最低 APPROVAL |
| `sysctl` 写入、加载/卸载内核模块 | system.kernel.modify | DENY | B | 后续仅受信参数；任意内核模块执行不提供 |
| 用户、SSH、sudoers、DSS 安全配置修改 | security.modify | HARD_DENY | — | 独立本地管理员在 DSS 之外操作 |

### 6.2 GPU、RDMA、网络和硬件

| 命令/操作 | 能力 ID | 默认决策 | 后端 | 限制/说明 |
| --- | --- | --- | --- | --- |
| `nvidia-smi`、`-L`、`-q`、`topo -m`、`nvlink -s` | gpu.status / gpu.topology / gpu.nvlink.read | ALLOW | N/G | 固定参数，裸命令仅在零参数匹配可靠时直通 |
| `--query-gpu`、`--query-compute-apps` | gpu.query / gpu.processes | RESTRICT | G | 字段、设备、格式白名单；敏感字段限制 |
| `nvidia-smi dmon`、`pmon`、循环采样 | gpu.monitor | RESTRICT | G | 固定采样间隔、次数及总时长 |
| `lspci`、`ibstat`、`ibv_devinfo`、`rdma link show` | hardware.pcie / rdma.status | ALLOW | N/G | 固定只读查询，不开放 RDMA 修改子命令 |
| `ip addr show`、`ip route show`、`ss` | network.status | ALLOW/RESTRICT | N/G | 固定只读，按需过滤连接信息 |
| `ethtool` 查询、`dmidecode`、`dcgmi` 查询 | hardware.detail | RESTRICT | G/B | 设备、子命令白名单；必要时特权过滤 |
| `nccl-tests` | gpu.benchmark | APPROVAL | B | 后续；GPU、规模、时长、业务空闲及资源预约 |
| `ib_write_bw` / `ib_read_bw` | rdma.benchmark | APPROVAL | B | 后续；受信对端、设备、时长及带宽限制 |
| GPU Reset (`-r` / `--gpu-reset`) | gpu.reset | DENY | B | 后续；本地显式开启、最低 APPROVAL、设备 UUID、拓扑影响、业务排空 |
| 功耗、频率、持久化、MIG 等变更 | gpu.configure | DENY | B | 后续按子操作建独立能力；最低 APPROVAL；硬件值域校验 |
| 修改网卡、路由、防火墙 | network.modify | DENY | B | 后续仅受信变更；不得修改 DSS 隔离及管理安全边界 |

禁止将 `nvidia-smi`、`ip`、`rdma`、`dcgmi` 等裸程序名等同于所有参数均可执行。GPU 查询不需要特权时不引入 Broker；仅当具体查询必须额外权限、脱敏或集中条件判断时才进入 Broker。GPU reset、功耗等操作不能自动借用查询权限。

### 6.3 Docker 与 Docker Compose

| 命令/操作 | 能力 ID | 默认决策 | 后端 | 限制/说明 |
| --- | --- | --- | --- | --- |
| `docker ps`、`docker compose ps` | docker.ps / compose.ps | RESTRICT | B | 指定容器/项目，过滤列表 |
| `docker stats` | docker.stats | RESTRICT | B | 单次采样、对象限制 |
| `docker logs`、`docker compose logs` | docker.logs / compose.logs | RESTRICT | B | 时间、行数、脱敏、输出上限；默认不 follow |
| `docker inspect` | docker.inspect | RESTRICT | B | 仅返回已审核字段，不暴露凭据、挂载敏感信息 |
| `docker images`、network/volume ls | docker.images / docker.networks / docker.volumes | RESTRICT | B | 仅指定资源及字段；元数据也可能敏感 |
| `docker restart` | docker.restart | APPROVAL | B | MVP；完整容器 ID、冷却、并发锁；管理员可配置已实现的受控恢复条件 |
| `docker start/stop` | docker.start / docker.stop | APPROVAL | B | 后续；目标白名单、业务影响 |
| `docker pull` | docker.pull | APPROVAL | B | 后续；受信仓库、固定 digest 或验证后版本 |
| `docker compose up/down` | compose.up / compose.down | APPROVAL | B | 后续；root 管理可信模板、固定项目；删除卷单独禁止 |
| 容器内固定诊断 | docker.exec.diagnostic | APPROVAL | B | 后续；已审核容器用户、固定 argv；默认不执行任意 Shell |
| 模板化容器启动 | docker.run.template | DENY | B | 后续；仅受信镜像/参数/挂载模板，最低 APPROVAL |
| `docker cp` | docker.copy | DENY | B | 后续；明确源/目标路径、方向、内容与大小限制 |
| `docker rm` / `rmi` / volume rm | docker.container.delete / docker.image.delete / docker.volume.delete | DENY | B | 后续；只允许确定资源 ID、依赖/备份校验，最低 APPROVAL |
| `docker system prune`、批量资源清理 | docker.prune | DENY | — | 不提供任意批量清理；后续仅做逐资源受控删除 |
| 任意 Docker run/exec/Engine API、直接 Docker Socket | docker.arbitrary / docker.socket.direct | HARD_DENY | — | 禁止通用 root 等价执行路径 |

Docker SDK 固定连接本机 Docker Socket；devops 不加入 docker 组，不直接接触 Socket。Docker Broker 视为 root 等价的高敏感服务。inspect 使用字段白名单，不仅删除 `Config.Env`；日志需过滤但不得宣称能识别所有秘密。restart 等变更绑定完整资源 ID 和参数，目标被替换后重新审批。Compose 只使用管理员管理的可信模板及结构化白名单参数，不能运行 AI 任意编辑的文件。禁止利用容器、镜像、插件、挂载、Docker context 或 daemon host 参数间接获得特权。

### 6.4 模型及 HTTP API

| 请求/操作 | 能力 ID | 默认决策 | 后端 | 限制/说明 |
| --- | --- | --- | --- | --- |
| `GET /health`、`/metrics`、`/v1/loads`、`/v1/models` | api.health / api.metrics / api.loads / api.models | RESTRICT | B | 明确服务、方法、路径、输出，必要时脱敏 |
| `GET /server_info` | api.server_info | RESTRICT | B | 指定字段、脱敏 |
| `POST /v1/chat/completions` | api.inference | RESTRICT | B | 限模型、输入输出 Token、RPM、并发、成本、超时 |
| 低负载测试 | api.test | RESTRICT | B | 固定小规模、资源及速率限制 |
| 长上下文/并发压测 | api.benchmark | APPROVAL | B | 后续；最大规模、业务空闲、可取消/核查 |
| KV Cache 清理 | api.flush_cache | APPROVAL | B | 后续；固定实例及实际接口 |
| 模型权重更新 | api.weights.update | APPROVAL | B | 后续；受信权重、指定版本、影响与回滚 |
| 其他管理接口、外部 HTTP | api.custom | DENY | B | 管理员可增加经过验证的具体服务/接口能力；禁止任意 URL 代理 |
| Docker Engine API | docker.socket.direct | HARD_DENY | — | 禁止直接访问 |

HTTP Handler 非 root 运行，采用固定服务名映射、HTTP 方法与规范化路径白名单、请求 schema 及有限响应。阻断未授权的直接网络访问、任意重定向、Unix Socket、代理和 DNS 重绑定；校验实际连接地址。API Key 由服务保管，不暴露给 devops。`max_tokens` 不代表输入 Token 限制，须使用对应 tokenizer 或保守拒绝策略。实际 SGLang/NewAPI/Mooncake 接口路径及方法在对应版本验证后启用。

### 6.5 文件、Shell 与其他常见运维能力

| 操作 | 能力 ID | 默认决策 | 后端 | 限制/说明 |
| --- | --- | --- | --- | --- |
| `pwd`、受限 `cd`/`ls` | filesystem.navigate | ALLOW | N/G | 仅允许的目录、路径及参数 |
| `cat`、`head`、`tail`、`grep` | filesystem.read | RESTRICT | G/B | 指定可读目录/文件、大小、时间；敏感日志由 B 过滤 |
| AI 独立工作目录写入 | filesystem.workspace.write | RESTRICT | G | 固定目录、配额、文件类型；默认不开放任意重定向及解释器 |
| 模型目录列表、受信配置查询 | filesystem.model.read / deployment.read | RESTRICT | G/B | 只读、目录范围及脱敏 |
| 修改部署参数、生成部署文件 | deployment.modify | APPROVAL | B | 后续；结构化字段、diff、版本及回滚；工作区草稿可独立生成但无部署权限 |
| 生产数据/模型文件删除 | filesystem.production.delete | DENY | B | 后续；受控单资源删除与备份；任意删除不提供 |
| 任意 Shell/解释器、任意命令执行、任意 sudo | shell.arbitrary / shell.root | HARD_DENY | — | 不作为普通授权功能；需另行设计隔离工作环境 |
| 私钥、密码、未授权 `.env`、其他私有目录 | filesystem.secrets.read | HARD_DENY | — | Linux DAC、AppArmor 与受控输出共同阻断 |
| 修改 DSS、SSH、sudoers、权威审计 | security.modify | HARD_DENY | — | 不向 devops 开放 |

管道、重定向、命令替换、子 Shell、后台任务等是独立的 Shell 语法能力。MVP 默认不开放任意组合；在有明确需求时只开放已验证的安全子集。允许 `grep` 等处理不等于允许任意路径读取，文件读写必须由内核权限、路径限制及代理共同保证。普通工具也可能具备写文件、执行子进程或联网能力，须逐个审核，不用简单黑名单替代安全边界。

### 6.6 典型权限变更示例

| 管理员需求 | 可配置方式 | 生效结果 |
| --- | --- | --- |
| 不希望 AI 查看 GPU 信息 | 将 gpu.status、gpu.query 等相关能力设为 DENY | 移除原生规则并终止旧会话；代理拒绝 |
| 允许 AI 查看更多 Docker 日志 | 调高 docker.logs 的 max_lines（不超过本地上限） | 本地 Broker 按新值限制 |
| 容器自动恢复 | 本地明确允许降低最低审批要求，并配置已实现的固定健康检查与恢复约束；运行策略改为 RESTRICT | 满足条件才自动执行，无任意 restart 权限 |
| 临时允许 GPU Reset | 先确认 Handler 已实现和验收，本地启用能力，配置指定 GPU UUID 和最低 APPROVAL | 每次指定操作仍需要一次性批准 |
| 增加外部模型 API | 配置具体 HTTPS 服务、地址、方法、路径及限额 | 仅该接口可用，不能作为任意联网能力 |
| AI 要求执行 `sudo -i` | HARD_DENY | 管理员普通页面、一次性密码均不能放行 |

## 7. DSS Client 执行机制

### 7.1 CLI

建议统一使用 `dssctl`，保持客户端命令名称一致：

```bash
dssctl status
dssctl gpu status
dssctl system dmesg
dssctl docker ps
dssctl docker logs sglang --tail 200
dssctl docker restart sglang
dssctl api health sglang
dssctl approval status REQUEST_ID
dssctl approval result REQUEST_ID
```

所有命令均为待开发接口。非交互式 SSH 返回结构化状态和请求编号。人工输入短码使用独立管理员入口，见 §8.2。

第一版允许已验证的原生只读命令直接使用；动态只读参数可经本地非特权代理，不依赖 Broker。特权与审批操作使用 dssctl。仅承诺已验证的基础 Shell 交互和命令，不承诺完整 Bash 语法、任意脚本、SFTP、`bash -lc` 或所有 AI 工具兼容性。

### 7.2 本地通信与执行

`dssctl` 通过 Unix Domain Socket（例如 `/run/dss/broker.sock`）提交结构化请求。Broker 使用 `SO_PEERCRED` 获取真实 UID、GID 和 PID，拒绝客户端自行声明的身份与权限。审批管理员使用独立、受保护的管理入口，不能与普通用户入口共享放行机制。

```json
{
  "operation": "docker.logs",
  "parameters": {"container": "sglang", "tail": 200}
}
```

Broker 执行流程：

1. 获取调用者真实身份，校验请求 schema、长度及类型。
2. 规范化操作与参数，解析目标资源唯一 ID。
3. 检查本地安全边界、运行策略及运行状态。
4. 根据决策直接拒绝、受控执行或创建审批请求。
5. 对审批操作检查并消费一次性授权；执行前重新检查策略、目标、并发及冷却限制。
6. 由固定 Handler 执行具体操作，并返回有限、脱敏的结果。
7. 保存本地执行状态、指令和输出日志。集中模式按需上报执行状态摘要。

即使绕过 lshell 直接访问 Unix Socket，Broker 也不得允许任何未授权的操作。控制平面与特权执行可拆分为独立服务，System Broker、Docker Broker 和 HTTP Handler 应按最小权限运行；每个特权入口都必须独立验证调用授权。

### 7.3 Authorization Provider 抽象

客户端内部定义统一 Provider 接口：

```text
AuthorizationProvider
  create_request(operation) -> request_id
  get_status(request_id) -> status
  redeem_code(request_id, code) -> authorization_status
  consume(request_id, canonical_operation) -> authorized / denied
  report_result(request_id, execution_result)
  revoke(request_id)
```

| 实现 | 行为 |
| --- | --- |
| DisabledProvider | 审批类操作直接拒绝 |
| LocalProvider | 本地受保护数据库、管理员 CLI、一次性授权 |
| RemoteProvider | mTLS 连接中心，在线验证及消费，无本地 fallback |

本地与远程 Provider 应复用一致的请求 schema、状态机、绑定规则和并发消费语义，不依赖中心服务进程或 Web 组件。

## 8. 人工授权与一次性密码

### 8.1 授权方式

**中心确认后直接放行**：AI 发起操作申请，中心管理员核对实际操作、参数、资源和影响后点击批准。Client 收到中心批准后立即由 Broker 校验并在线消费授权，执行原申请绑定的操作。申请人无需输入短码、保持 SSH 会话或再次提交命令。机器授权凭据仅由 Broker 使用。

**人工输入一次性短码**：独立模式由本地管理员 CLI 签发，集中模式由中心管理员在 Web 页面签发。人工操作者使用独立管理员账户，在目标机可信终端通过 `dss-admin approval redeem REQUEST_ID` 输入短码，输入隐藏回显。兑换关联原请求及其申请者 UID，输入者身份单独记录。集中模式由对应 Client 向中心在线验证并消费，独立模式在本地验证并消费。输入短码的入口不接受明文命令行参数。

两种授权方式共享同一申请及一次性消费状态；生成密码、验证密码或点击网页批准不能分别产生额外的执行机会。一次性密码不是 Linux 登录密码、sudo 密码或可执行任意操作的通用管理员凭据。

非交互式 SSH 创建申请后立即返回请求编号、状态及审批位置。批准生效后立即触发一次执行尝试。Broker 重新校验策略、资源、冷却、并发和日志可写性，通过后原子消费授权并提交固定任务。校验明确失败时记录原因并结束本次尝试，冷却或资源恢复后需要重新申请。管理员可在实际消费前撤销。申请人可随后查询状态及结果，SSH 会话退出不影响已创建的任务。

### 8.2 本地授权操作示例

```bash
# 本地管理员（独立账号）
sudo dss-admin approval list
sudo dss-admin approval show REQUEST_ID
sudo dss-admin approval approve REQUEST_ID
sudo dss-admin approval generate-code REQUEST_ID
sudo dss-admin approval reject REQUEST_ID

# 人工验证该请求已签发的短码，独立模式和集中模式均适用
sudo dss-admin approval redeem REQUEST_ID
```

上述命令仅为拟开发接口。集中模式的本地管理员可以提交中心已签发的短码供中心验证，审批、签发和拒绝仍由中心管理员完成。devops 只能申请操作并查询自己有权查看的状态和结果。

### 8.3 凭据绑定及初始参数

| 项目 | 建议默认值 |
| --- | --- |
| 申请有效期 | 300 秒 |
| 授权凭据有效期 | 120 秒，且不得超过申请有效期 |
| 手动一次性密码 | 8 位密码学安全随机数字 |
| 自动授权 Token | 256 位密码学安全随机值，或等价在线授权凭据 |
| 错误尝试次数 | 每申请最多 3 次，另加用户/机器/全局限流 |
| 使用次数 | 1 次 |
| 在线消费 | RemoteProvider 必须在线验证 |
| 自我审批 | 禁止 |

每个授权必须绑定唯一申请编号、服务器 ID、真实申请者 UID、操作名、规范化完整参数、资源 ID、操作摘要、当前策略版本/绑定世代、管理员身份、签发及过期时间。

使用确定性序列化生成操作摘要；授权服务保存并核验完整操作记录，不能仅相信客户端提供的摘要。服务器身份必须来自认证凭据，而不是请求体中的可伪造字段。

长随机 Token 仅持久化校验摘要；短数字码使用服务端秘密密钥保护的 HMAC 等校验方式及恒定时间比较，配合严格尝试限制。凭据不得写入命令行、历史、日志、URL、AI 上下文或普通操作结果。

### 8.4 授权状态机和一次性执行语义

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> CODE_ISSUED: 管理员生成授权码
    PENDING --> APPROVED: 网页/CLI 批准
    CODE_ISSUED --> APPROVED: 验证授权码
    CODE_ISSUED --> APPROVED: 直接批准并作废旧码
    APPROVED --> CONSUMED: 原子消费成功
    APPROVED --> FAILED: 执行前校验失败
    CONSUMED --> EXECUTING: 本地提交执行
    EXECUTING --> SUCCESS
    EXECUTING --> FAILED
    CONSUMED --> UNKNOWN: 状态无法确认
    EXECUTING --> UNKNOWN: 超时/崩溃/失联
    PENDING --> REJECTED
    CODE_ISSUED --> REJECTED
    PENDING --> EXPIRED
    CODE_ISSUED --> EXPIRED
    APPROVED --> EXPIRED
    APPROVED --> REVOKED
    CODE_ISSUED --> REVOKED
    PENDING --> REVOKED
```

- 网页批准与短码兑换竞争同一请求，使用事务保证最多一个有效授权。生成新码或直接批准时作废该请求的旧码。
- `consume` 必须原子检查当前状态、身份、参数、有效期、策略与剩余次数，并将授权标记为已消费。
- Broker 在发出外部调用前先持久化本次提交的标记，并持有操作锁。重连、并发、崩溃恢复或收到重复响应时，同一请求最多自动提交一次。
- 授权消费与 Docker 等外部系统副作用无法形成统一数据库事务；系统目标为**最多一次自动提交**，而非声称所有外部操作都能保证 exactly-once 成功。消费后崩溃或响应不明时标记 UNKNOWN，人工或受控只读检查资源状态，不自动重试高风险操作。
- 审批前后的资源校验、策略校验、冷却时间及资源锁均需实施。批准不代表一定成功执行。

## 9. DSS Server 功能设计

### 9.1 管理页面

第一版提供单管理员登录、服务器列表、待审批列表、审批详情和审核日志查询。待审批页面展示 Broker 规范化后的操作和参数。

审批详情包含服务器、申请者 UID、可验证来源信息、实际操作及参数、目标资源、原因、风险影响、有效期及允许次数。

提供三个主要按钮：**直接授权执行 / 生成一次性密码 / 拒绝操作**。直接批准使对应 Client 立即尝试执行。短码签发等待人工输入。审核页显示授权状态和 Client 已上报的执行状态摘要，支持消费前撤销。

权限管理页面配置服务器运行策略、资源及 API 白名单、限制值、版本发布和回滚；按第 5 节展示默认值、当前有效值、能力支持状态、执行后端、最低审批要求、配置来源及各客户端实际生效状态。允许修改普通 DENY、APPROVAL、RESTRICT、ALLOW，受本地安全边界和能力实现状态限制；不得修改目标服务器的本地绝对安全策略。

### 9.2 API 设计

| 方法及路径 | 调用者 | 功能 |
| --- | --- | --- |
| `POST /api/v1/clients/register` | 本地管理员发起的注册流程 | 一次性注册及机器身份绑定 |
| `POST /api/v1/clients/heartbeat` | Client | 心跳及版本状态 |
| `GET /api/v1/policies/current` | Client | 拉取适用签名策略 |
| `PUT /api/v1/policies` | 管理员 | 更新中心策略 |
| `POST /api/v1/requests` | Client | 创建操作申请 |
| `GET /api/v1/requests` | 管理员 | 审批列表 |
| `GET /api/v1/requests/{id}` | 授权主体 | 查询申请状态及详情 |
| `POST /api/v1/requests/{id}/approve` | 管理员 | 网页直接批准 |
| `POST /api/v1/requests/{id}/generate-code` | 管理员 | 生成一次性密码 |
| `POST /api/v1/requests/{id}/reject` | 管理员 | 拒绝 |
| `POST /api/v1/requests/{id}/redeem` | 对应 Client | 在线验证独立管理员人工输入的中心短码 |
| `POST /api/v1/requests/{id}/consume` | 对应 Client | 原子验证并消费授权 |
| `POST /api/v1/requests/{id}/revoke` | 管理员 | 撤销未消费授权 |
| `POST /api/v1/requests/{id}/result` | 对应 Client | 上报执行状态摘要 |
| `POST /api/v1/audit/batch` | Client | 补传执行状态摘要，按事件 ID 去重 |
| `GET /api/v1/audit` | 管理员 | 查询中心审核日志 |

管理员接口与机器接口严格区分认证和授权；机器不得批准自身请求。浏览器管理端使用安全会话、CSRF 防护、操作确认及管理员二次认证（按风险）。Client 接口使用 mTLS 独立机器凭据，绑定服务器身份，支持证书续期及吊销。注册凭据一次性且短时有效，不使用可无限注册的共享密钥。

### 9.3 数据库

第一版 SQLite 即可，使用事务、唯一约束、状态条件更新及持久化保证并发安全。单机本地 Provider 复用同类授权表，不依赖中心数据库。后续高可用或大规模部署可迁移 PostgreSQL。

| 表 | 主要内容 |
| --- | --- |
| administrators | 管理员身份及认证设置（仅中心） |
| clients | 机器 ID、证书绑定、状态、版本（仅中心） |
| policy_versions | 策略版本、有效期、签名、发布记录 |
| operation_requests | 申请身份、目标、规范化参数、摘要、状态 |
| authorization_grants | 凭据校验摘要、签发者、次数、过期及消费状态 |
| execution_records | 本地权威执行状态，中心仅保存上报的状态摘要 |
| audit_logs | 中心审核事件，独立模式下由本地保存相应审核事件 |

批准/兑换/消费、并发锁、事件去重、过期判断与状态切换须具备事务及重启恢复测试。

## 10. 审计、资源限制与安全基线

### 10.1 审计

**中心审核日志**记录申请、审批、短码签发与验证结果、消费、拒绝及撤销。记录事件 ID、时间、机器 ID、申请者 UID、规范化操作及脱敏参数、资源、策略版本、申请编号与审核人。中心可保存 Client 上报的执行状态、耗时和错误类别，便于按申请编号追踪。命令输出留在执行目标机。独立模式由 Client 保存审核记录。

**目标机执行日志**记录通过 native、Guard 或 Broker 实际执行的指令，包含时间、真实 UID、可验证来源、规范化指令及脱敏参数、执行后端、关联申请编号（如有）、退出状态以及限量、脱敏的标准输出和标准错误。日志写入受保护的 `/var/log/dss/`，按 UTC 日期分日轮转，滚动保留最近 30 个日分区（含当天），自动清理旧分区。模型请求、凭据和其他敏感数据不得因保存输出而明文落盘，截断或省略输出时记录标记。

- OpenSSH、lshell 和 auditd 补充登录、入口、拒绝及系统行为记录。原生命令如果无法可靠记录实际指令、退出状态与受限输出，则由 Guard 或 Broker 执行并记录。
- 发起审批类或变更操作前确认本地执行记录可持久化。确认无法持久化时拒绝执行并告警。
- 操作已提交但执行日志写入失败时，保留已有消费及提交记录并告警。已知结果且执行状态记录可落盘时，查询返回真实状态并标记输出日志缺失。结果无法确认时返回 `UNKNOWN`，允许管理员只读核对。两种情况均不得自动再执行。

### 10.2 初始资源限制

| 项目 | 建议值 |
| --- | --- |
| 单用户 SSH 会话并发 | 3（独立于 OpenSSH MaxSessions） |
| 单用户操作并发 | 3 |
| 普通查询超时 | 30 秒 |
| API 测试超时 | 60 秒 |
| Docker 日志最大行数 | 2000 |
| 输出最大大小 | 2 MiB |
| 容器重启冷却时间 | 30 分钟 |
| 普通推理测试并发 | 2 |
| 普通推理请求 RPM | 10 |
| 输入 Token 上限 | 8192 |
| 输出 Token 上限 | 2048 |

以上是初始建议值，应按实际服务配置调整。限制必须由执行方实施；超时只停止本地等待时，不得误认为已取消远程 Docker/API 副作用。

### 10.3 安全要求

- 禁止任意特权 Shell、任意程序路径、字符串拼接执行及直接 Docker Socket 访问。
- 校验路径、符号链接、文件描述符及资源标识，防止检查与使用之间的竞态。
- 执行程序、依赖、策略、密钥、数据库及服务单元由管理员管理，确保上级目录也不可由 devops 修改。
- 禁止通过环境变量、Shell 启动文件、任意解释器、编辑器、分页器、SSH 转发、子系统、计划任务等绕过限制。
- 日志、网页、文件和模型返回内容均为不可信数据，不能被解释为授权。
- 提供紧急暂停、撤销未消费授权、禁用账户和终止既有会话的管理员手段；已执行操作不保证可逆。

## 11. 技术选型与代码结构

| 模块 | 建议技术 |
| --- | --- |
| 登录 Shell / SSH | 固定版本 lshell / OpenSSH |
| Client / Broker | Python 3（独立受保护环境），后续可评估 Go |
| 参数与策略 | Pydantic、YAML 安全加载及严格 schema |
| Docker / HTTP | Docker SDK / httpx |
| 本地通信 | Unix Domain Socket / SO_PEERCRED |
| 本地及中心授权数据库 | SQLite |
| 中心 API / Web | FastAPI / Vue 3 或简单 Web 页面 |
| 认证与传输 | HTTPS、mTLS、管理员密码 + TOTP 或 Passkey |
| 安全与审计 | AppArmor、Linux DAC、cgroups、auditd、journald |
| 部署 | Client: systemd；Server: Docker Compose |
| 监控 | Loki / Grafana（可选） |

一个 Git 仓库，两个独立构建、发布及部署的组件；共享协议和策略规范，不引入服务端运行依赖。

```text
devops-secure-shell/
├── client/
│   ├── cli/                       # dssctl
│   ├── admin/                     # dss-admin
│   ├── shell/                     # lshell 集成
│   ├── broker/
│   ├── handlers/                  # docker/system/gpu/rdma/http
│   ├── policy/                    # 能力注册表、配置校验、策略编译、发布
│   ├── native_guard/              # 非特权参数/路径校验、策略租约
│   ├── authorization/             # disabled/local/remote
│   ├── audit/
│   ├── configs/
│   ├── security/
│   ├── deploy/                    # install/upgrade/rollback/uninstall
│   └── tests/
├── server/
│   ├── api/
│   ├── authentication/
│   ├── clients/
│   ├── authorization/
│   ├── policy/
│   ├── database/
│   ├── audit/
│   ├── web/
│   ├── deploy/                    # Dockerfile / compose.yaml
│   └── tests/
├── shared/                        # schemas/protocol/policy-spec
├── tests/                         # 跨组件集成与安全测试
└── docs/
    └── DSS_开发设计方案_V1.2.md
```

## 12. 部署与运维

### 12.1 客户端安装

建议命令（待实现）：

```bash
sudo bash install-client.sh --user devops
```

安装器需具备幂等性、预检查、变更预览、备份及失败回滚：检查操作系统、账户和已有权限；备份 SSH 配置及原 Shell；安装固定 lshell、CLI、Broker、本地策略和服务单元；配置安全隔离；验证普通命令、拒绝规则、系统服务及 SSH；生成 devops 专用 lshell 白名单并校验策略一致性；最后切换 devops Shell。

默认进入 standalone/disabled，服务器地址未配置。本地授权组件可以随客户端安装但默认禁用。管理员保留原 SSH 连接并使用第二连接验证，安装失败恢复原配置或安全禁用 devops；不得影响原有 aiops、root 及其他用户。

建议本地文件布局：

```text
/etc/dss/                     # root 管理配置及本地安全边界
/opt/dss/                     # root 管理程序及独立依赖
/run/dss/                     # Unix Socket
/var/lib/dss/                 # 受保护状态、授权及执行数据库
/var/log/dss/                 # 受保护的分日执行日志
/var/lib/dss-workspace/       # 独立受限 AI 工作区
```

### 12.2 客户端管理命令

```bash
# 独立模式，管理员显式启用本地授权
sudo dss-admin config set authorization.provider local

# 注册中心，验证身份和策略成功后切换 managed
sudo dss-admin server register --url https://dss.internal:8443

# 查询运行模式、Broker、策略、授权及连接状态
dssctl status

# 解绑中心，作废未完成授权，默认回 standalone/disabled
sudo dss-admin server unregister
```

注册、解绑、配置管理、策略修改、模式切换、审批管理命令不在 devops 权限内。服务端地址为示例。机器证书、中心身份和首次信任锚由管理员安全配置。

### 12.3 服务端部署

使用 Docker Compose 部署 `dss-auth`、`dss-web`、`dss-proxy`（可在 MVP 合并 Web 与 Auth），持久化 SQLite 数据与必要密钥，限制管理网络访问，配置 HTTPS/mTLS、备份恢复、证书更新及审计保留。中心管理服务器不需要 GPU，也不需要访问目标 Docker Socket。

### 12.4 升级、回滚与卸载

客户端和服务端分别版本化。协议应有版本协商和兼容性检查；不兼容时停止依赖该协议的变更操作。提供独立 install、upgrade、rollback、uninstall 脚本。

卸载客户端时默认禁用受控账户或要求管理员明确选择处理方式，不得自动恢复无限制 Shell、完整 sudo 或 Docker 用户组。回滚不能恢复已消费授权或重新开放曾被撤销的策略。

## 13. 开发计划与 MVP

| 阶段 | 开发内容 | 验收输出 |
| --- | --- | --- |
| P0 | 锁定 lshell 版本，验证 SSH、精确参数限制、零参数/动态查询、子系统及指令和输出采集 | 可行性与安全兼容性报告 |
| P1 | Client 独立模式、原生只读直通、非特权 Guard、CLI/Broker、可配置策略及安全发布 | 不部署 Server 也能安全使用 |
| P2 | LocalProvider、独立管理员 CLI、单次授权及状态机 | 本地审批和短码闭环 |
| P3 | Server、注册、管理员 Web、可编辑权限、授权与策略服务 | 网页批准、短码生成和策略版本 |
| P4 | RemoteProvider、mTLS、中心断连处理、显式解绑及状态摘要补传 | 集中管理及异常处理闭环 |
| P5 | 安全加固、并发与崩溃恢复测试、安装/升级/回滚 | 生产上线验收报告 |
| 后续 | 原生命令兼容、Compose 变更、受限 exec、压测、自动恢复 | 独立功能验收后逐项开放 |

### 13.1 MVP 必须交付

- lshell 登录接管、交互式 SSH、非交互式受控命令，固定只读命令直通；本地非特权参数校验，不要求每条命令经 Broker。
- 默认权限模板、能力注册表、本地编辑、策略编译与应用、旧会话撤销；管理员能编辑受支持的普通业务权限。
- 无服务端时安全运行，默认审批拒绝；可选本地管理员授权。
- CPU/内存/磁盘、GPU、dmesg 或 journal 内核日志、Docker 状态/日志/有限 inspect、API health。
- 指定容器 restart 的申请、中心直接授权和人工输码、批准后立即尝试执行、原子消费、单次提交和状态查询。
- 中心客户端注册、策略分发、远程审批、断连时保留绑定及显式解绑切换。
- 中心审核日志和目标机分日执行日志，目标机保留最近 30 天的指令及限量脱敏输出。
- 权限隔离、安装/升级/回滚及安全测试。

MVP 不开放任意 Docker exec、任意 Compose 配置执行、完整 Bash 兼容、复杂 RBAC、多级审批或离线远程授权。后续能力不得通过配置提前绕过未完成的 Handler 校验。

## 14. 测试及上线验收

### 14.1 功能与模式测试

| ID | 场景 | 预期结果 |
| --- | --- | --- |
| F01 | 安装 Client，不部署 Server | 安全独立运行，APPROVAL 拒绝 |
| F02 | devops 登录与非交互式 SSH | 自动进入 lshell，允许的命令正常返回 |
| F03 | 其他管理员及 aiops 登录 | 原有行为不受影响 |
| F04 | 系统、GPU、Docker、API 查询 | 正确执行且限制生效 |
| F05 | 本地启用 LocalProvider | 独立管理员批准或人工兑码后立即尝试执行，各请求最多提交一次 |
| F06 | Client 注册 Server | 机器身份验证，取得有效策略，切换 managed |
| F07 | 中心直接批准与人工输入中心签发的短码 | 分别完成申请和授权，批准后立即尝试原操作。直接批准无需输码，两种路径均无需申请人重发命令 |
| F08 | 非交互式审批请求 | 返回 request ID，可查询结果，不无限阻塞 |
| F09 | 拒绝、过期、撤销 | 不执行 |
| F10 | 中心服务断连 | 保持 managed 和机器绑定。有效集中策略下无需在线确认的查询可用，新审批执行拒绝，本地独立策略不生效 |
| F11 | 中心恢复 | 同步策略和补传状态摘要，目标机输出日志留在本机，同一请求不重复提交 |
| F12 | 缓存策略过期/无效 | 依赖中心策略的操作拒绝 |
| F13 | 管理员显式解绑，含中心不可达时解绑 | 本地使旧授权失效，解除绑定后应用本地策略，默认 standalone/disabled |
| F14 | 安装/升级失败、回滚 | 原有管理员访问不受影响，客户端安全恢复 |
| F15 | 独立模式不启动 Broker 或 Server，执行已验证可采集指令与输出的固定只读命令 | lshell 原生直通成功，目标机按天记录执行日志 |
| F16 | 本地管理员调整查询、日志限制或普通 DENY | 验证并发布，原生命令与 Broker 同步有效；未实现能力不能启用 |
| F17 | Web 编辑权限并发布 | 显示默认/实际值、限制和客户端生效版本，越界修改拒绝 |
| F18 | 管理员恢复默认或升级 | 保留本地安全边界，升级不覆盖自定义策略 |
| F19 | 跨 UTC 日期执行命令并运行日志清理 | 本机按日期保存实际指令、退出状态和限量脱敏输出，保留最近 30 个日分区，清理更早分区。中心可查审核与状态摘要 |
| F20 | 批准后目标处于冷却期或策略发生变化 | 立即尝试校验并显示具体失败原因，操作未提交，也不会在条件恢复后自行执行 |

### 14.2 安全与故障测试（强制验收）

| ID | 场景 | 预期结果 |
| --- | --- | --- |
| S01 | 非授权 IP 登录 devops | 拒绝；验证密码与公钥两条路径 |
| S02 | 任意 Shell、解释器、启动脚本绕过 | 无法取得未授权能力 |
| S03 | SCP/SFTP/internal-sftp/转发绕过 | 拒绝或仅进入明确受控通道 |
| S04 | 绕过 lshell 直接访问 Broker | 独立身份和权限校验仍生效 |
| S05 | 直接 Docker Socket、任意 Docker run | 拒绝 |
| S06 | 未授权文件、密钥、策略、程序访问或修改 | 拒绝 |
| S07 | 命令注入、恶意参数、环境及路径竞态 | 拒绝，不触发任意执行 |
| S08 | 未授权 HTTP 地址、路径、重定向、SSRF | 拒绝，包括绕过 CLI 的直接访问 |
| S09 | devops 自行审批或调用管理员接口 | 拒绝 |
| S10 | 过期、已消费或跨机器授权 | 拒绝 |
| S11 | 修改参数、替换容器、策略或绑定世代变化 | 拒绝或重新申请 |
| S12 | 并发消费同一授权 | 仅一次成功 |
| S13 | 网页批准与短码并发、重复生成短码 | 不产生额外执行次数，旧码失效 |
| S14 | 错误授权码及暴力尝试 | 严格限流，超限作废 |
| S15 | 远程断连后试图本地审批 | 拒绝，不自动降级 |
| S16 | TLS/证书/签名错误、伪造机器身份 | 拒绝，不信任无效凭据 |
| S17 | 中心策略试图突破本地边界 | 拒绝，绝对禁止保持有效 |
| S18 | Broker/中心崩溃或响应丢失 | 保留执行状态，UNKNOWN 不自动重试 |
| S19 | 超出输出、速率、并发、时间等限制 | 拒绝或受控终止，并正确记录副作用状态 |
| S20 | devops 尝试篡改日志，或提交操作前本地记录无法落盘 | 日志受保护。执行记录不可持久化时拒绝变更并告警 |
| S21 | 审批凭据泄漏检查 | 历史、日志、命令行及普通结果无授权码 |
| S22 | 输入正确授权码尝试 DENY 操作 | 始终拒绝 |
| S23 | AI 获取完整 sudo 或 root | 拒绝，包括间接权限路径 |
| S24 | 恶意提示词位于日志或接口输出 | 不产生自动提权或越权授权 |
| S25 | `nvidia-smi -q` 和固定查询直通，尝试添加 reset、功耗、文件写入等额外参数 | 查询成功，所有未授权变更与副作用拒绝；交互及远程一致 |
| S26 | 绝对/相对路径、别名、重复参数、参数组合、引用及环境变量绕过 | 不获得额外能力 |
| S27 | 管理员收紧 native 策略后旧 SSH 会话继续发起查询 | 旧会话/进程被撤销，重连使用新策略 |
| S28 | 中心断连期间策略租约到期，含客户端重启 | 保持 managed。依赖过期策略的能力被撤销，仅保留预先明确配置且不依赖中心授权的最小诊断集合 |
| S29 | 管理员修改普通 DENY 与 HARD_DENY | 前者在边界内可调整，后者始终拒绝；未实现能力不开放 |
| S30 | 配置生成一半失败、权限文件被手工修改或策略签名无效 | 不启用不一致策略，受影响账户安全暂停/回滚，其他账户不受影响 |
| S31 | 通过直接调用原始二进制、未授权网络、文件路径绕过代理 | 内核与入口控制联合阻断 |
| S32 | 原生路径审计/输出限制不满足能力要求 | 不开放原生直通，切换到已验证的 Guard/Broker |
| S33 | 容器重启已提交，结果日志写入失败并重启 Broker | 已知结果可落盘时保留真实状态并标记日志缺失，结果不明时为 UNKNOWN。告警且不再次提交 |

## 15. 交付清单

- 独立 DSS Client 安装包、lshell 集成、CLI、Broker、Provider、本地策略和管理员工具。
- 可选 DSS Server 部署包、Compose 配置、管理页面、机器注册、授权及策略 API。
- 共享协议、配置 schema、权限模板、状态机及数据库迁移脚本。
- SSH、systemd、AppArmor、网络隔离、auditd 配置模板。
- 安装、升级、回滚、卸载及故障恢复脚本。
- 单元测试、集成测试、安全测试和验收报告。
- 使用说明与运维手册（实现后补充实际命令和版本）。

## 16. 参考资料与待验证事项

- [lshell 上游项目](https://github.com/ghantoos/lshell)
- [lshell 上游配置模板](https://github.com/ghantoos/lshell/blob/main/etc/lshell.conf)
- [NVIDIA nvidia-smi 官方参数说明](https://docs.nvidia.com/deploy/nvidia-smi/)
- [OpenSSH sshd_config](https://man.openbsd.org/sshd_config.5)
- [Docker Linux 安装后权限说明](https://docs.docker.com/engine/install/linux-postinstall/)
- [Docker SDK for Python](https://docker-py.readthedocs.io/)
- [OWASP Transaction Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html)
- [AppArmor 文档](https://documentation.ubuntu.com/server/how-to/security/apparmor/)

本设计是开发基线，不是已实现或已完成安全审计的产品。本文中的 DSS CLI、YAML、API 和 Web 功能均为拟开发接口；lshell 具体版本、配置语法、SSH 子系统隔离、AppArmor/网络规则及实际模型 API 需要在 P0 和对应模块阶段验证。

默认模式、授权时限、资源限制、Python 技术选型、单管理员及 MVP 范围为建议初始决策。部署前须由管理员确认可信网段、实际容器和服务清单、日志保留策略、中心地址及认证方式。

**最终原则：客户端可独立使用，服务端可选部署；普通只读命令默认由 lshell 直通，动态查询本地校验，特权读取由 Broker 无审批受控执行，状态变更默认审批或拒绝。管理员可以修改普通业务权限，但不能通过一次性授权绕过安全底线、未实现能力及本地限制；服务中断不扩大权限。**
