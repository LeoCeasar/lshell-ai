# DevOps Secure Shell（DSS）开发设计方案

| 文档属性 | 内容 |
| --- | --- |
| 版本 | V1.1（整合版） |
| 日期 | 2026-11-30 |
| 状态 | 开发设计基线，待实现及验证 |
| 目标环境 | Ubuntu/Linux、GPU 服务器、Docker Compose |
| 基础组件 | lshell、OpenSSH |
| 组件划分 | DSS Client（必装）、DSS Server（可选） |

> 本文完整整合并替代 V1.0 与 V1.1 的阶段性方案。开发、部署与验收均以本文为准，不再单独维护 V1.0。

## 1. 项目背景与目标

DSS 是面向 AI Agent 的安全运维 Shell 与动态授权系统。AI 使用独立的 Linux 账户登录服务器，通过受控 Shell 查询系统、GPU、RDMA、Docker 和模型服务，并在管理员授权后执行有限的生产变更。

项目不向 AI 授予完整 root、sudo 或 Docker Socket 权限，不要求改造现有 Docker Compose 部署，也不影响现有管理员及 aiops 账户。

核心目标：

- 使用 lshell 接管 `devops` 的默认登录 Shell，支持交互式及非交互式 SSH。
- 在目标服务器本地实施命令、参数、资源、文件及接口级权限控制。
- 支持客户端独立运行，不依赖中心服务。
- 支持本地管理员授权，以及可选的中心 Web 授权和一次性密码。
- 实现具体操作的一次性授权、超时失效、防重放、审计及撤销。
- 支持多台服务器统一策略管理、授权及日志汇聚。

### 1.1 设计原则

1. 默认拒绝、最小权限、服务端强制执行，不依赖 AI 遵守提示词。
2. 登录身份与操作授权分离；人工授权不等于提权登录。
3. 复用 lshell，不修改其核心源码；业务级权限由独立 Broker 强制实施。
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
        LS --> BASIC[预先验证的普通权限命令]
        CLI --> B[本地 Broker]
        B --> P[本地安全边界与有效策略]
        B --> A[Authorization Provider]
        A --> LOCAL[本地管理员授权]
        B --> HANDLERS[Docker / System / GPU / RDMA / HTTP Handlers]
        HANDLERS --> RES[目标系统和服务]
        B --> AUDIT[受保护的本地审计]
    end
    subgraph SERVER[DSS Server - 独立管理服务器，可选]
        WEB[管理员 Web 页面] --> AUTH[授权及策略服务]
        AUTH --> DB[(SQLite)]
        AUTH --> SA[集中审计]
    end
    A -. HTTPS / mTLS .-> AUTH
    P -. 签名策略分发 .- AUTH
    AUDIT -. 日志上报 .-> SA
```

### 2.1 DSS Client（必装）

客户端安装在每台目标 Linux 服务器上，是完整的本地安全执行组件，而非仅用于访问远程 API 的 HTTP 客户端。

| 模块 | 职责 |
| --- | --- |
| OpenSSH + lshell | 身份认证、来源限制、交互式 Shell、基础命令限制 |
| `dssctl` | 用户命令入口、请求提交、授权码输入、状态及结果查询 |
| Policy Engine | 本地安全边界、运行策略、参数和资源校验 |
| Broker / Handlers | 本地受控执行 Docker、系统日志、GPU、RDMA、HTTP 操作 |
| Authorization Provider | 禁用授权、本地授权或远程授权 |
| `dss-admin` | 本地管理员配置、审批、服务端注册及紧急控制 |
| Audit | 本地权威审计、可选集中上报 |
| OS Security | Linux DAC、AppArmor、网络限制、资源隔离、auditd |

客户端不需要安装 DSS Server 的 Web 应用、数据库服务或管理界面即可运行。

### 2.2 DSS Server（可选）

| 模块 | 职责 |
| --- | --- |
| Web 管理端 | 服务器管理、权限策略、审批页面、审计查询 |
| Client Registry | 机器注册、身份认证、心跳及状态 |
| Policy Service | 策略版本、签名分发、回滚 |
| Authorization Service | 操作申请、网页批准、一次性密码、消费、撤销 |
| Audit Service | 集中审计、查询及告警 |
| Database | 管理员、机器、策略、申请、授权和执行记录 |

服务端不代理 SSH 流量、不保存目标服务器的 root 密码或 SSH 私钥、不直接执行 Docker 或 Linux 命令。目标服务器主动连接服务端；服务端只能授权预定义操作。

## 3. 客户端运行模式（核心边界）

运行模式必须由受保护的本地配置显式决定，而非通过连接状态自动推断。

| 模式或状态 | 授权来源 | 普通受控查询 | 审批类操作 | 审计 |
| --- | --- | --- | --- | --- |
| Standalone / disabled（默认） | 无 | 本地策略允许时执行 | 拒绝 | 本地 |
| Standalone / local | 独立本地管理员 | 本地策略允许时执行 | 本地审批后执行 | 本地 |
| Managed / online | DSS Server | 本地有效策略允许时执行 | 远程审批并在线消费 | 本地 + 中心 |
| Managed / offline | 远程授权不可用 | 仅有效离线策略明确允许的操作 | 拒绝，不自动切换本地授权 | 本地缓存，恢复后补传 |

### 3.1 未配置服务端

默认安装使用 `standalone` + `disabled`。SSH、lshell、本地权限、GPU 查询、受控系统日志、Docker 查询及接口健康检查均不需要服务端。

- `ALLOW`：在本地安全边界内直接执行。
- `RESTRICT`：符合本地参数、资源及运行限制时执行。
- `APPROVAL`：未启用本地授权时直接拒绝，返回 `AUTHORIZATION_UNAVAILABLE`。
- `DENY`：直接拒绝，不能使用授权码绕过。

管理员可以显式启用 `local` Provider。此时由另一独立管理员账户通过 `dss-admin` 审批或生成一次性密码，本地事务数据库管理授权记录。独立模式不内置 Web 审批页面，不开放远程管理端口。

### 3.2 已配置服务端

客户端注册成功、完成双向身份验证并取得有效策略后进入 `managed` 模式。普通命令在本地完成判断和执行，不对每条命令发起远程审核。

只有需要审批、同步策略、心跳或日志上报时访问服务端。审批仅使用 RemoteProvider；本地审批入口在该模式下不得签发可执行授权。

### 3.3 服务端异常与离线策略

已配置服务端但断连、TLS 校验失败或授权接口不可用时，进入 Managed Offline 状态，而非 Standalone 模式。

- 所有审批类操作必须停止发起执行，未消费的远程授权不能离线使用。
- 普通操作必须同时满足本地安全边界、有效缓存策略及明确的离线操作白名单。
- 缓存策略过期、签名无效、版本回退或缺失时，拒绝依赖该策略的操作；仅允许本地预定义且不受中心授权的最小诊断集合。
- 中心撤销无法在网络中断期间实时送达。离线策略应设置最大有效期；对于必须即时撤销的操作，要求在线验证。
- 断连期间审计日志写入有容量上限的受保护本地队列；恢复后按事件 ID 补传和去重。
- 本地审计持久化失败、磁盘写满等情况必须告警，审批类及变更操作应拒绝执行。

模式切换只能由本地管理员显式执行。解绑、切换 Provider 或更换服务器时，应暂停审批操作、撤销本地待执行申请及未消费授权，并拒绝旧模式、旧绑定或旧策略世代的授权；默认回到 `standalone/disabled`，不得自动启用本地授权或扩大权限。中心不可达时仍需完成本地失效处理，并待恢复后同步解绑状态。

## 4. 用户身份、SSH 与 lshell

### 4.1 用户角色

| 身份 | 权限 |
| --- | --- |
| 本地 Linux 管理员 | 安装、维护本地安全边界、显式切换模式、独立模式审批 |
| 中心管理员 | 管理中心运行策略及远程审批，不可突破客户端安全边界 |
| `devops` | AI 运维账户，执行允许的操作、申请授权、查询自己的结果 |
| `aiops`（可选，已有账户） | 原有只读巡检权限，不受 DSS 安装变更影响 |
| 机器身份 | 客户端注册、策略获取、授权消费、日志上报，不具备人工审批权限 |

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

第一版只开放固定、经验证的普通权限查询，以及受保护的 `dssctl` 入口。不依靠命令前缀匹配、PATH 替换、`.bashrc` 或 `.profile` 构建安全边界。原生命令别名/代理兼容放到后续阶段；无论如何调用，Broker 必须独立验证请求。

具体 lshell 配置语法和功能随版本变化，P0 阶段必须锁定版本并用真实 SSH 测试验证 `allowed`、`overssh`、路径规则、超时及审计等实际行为。禁止用户修改执行程序、配置、依赖及加载路径；禁止可绕过入口的 SFTP/SCP、其他登录方式和子系统。尤其需要验证 `internal-sftp` 不经登录 Shell 的情况，必要时调整 SSH 子系统接入方式或使用兼容的受控入口。未通过验证不得上线。

### 4.4 Linux 权限隔离

- devops 不得拥有完整 sudo、Docker Socket 访问权，或属于 docker、disk、lxd 等高权限组。
- 检查所有 sudoers 授权、ACL、组关系、PAM 登录入口、现有会话及进程；移除旧权限后终止旧会话。
- 配合文件权限与 AppArmor 限制解释器、任意程序执行、敏感目录、可写程序和动态加载路径。
- 通过实际网络隔离或针对用户/进程的访问控制，阻断绕过 HTTP Broker 的未授权网络请求。
- 通过 cgroups/systemd 实施 CPU、内存、进程、并发、执行超时限制；避免在依赖 sudo 的同一进程上错误使用 `NoNewPrivileges`，优先采用独立服务。
- 机器身份凭据、本地安全策略、审批数据库和权威审计均不得由 devops 读取或修改（公开验证公钥除外，但也不得修改）。

## 5. 权限策略设计

### 5.1 权限分类

| 状态 | 含义 |
| --- | --- |
| ALLOW | 本地校验通过即可执行 |
| RESTRICT | 必须满足指定参数、资源、速率及运行限制 |
| APPROVAL | 满足全部边界和限制，并获得一次性授权才可执行 |
| DENY | 禁止，不允许普通审批解除 |

默认拒绝所有未知操作。审批状态不是权限提升机制；不能解除本地禁止、资源限制或参数约束。

### 5.2 策略优先级

1. **本地安全边界**：本地管理员维护；定义允许注册的操作、资源上限、不可审批操作和强制限制。未明确列入允许能力集合的操作不得由中心开放。
2. **有效运行策略**：独立模式使用本地策略；集中模式使用通过签名、版本及有效期校验的中心策略。所有限制与本地边界取交集，拒绝优先，审批要求不得被弱化。
3. **运行状态约束**：Managed Offline 额外应用离线白名单、有效期及禁止变更规则。
4. **临时授权**：仅满足某一次 APPROVAL 操作的授权条件，不得改变以上规则。

本地安全策略、运行策略和命令解析均由 Broker 独立校验。不同 Handler 不得自行实现不一致的放行逻辑。策略变更采用原子切换，校验失败保留最后有效策略；回滚也须通过显式授权与版本管理，防止未经许可的旧策略重放。

### 5.3 配置文件建议

下列 YAML 为 DSS 拟实现的配置规范，不是 lshell 原生配置。操作名、字段与校验逻辑须在开发时固定并测试。

`/etc/dss/client.yaml`：

```yaml
version: 1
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
  managed_offline_policy_max_age_seconds: 3600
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
  buffer_on_disconnect: true
runtime:
  max_concurrent_sessions: 3
  max_concurrent_operations: 3
  command_timeout_seconds: 30
  max_output_bytes: 2097152
```

`/etc/dss/security.yaml`：

```yaml
version: 1
default_action: deny
allowed_capabilities:
  - system.status
  - system.dmesg
  - system.journalctl
  - gpu.status
  - gpu.topology
  - rdma.status
  - docker.ps
  - docker.stats
  - docker.logs
  - docker.inspect
  - docker.restart
  - api.health
  - api.inference
absolute_deny:
  - shell.root
  - shell.arbitrary
  - docker.run_arbitrary
  - docker.prune
  - system.user_modify
  - system.ssh_modify
  - system.sudoers_modify
  - system.reboot
  - system.shutdown
  - gpu.reset
  - dss.security_modify
constraints:
  docker:
    allowed_containers: [sglang]
    max_log_lines: 2000
    restart_cooldown_seconds: 1800
    restart_requires_approval: true
  api:
    allow_external_requests: false
    max_output_tokens: 2048
```

`/etc/dss/policy.yaml`：

```yaml
version: 1
default_action: deny
permissions:
  system.status: allow
  system.dmesg: restrict
  system.journalctl: restrict
  gpu.status: allow
  gpu.topology: allow
  rdma.status: allow
  docker.ps: restrict
  docker.stats: restrict
  docker.logs: restrict
  docker.inspect: restrict
  docker.restart: approval
  api.health: restrict
  api.inference: restrict
offline:
  allow:
    - system.status
    - gpu.status
    - gpu.topology
    - system.dmesg
    - docker.ps
    - docker.logs
    - api.health
```

`restrict` 是配置中的 RESTRICT 状态名称。资源清单、具体服务名和地址为示例，须由管理员按实际部署填写。未配置具体资源的受控操作应拒绝，不允许将空清单解释为全部允许。

## 6. 运维功能与默认权限

以下为规划能力矩阵。未完成 Handler 或安全验证的操作保持 DENY，不因列入规划而开放。

| 模块 | 操作 | 默认决策 | 限制 / MVP |
| --- | --- | --- | --- |
| 系统 | CPU、内存、磁盘、负载 | ALLOW | MVP；固定参数及输出限制 |
| 系统 | 进程与服务状态 | RESTRICT | 脱敏、服务白名单 |
| 系统 | dmesg、journalctl | RESTRICT | MVP；只读、指定范围及行数，禁止清空 |
| 系统 | 指定服务重启 | APPROVAL | 后续；固定服务及参数 |
| 系统 | reboot、shutdown、sysctl 修改、用户/SSH/sudoers 修改 | DENY | 不开放 |
| GPU | nvidia-smi、拓扑、NVLink、ECC/Xid、PCIe | ALLOW/RESTRICT | 查询为主；禁止通用任意参数 |
| GPU | GPU Reset、功耗/频率修改 | DENY | 不开放 |
| RDMA | ibstat、ibv_devinfo、rdma link 等状态 | RESTRICT | 固定只读操作 |
| RDMA/GPU | NCCL、IB 带宽测试 | APPROVAL | 后续；测试目标、设备、时长及规模限制 |
| Docker | ps、stats、logs、inspect | RESTRICT | MVP；容器白名单、非流式默认、字段及输出限制 |
| Docker | 指定容器 restart | APPROVAL | MVP；完整容器 ID、冷却时间、单次执行 |
| Docker | start、stop、pull、compose up/down | APPROVAL | 后续；受信镜像及固定部署项目 |
| Docker | 受限 exec | APPROVAL | 后续；固定诊断命令，禁止任意 Shell |
| Docker | 任意 run、任意 exec、rm、rmi、prune、volume rm | DENY | 默认禁止 |
| API | health、metrics、server_info、loads、models | RESTRICT | MVP 优先 health；方法及路径白名单、响应脱敏 |
| API | 普通推理测试 | RESTRICT | 输入/输出 Token、RPM、并发、超时 |
| API | 压测、清理 KV Cache、权重更新 | APPROVAL | 后续；固定接口、影响及资源限制 |
| API | 任意外部 HTTP、未授权管理接口 | DENY | 不开放 |
| 文件 | AI 专用工作目录 | RESTRICT | 受限读写、大小限制 |
| 文件 | 模型或部署配置 | RESTRICT | 仅指定路径，必要时脱敏 |
| 文件 | 受控部署参数变更 | APPROVAL | 后续；结构化参数校验及回滚 |
| 文件 | SSH 私钥、密码、权限配置、其他用户私有目录 | DENY | 底层权限强制实施 |

### 6.1 Docker Handler

使用 Docker SDK 连接固定本地 Docker Socket。devops 不直接接触 Socket，Docker Broker 视为 root 等价的高敏感服务，须缩小接口和依赖范围。

- 容器列表、状态、日志仅返回允许对象；inspect 返回字段白名单，不能仅依赖删除 `Config.Env` 一个字段。
- 对 restart 等变更绑定完整容器 ID、操作参数和策略版本；资源被替换则重新审批。
- 受控 Compose 变更不得读取 AI 可任意编辑的 Compose 文件并以 root 运行；须使用管理员管理的固定模板及允许的结构化参数，校验挂载、权限、镜像等安全约束。
- 对并发、冷却时间、超时和实际任务状态执行服务端限制。

### 6.2 System/GPU/RDMA Handler

优先使用固定绝对路径、固定或严格校验的 argv、受保护的环境及工作目录执行，不使用 `eval`、`shell=True` 或用户提供的任意命令字符串。避免分页器、可执行子命令及会修改状态的参数。

`dmesg`、`journalctl` 由受控特权查询模块执行，不全局关闭 `kernel.dmesg_restrict`，不将 devops 加入可读取全部日志的高权限组。明确真实内核环形缓冲区与 journal 内核日志的区别，按具体操作提供所需数据。

### 6.3 HTTP Handler

HTTP 模块使用受控 HTTP Client，运行于非 root 服务身份。服务地址、端口、HTTP 方法和规范化路径采用白名单；请求结构、模型、输入/输出 Token、并发、速率和大小限制由 Handler 执行。

禁止任意重定向、Unix Socket、外部代理及未经授权的目标；控制 DNS 解析和实际连接地址，防止 SSRF、路径混淆及 DNS 重绑定。对于推理请求，应基于对应模型 tokenizer 或保守限制核验输入长度，不能只验证 `max_tokens`。

接口示例（须结合实际 SGLang、NewAPI 等版本验证）：`GET /health`、`GET /metrics`、`GET /server_info`、`GET /v1/loads`、`GET /v1/models`、`POST /v1/chat/completions`。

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
dssctl approval redeem REQUEST_ID
```

所有命令均为待开发接口。`redeem` 在可信交互式终端中隐藏回显读取授权码，不接受明文命令行参数。非交互式 SSH 返回结构化状态，不等待输入授权码。

第一版仅承诺已验证的基础 Shell 交互和命令，不承诺完整 Bash 语法、任意脚本、SFTP、`bash -lc` 或所有 AI 工具兼容性。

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
7. 保存执行状态及权威审计；需要时向中心报告。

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

**中心网页直接授权**：AI 发起操作申请，管理员在 Web 页面查看实际命令、资源和影响，点击批准；Broker 通过机器认证在线取得并消费授权，再执行原操作。Token 不暴露给 AI。

**一次性密码授权**：独立模式由本地管理员 CLI 生成；集中模式由管理员在 Web 页面生成。管理员在可信终端输入与具体请求绑定的短授权码，隐藏回显。Broker 验证并兑换对应授权，随后在线（远程模式）或本地原子消费执行。

两种授权方式共享同一申请及一次性消费状态；生成密码、验证密码或点击网页批准不能分别产生额外的执行机会。一次性密码不是 Linux 登录密码、sudo 密码或可执行任意操作的通用管理员凭据。

非交互式 SSH 创建申请后应立即返回请求编号、状态及审批位置，避免无限等待。审批任务与执行记录由 Broker 管理，SSH 会话退出不触发重复执行。MVP 默认批准后由 Broker 执行已批准的固定任务；申请人可随后查询状态及结果。管理员可在实际消费前撤销，消费或执行后不能保证中断已发出的操作。

### 8.2 本地授权操作示例

```bash
# 本地管理员（独立账号）
sudo dss-admin approval list
sudo dss-admin approval show REQUEST_ID
sudo dss-admin approval approve REQUEST_ID
sudo dss-admin approval generate-code REQUEST_ID
sudo dss-admin approval reject REQUEST_ID
```

上述命令仅为拟开发接口。集中模式禁用本地审批签发能力，避免绕过中心授权。devops 仅能申请操作、查询属于自己且符合身份绑定的结果，不能生成或批准自己的授权。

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
    APPROVED --> CONSUMED: 原子消费成功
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

- 网页批准与短码兑换竞争同一请求，使用事务保证最多一个有效授权；重新生成短码必须作废旧码。
- `consume` 必须原子检查当前状态、身份、参数、有效期、策略与剩余次数，并将授权标记为已消费。
- Broker 使用持久化执行记录和操作锁，防止重连、并发、崩溃恢复或重复响应导致二次执行。
- 授权消费与 Docker 等外部系统副作用无法形成统一数据库事务；系统目标为**最多一次自动提交**，而非声称所有外部操作都能保证 exactly-once 成功。消费后崩溃或响应不明时标记 UNKNOWN，人工或受控只读检查资源状态，不自动重试高风险操作。
- 审批前后的资源校验、策略校验、冷却时间及资源锁均需实施。批准不代表一定成功执行。

## 9. DSS Server 功能设计

### 9.1 管理页面

第一版只需单管理员登录、服务器列表、待审批列表、审批详情及审计查询。待审批页面展示由 Broker 规范化后的真实操作，而不是只展示 AI 的文字说明。

审批详情包含服务器、申请者 UID、可验证来源信息、实际操作及参数、目标资源、原因、风险影响、有效期及允许次数。

提供三个主要按钮：**直接授权执行 / 生成一次性密码 / 拒绝操作**。同时支持查看已消费、执行成功、失败、未知及过期状态，消费前撤销授权。

权限管理页面配置服务器运行策略、资源及 API 白名单、限制值、版本发布和回滚；不得修改目标服务器的本地绝对安全策略。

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
| `POST /api/v1/requests/{id}/redeem` | 对应 Client | 验证短码 |
| `POST /api/v1/requests/{id}/consume` | 对应 Client | 原子验证并消费授权 |
| `POST /api/v1/requests/{id}/revoke` | 管理员 | 撤销未消费授权 |
| `POST /api/v1/requests/{id}/result` | 对应 Client | 上报执行结果 |
| `POST /api/v1/audit/batch` | Client | 日志批量上报 |
| `GET /api/v1/audit` | 管理员 | 审计查询 |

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
| execution_records | 本地及上报的执行记录、结果、未知状态 |
| audit_logs | 不可由 devops 修改的审计事件 |

批准/兑换/消费、并发锁、事件去重、过期判断与状态切换须具备事务及重启恢复测试。

## 10. 审计、资源限制与安全基线

### 10.1 审计

至少记录事件 ID、时间、机器 ID、真实 UID、可验证的会话来源、规范化操作、脱敏参数、资源 ID、策略版本、决策、审批编号、审批者、执行耗时、退出状态、错误及有限结果摘要。

- OpenSSH / lshell：登录、入口命令及拒绝事件；普通用户可修改的日志不能作为唯一权威来源。
- Broker：业务权限、实际操作、审批与执行结果；持久化在受保护的目录。
- auditd：补充实际系统行为及关键文件访问审计，不代替权限控制。
- Loki/Grafana：可选集中采集及展示；断连不丢失关键记录，需定义容量及告警策略。
- 不无条件记录完整模型请求、响应、Docker 日志、API Key 或任何授权凭据。日志脱敏及访问权限必须验证。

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
│   ├── policy/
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
    └── DSS_开发设计方案_V1.1.md
```

## 12. 部署与运维

### 12.1 客户端安装

建议命令（待实现）：

```bash
sudo bash install-client.sh --user devops
```

安装器需具备幂等性、预检查、变更预览、备份及失败回滚：检查操作系统、账户和已有权限；备份 SSH 配置及原 Shell；安装固定 lshell、CLI、Broker、本地策略和服务单元；配置安全隔离；验证普通命令、拒绝规则、系统服务及 SSH；最后切换 devops Shell。

默认进入 standalone/disabled，服务器地址未配置。本地授权组件可以随客户端安装但默认禁用。管理员保留原 SSH 连接并使用第二连接验证，安装失败恢复原配置或安全禁用 devops；不得影响原有 aiops、root 及其他用户。

建议本地文件布局：

```text
/etc/dss/                     # root 管理配置及本地安全边界
/opt/dss/                     # root 管理程序及独立依赖
/run/dss/                     # Unix Socket
/var/lib/dss/                 # 受保护状态、授权及执行数据库
/var/log/dss/                 # 受保护审计日志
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
| P0 | 锁定 lshell 版本，验证 SSH、命令限制、子系统及日志行为 | 可行性与安全兼容性报告 |
| P1 | Client 独立模式、CLI、Broker、策略、安全隔离、基础查询 | 不部署 Server 也能安全使用 |
| P2 | LocalProvider、独立管理员 CLI、单次授权及状态机 | 本地审批和短码闭环 |
| P3 | Server、注册、管理员 Web、授权与策略服务 | 网页批准、短码生成和策略版本 |
| P4 | RemoteProvider、mTLS、离线策略、日志补传 | 集中管理及异常处理闭环 |
| P5 | 安全加固、并发与崩溃恢复测试、安装/升级/回滚 | 生产上线验收报告 |
| 后续 | 原生命令兼容、Compose 变更、受限 exec、压测、自动恢复 | 独立功能验收后逐项开放 |

### 13.1 MVP 必须交付

- lshell 登录接管、交互式 SSH、非交互式受控命令。
- 无服务端时安全运行，默认审批拒绝；可选本地管理员授权。
- CPU/内存/磁盘、GPU、dmesg 或 journal 内核日志、Docker 状态/日志/有限 inspect、API health。
- 指定容器 restart 的申请、网页批准、本地和远程短码授权、原子消费、单次执行、状态查询及审计。
- 中心客户端注册、策略分发、远程审批及离线拒绝机制。
- 权限隔离、审计、安装/升级/回滚及安全测试。

MVP 不开放任意 Docker exec、任意 Compose 配置执行、完整 Bash 兼容、复杂 RBAC、多级审批或离线远程授权。后续能力不得通过配置提前绕过未完成的 Handler 校验。

## 14. 测试及上线验收

### 14.1 功能与模式测试

| ID | 场景 | 预期结果 |
| --- | --- | --- |
| F01 | 安装 Client，不部署 Server | 安全独立运行，APPROVAL 拒绝 |
| F02 | devops 登录与非交互式 SSH | 自动进入 lshell，允许的命令正常返回 |
| F03 | 其他管理员及 aiops 登录 | 原有行为不受影响 |
| F04 | 系统、GPU、Docker、API 查询 | 正确执行且限制生效 |
| F05 | 本地启用 LocalProvider | 独立管理员批准/短码成功执行一次 |
| F06 | Client 注册 Server | 机器身份验证，取得有效策略，切换 managed |
| F07 | 网页批准与远程短码 | 每种方式分别完成申请、授权、执行、审计闭环 |
| F08 | 非交互式审批请求 | 返回 request ID，可查询结果，不无限阻塞 |
| F09 | 拒绝、过期、撤销 | 不执行 |
| F10 | 中心服务断连 | 仅允许有效离线策略中的安全操作，审批拒绝 |
| F11 | 中心恢复 | 策略同步、日志补传、无重复执行 |
| F12 | 缓存策略过期/无效 | 依赖中心策略的操作拒绝 |
| F13 | 解绑或切换模式 | 旧授权失效，默认 standalone/disabled |
| F14 | 安装/升级失败、回滚 | 原有管理员访问不受影响，客户端安全恢复 |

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
| S20 | 删除/篡改权威日志或磁盘写满 | 无法由 devops 删除；审计异常时安全拒绝变更 |
| S21 | 审批凭据泄漏检查 | 历史、日志、命令行及普通结果无授权码 |
| S22 | 输入正确授权码尝试 DENY 操作 | 始终拒绝 |
| S23 | AI 获取完整 sudo 或 root | 拒绝，包括间接权限路径 |
| S24 | 恶意提示词位于日志或接口输出 | 不产生自动提权或越权授权 |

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
- [OpenSSH sshd_config](https://man.openbsd.org/sshd_config.5)
- [Docker Linux 安装后权限说明](https://docs.docker.com/engine/install/linux-postinstall/)
- [Docker SDK for Python](https://docker-py.readthedocs.io/)
- [OWASP Transaction Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html)
- [AppArmor 文档](https://documentation.ubuntu.com/server/how-to/security/apparmor/)

本设计是开发基线，不是已实现或已完成安全审计的产品。本文中的 DSS CLI、YAML、API 和 Web 功能均为拟开发接口；lshell 具体版本、配置语法、SSH 子系统隔离、AppArmor/网络规则及实际模型 API 需要在 P0 和对应模块阶段验证。

默认模式、授权时限、资源限制、Python 技术选型、单管理员及 MVP 范围为建议初始决策。部署前须由管理员确认可信网段、实际容器和服务清单、日志保留策略、中心地址及认证方式。

**最终原则：客户端可独立使用，服务端可选部署；普通操作受控执行，高风险操作一次性授权，禁止操作始终拒绝，服务中断不扩大权限。**
