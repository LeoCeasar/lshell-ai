# DSS V1.2 T07 中心 API、机器身份与数据库验收

中心 API、迁移和 TLS 入口通过独立审核及隔离环境验收。中心以独立 Python 包和容器运行。Nginx 验证 TLS 后经私有 Unix Socket 向 FastAPI 传递身份，普通请求不能提供该身份。运行中的中心容器未挂载目标 Docker Socket。 [Nginx TLS 模块文档](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)

| 条款 | 验收证据 |
| --- | --- |
| R15–R16、S09、E22 | 设计的 16 个 API 均有正确调用和错误角色用例。跨机器读取、消费和上报被拒。中心 SQLite 迁移包含七张核心表及绑定、凭据、幂等约束。重复事件按事件 ID 和内容去重，冲突批次完整回滚，迟到进度不覆盖终态。中心只接收固定执行摘要，审核可关联申请 UID、规范化参数、完整资源和策略世代 |
| R18、E12、S16 | 同一注册凭据并发只建立一个证书绑定。真实 HTTPS/mTLS 跑通注册、机器取策略、证书轮换和管理员吊销。中心进程被强制终止并重启后，吊销证书仍被拒绝。验证 TLS 入口拒绝未受信证书和未证明私钥身份的请求，管理员权限与机器权限分离 |
| R19、S12–S14 | 网页端将调用与当前测试相同的批准 API。直接批准与人工短码兑换竞争同一状态，两个消费请求只有一个成功。短码重签使旧码失效，用户、机器和全局限流会撤销受限申请 |
| R20、E05 | 旧注册凭据无法用于新绑定。注册时签发一次的退役凭据只能为原世代补传解绑。原证书过期或中心先吊销时，匹配原世代的补传仍可取得幂等回执，新绑定保持原状态 |
| R23、E19 | Ed25519 策略签名覆盖机器、绑定世代、版本、内容摘要及有效期。相同内容可续租，不改变策略版本。审批准入受最后确认已应用的租约约束。旧租约到期后，取新租约须经 Client 确认应用才恢复准入。管理发布校验预期版本和预期绑定世代，放宽确认绑定候选内容和对应世代 |

## Client 与 Web 的接口交接

- 注册使用 `Authorization: Enrollment …` 和 Ed25519 CSR。成功返回客户端证书、绑定世代、初始拒绝策略与 `retirement_token`。审批、策略和结果接口使用机器 mTLS。丢失注册响应需由中心管理员重新核对并签发对应新绑定的注册码。
- `heartbeat` 的 `kind` 为 `heartbeat`、`renew` 或 `unbind`。普通心跳在报告应用结果时同时提交 `applied_version`、`application_state`、`policy_digest`、`lease_expires_at`、`ack_sequence`。同一绑定的回执序号持久递增。重复的同内容回执可重试。批准通知的事件 ID 稳定，客户端收到后仍须在线核对并消费。
- 仍持有效证书时，通过 mTLS 补传解绑事件。证书过期或已吊销时，通过 HTTPS 使用 `Authorization: Retirement …`，并提交 `kind=unbind`、机器 ID、原绑定世代和事件 ID。兑码者 UID 由已认证的机器报告，中心在审核中明确标记其来源。本机独立管理员身份和最终用户 UID 查询边界由 T09 的 Broker 集成验收。
- 本轮中心管理员 API 通过独立控制台发行短时 Bearer 会话。T08 接入浏览器登录、TOTP 或等价二次认证、CSRF 和管理界面。签名策略内容摘要与租约有效期分离，Client 以可信 Ed25519 公钥验证签名并保留本地安全边界。T09 验证 Client 原子应用与离线处理。 [X.509 参考](https://cryptography.io/en/latest/x509/reference/)

## 复现

```bash
PYTHONPATH=shared/src:server/src python -m pytest -q server/tests
docker build -f server/deploy/Dockerfile -t lshell-dss-t07-server:local .
python server/tests/run_tls_ingress.py
python -m build --wheel --no-isolation --outdir /tmp/dss-wheels server
```

中心套件 **18 项通过**。合并 Client、Server 和共享回归共 **120 项通过、1 项跳过**。共享包和中心 wheel 均已构建。真实 TLS 测试使用无外网的临时容器、测试 CA 和独立卷，清理仅限本次测试标签的资源。

T07 完成代码级和隔离验收。P3 阶段整体签收还包含 T08 管理 Web，生产接入与目标主机证据继续按 T09–T11 验收。
