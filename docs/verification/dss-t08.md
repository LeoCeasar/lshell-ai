# DSS V1.2 T08 管理 Web 验收

T08 已通过独立审核、中心 API 测试和打包制品的 HTTPS 浏览器验收。控制台静态资源随 Server wheel 安装。Nginx 对页面和 API 使用相同的私有 Unix Socket，并统一替换 TLS 身份投影头。

| 条款 | 验收证据 |
| --- | --- |
| §4.2、S09、E13 · 单管理员 | 用实际 TTY 完成验证器配置。Chrome 通过密码和动态码登录并退出，浏览器确认 Cookie 的 Secure、HttpOnly 和 SameSite 属性。API 夹具分别验证错误来源、缺少 CSRF、会话到期、TOTP 重放、尝试限流，以及机器证书和旧 Bearer 会话无法访问浏览器管理 API。批准、签发与权限扩张用当前未使用的 TOTP 单独确认。 [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) |
| F07、F09、S24、E22 · 审批和审核 | 通过真实 mTLS 夹具创建正常申请，再用 Chrome 直接批准、签发短码、拒绝及撤销。详情显示完整目标、申请 UID、限次及有效期，实际来源或原因缺失时有相应提示。短码仅在签发响应和当前对话框显示，关闭后无残留。模拟迟到响应时另一条申请仍保留自己的内容。审核中的合成标记按文本呈现，详情与审核均不返回短码，执行结果只接收固定摘要 |
| F17、S29、E06、E19、E26 · 策略管理 | 通过浏览器编辑单机权限，建立分组并加入目标，预览、发布、恢复默认和回滚。控制台盘点 80 项能力，未开放和产品硬拒绝项禁用，中心同时拒绝不支持的候选。两机事务用例覆盖成员在预览后变化、同一组批量更新、单机覆盖、放宽需二次认证及旧接口写入受分组管理主机被拒。第二台签名发布返回失败时，第一台的新版本和组版本均回滚 |
| F06、F10、F12、F17、E05 · 策略状态 | 发布后显示待生效，收到对应绑定回执后显示已应用。后续应用失败保留最后确认版本并显示失败。测试覆盖心跳超过 60 秒、租约恰好到期和目标仍显示最后确认版本。T07 的真实 TLS 回归继续覆盖机器绑定、轮换、旧证书和吊销 |
| R16 · 安装及迁移 | wheel 含 Web 资源及 002、003 两个 SQLite 迁移。用 T07 旧库复验管理员和最后确认版本可保留。实际 Nginx 与中心容器通过 TLS 运行，中心使用隔离网络与私有 Unix Socket，未挂载目标 Docker Socket |

独立审核发现旧确认可重复签发、旧策略 API 可绕开分组、迟到短码可串对话、授权有效期缺失等问题。修订后确认同时绑定请求摘要、状态和签发序号。策略 API 拒绝直接更新当前属于分组的主机。页面按会话及对话框代际丢弃迟到响应，并按原会话处理过期响应。

## 启用与复现

现有管理员在可信终端运行 `dss-server setup-totp 用户名`，使用验证器添加终端提供的设置密钥并输入当期动态码。首次部署先运行 `dss-server create-admin 用户名`。启用 Web 时为 `dss-server serve` 提供 `--web-origin https://dss.internal:8443` 或等值的 `DSS_WEB_ORIGIN`，取值与浏览器入口的 HTTPS 源一致。T07 的本地控制台仍可签发短时维护 Bearer 会话，浏览器操作使用独立的 Cookie 会话。

```bash
PYTHONPATH=shared/src:client/src:server/src python -m pytest -q -rs shared/tests client/tests server/tests tests/integration
docker build -f server/deploy/Dockerfile -t lshell-dss-t08-server:local .
python server/tests/run_web_ingress.py --chrome /path/to/chrome
python -m build --wheel --no-isolation --outdir /tmp/dss-wheels server
```

合并套件 **129 项通过、1 项跳过**，跳过项要求 Linux `SO_PEERCRED`。中心套件包含 27 项测试。浏览器验收使用 Chrome 158、Playwright 1.65、Docker Desktop Linux arm64、Nginx 和测试 CA，使用浏览器兼容的 ECDSA 站点证书。机器凭据仍使用 Ed25519。测试浏览器设置了隔离证书例外，另由 Python 以测试 CA 验证站点 TLS 和 mTLS 握手。候选中心镜像 ID 为 `sha256:8e3dd0cc7decab61b20c77735cb68d5d357568743d57b6a3458797476621debd`。

## T09 交接

当前实现允许每个绑定归属一个分组，单机规则覆盖分组默认。机器恢复产品默认或按单机版本回滚时，预览会列出退出原分组的变化。中心保存发布结果、最后确认版本和失败状态。客户端的私有限制与实际生效权限由 T09 在两台 Linux Client 上验证。T09 还需验证创建申请时的可验证来源、中心直接批准和人工兑码后立即派发、在线消费、断连及租约到期与显式解绑。
