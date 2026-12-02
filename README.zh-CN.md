# 面向 AI 智能体的受限 Shell

[English](README.md)

控制 AI 智能体可以通过 SSH 执行的命令。Client 按生效策略检查每条命令。
Server 提供集中策略管理、审批和审计记录。Client 也可以独立运行。

## 安装 Client

使用默认 OpenSSH systemd 服务的 Ubuntu 24.04。保留一条独立的管理员 SSH 会话。
将 `devops` 仅用于受控访问。该账号不得拥有 sudo 权限或直接访问 Docker 套接字。

在本仓库的受保护源码目录中，以 root 执行以下命令。

```sh
apt-get update
apt-get install apparmor auditd at cron dbus-user-session libpam-systemd \
  libseccomp2 nftables openssh-server polkitd python3-pip python3-venv sudo

build_dir=$(mktemp -d /root/dss-build.XXXXXXXX)
python3 -m venv "$build_dir/venv"
"$build_dir/venv/bin/python" -m pip wheel --wheel-dir "$build_dir/wheels" . ./shared ./client
(cd "$build_dir/wheels" && sha256sum *.whl > SHA256SUMS)
```

将 `192.0.2.10` 替换为 Client 宿主机实际看到的 SSH 来源地址。
将 `operator` 替换为独立管理员账号。保留用于激活测试的回环地址。

```sh
client/deploy/install-client.sh --prepare --wheelhouse "$build_dir/wheels" \
  --source 192.0.2.10/32 --source 127.0.0.1/32 --ssh-control-user operator
```

将 AI 智能体和 `devops` 测试连接的公钥添加到 `/home/devops/.ssh/authorized_keys`。
将 `.ssh` 目录和该文件的属主设为 `devops`，权限分别设为 `0700` 和 `0600`。
将测试私钥分别放入 `/root/dss-probes/devops` 和 `/root/dss-probes/operator`。
将两份文件的权限设为 `0600`。为 `operator` 测试连接使用已获准的密钥。
将已核验的 SSH 主机公钥写入 `/root/dss-probes/known_hosts`，使用主机别名 `dss-client-activation`。

激活 Client。

```sh
systemctl start auditd.service
/opt/dss/bin/dss-apparmor --install
/opt/dss/bin/dss-kernel-audit --install
systemctl start dss-network.service
/opt/dss/share/dss/deploy/activate-client.sh \
  --probe-host 127.0.0.1 --probe-source 127.0.0.1 --denied-source 127.0.0.2 \
  --known-hosts /root/dss-probes/known_hosts --devops-key /root/dss-probes/devops \
  --control-user operator --control-key /root/dss-probes/operator
```

从获准的 SSH 来源查询 Client 状态。初始操作策略为空。

```sh
ssh devops@client.example.com '/opt/dss/bin/dssctl status'
```

## 安装 Server

准备 Docker Compose 和 Python 3。在受保护的源码目录中执行以下命令。

```sh
docker build -f server/deploy/Dockerfile -t dss-center:local .
docker pull nginx:stable-alpine
cp server/deploy/center.env.example center.env
cp server/deploy/management.sources.example management.sources
```

将 `center.env` 中的 `DSS_CENTER_IMAGE` 设为 `dss-center:local`。
将 `DSS_WEB_ORIGIN` 设为对外的 HTTPS 地址。将 `DSS_BIND_ADDRESS` 设为 Client 可连接的 Server 地址。
将 `DSS_MANAGEMENT_SOURCES` 设为 `management.sources` 的绝对路径。
在该文件中填写获准的管理网段。每行一个网段，格式为 `192.0.2.0/24 1;`。

预置 `center.env` 中指定的两个 Docker 外部卷。使用与 HTTPS 主机名匹配的 TLS 证书。

| 卷配置 | 所需文件 |
| --- | --- |
| `DSS_CENTER_PKI_VOLUME` | `client-ca.pem`、`client-ca.key`、`policy-signing.key`、`enrollment.key`、`short-code.key` |
| `DSS_INGRESS_PKI_VOLUME` | `server.pem`、`server.key`、`client-ca.pem` |

客户端 CA 和策略签名各自使用独立的 Ed25519 密钥。登记和短码各自使用独立的 32 字节随机密钥。
将中心卷的属主设为 UID `101`，权限设为 `0700`。将中心密钥文件的权限设为 `0600`。
卷配置要求见[运维手册](docs/runbooks/dss-operations.md#中心部署准备)。

```sh
server/deploy/install-server.sh --project dss-center --env-file center.env
docker compose -p dss-center --env-file center.env -f server/deploy/compose.yaml \
  exec center dss-server create-admin operator
docker compose -p dss-center --env-file center.env -f server/deploy/compose.yaml \
  exec center dss-server setup-totp operator
```

打开 `DSS_WEB_ORIGIN` 中的地址。使用管理员账号和身份验证器中的动态码登录。

## 将 Client 接入 Server

在 Server 上生成登记令牌。

```sh
docker compose -p dss-center --env-file center.env -f server/deploy/compose.yaml \
  exec center dss-server enroll client-01
```

在 Client 上，将受信任的 TLS CA 证书、客户端 CA 证书和策略签名公钥放入 `/root/dss-trust`。
在登记命令中使用 `DSS_WEB_ORIGIN` 中的地址。以 root 执行命令。按提示输入令牌。

```sh
/opt/dss/bin/dss-admin server register --url https://dss.example.com:8443 \
  --machine-id client-01 --tls-ca /root/dss-trust/tls-ca.pem \
  --machine-ca /root/dss-trust/client-ca.pem \
  --signing-key /root/dss-trust/policy-signing.pub.pem
```

使用 Server 控制台管理策略和审批请求。

基于 [lshell](https://github.com/ghantoos/lshell)。参见[许可证](COPYING)。
