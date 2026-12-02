# Limited Shell for AI Agents

[简体中文](README.zh-CN.md)

Control which commands AI agents can run over SSH. The Client checks each command against the active policy.
The Server provides central policy management, approvals, and audit records. The Client can also run in standalone mode.

## Install the Client

Use Ubuntu 24.04 with the default OpenSSH systemd service. Keep a separate administrator SSH session open.
Use `devops` only for controlled access. Give this account no sudo rights or direct access to the Docker socket.

Run these commands as root from a protected checkout of this repository.

```sh
apt-get update
apt-get install apparmor auditd at cron dbus-user-session libpam-systemd \
  libseccomp2 nftables openssh-server polkitd python3-pip python3-venv sudo

build_dir=$(mktemp -d /root/dss-build.XXXXXXXX)
python3 -m venv "$build_dir/venv"
"$build_dir/venv/bin/python" -m pip wheel --wheel-dir "$build_dir/wheels" . ./shared ./client
(cd "$build_dir/wheels" && sha256sum *.whl > SHA256SUMS)
```

Replace `192.0.2.10` with the SSH source address that the Client host sees.
Replace `operator` with the name of your separate administrator account.
Keep the loopback entry for the activation test.

```sh
client/deploy/install-client.sh --prepare --wheelhouse "$build_dir/wheels" \
  --source 192.0.2.10/32 --source 127.0.0.1/32 --ssh-control-user operator
```

Add the public keys for the AI agent and the `devops` test connection to `/home/devops/.ssh/authorized_keys`.
Give `devops` ownership of the `.ssh` directory and the file. Set their modes to `0700` and `0600`, respectively.
Put the test private keys in `/root/dss-probes/devops` and `/root/dss-probes/operator`.
Set both file modes to `0600`. Use an authorized key for the `operator` test connection.
Put the verified SSH host key in `/root/dss-probes/known_hosts` under the name `dss-client-activation`.

Activate the Client.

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

From an allowed SSH source, check the Client status. The Client starts with an empty operation policy.

```sh
ssh devops@client.example.com '/opt/dss/bin/dssctl status'
```

## Install the Server

Use Docker Compose and Python 3. Run these commands from a protected checkout.

```sh
docker build -f server/deploy/Dockerfile -t dss-center:local .
docker pull nginx:stable-alpine
cp server/deploy/center.env.example center.env
cp server/deploy/management.sources.example management.sources
```

Set `DSS_CENTER_IMAGE` to `dss-center:local` in `center.env`.
Set `DSS_WEB_ORIGIN` to the external HTTPS URL. Set `DSS_BIND_ADDRESS` to the Server address that the Clients can reach.
Set `DSS_MANAGEMENT_SOURCES` to the absolute path of `management.sources`.
Put the allowed management networks in that file. Use one network per line in the format `192.0.2.0/24 1;`.

Prepare the two external Docker volumes named in `center.env`. Use a TLS certificate that matches the HTTPS host name.

| Volume setting | Required files |
| --- | --- |
| `DSS_CENTER_PKI_VOLUME` | `client-ca.pem`, `client-ca.key`, `policy-signing.key`, `enrollment.key`, `short-code.key` |
| `DSS_INGRESS_PKI_VOLUME` | `server.pem`, `server.key`, `client-ca.pem` |

Use separate Ed25519 keys for the client CA and policy signing. Use two independent 32-byte random keys for enrollment and short codes.
Set the center volume owner to UID `101`. Set its mode to `0700`. Set the center key file modes to `0600`.
See the [operations guide](docs/runbooks/dss-operations.md#中心部署准备) for the volume requirements.

```sh
server/deploy/install-server.sh --project dss-center --env-file center.env
docker compose -p dss-center --env-file center.env -f server/deploy/compose.yaml \
  exec center dss-server create-admin operator
docker compose -p dss-center --env-file center.env -f server/deploy/compose.yaml \
  exec center dss-server setup-totp operator
```

Open the URL in `DSS_WEB_ORIGIN`. Sign in with your administrator account and the code from your authenticator.

## Connect the Client to the Server

Create an enrollment token on the Server.

```sh
docker compose -p dss-center --env-file center.env -f server/deploy/compose.yaml \
  exec center dss-server enroll client-01
```

On the Client, put the trusted TLS CA certificate, client CA certificate, and policy signing public key in `/root/dss-trust`.
Use the URL in `DSS_WEB_ORIGIN` in the registration command. Run the command as root. Enter the token at the prompt.

```sh
/opt/dss/bin/dss-admin server register --url https://dss.example.com:8443 \
  --machine-id client-01 --tls-ca /root/dss-trust/tls-ca.pem \
  --machine-ca /root/dss-trust/client-ca.pem \
  --signing-key /root/dss-trust/policy-signing.pub.pem
```

Use the Server console to manage policies and review approval requests.

Based on [lshell](https://github.com/ghantoos/lshell). See the [license](COPYING).
