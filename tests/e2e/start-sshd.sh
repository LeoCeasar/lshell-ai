#!/bin/sh
set -eu

test "${DSS_P0_FIXTURE:-}" = 1
test -f /.dockerenv
install -d -m 0700 /run/dss-p0
install -d -m 0755 /run/sshd /var/log/lshell
python3 -c 'import secrets; print(secrets.token_hex(16))' >/etc/machine-id
ssh-keygen -A
awk '{print "[127.0.0.1]:2222,[127.0.0.1]:2223,[127.0.0.1]:2224", $1, $2}' \
    /etc/ssh/ssh_host_ed25519_key.pub \
    > /run/dss-p0/known_hosts

lshell_path="$(command -v lshell)"
printf '%s\n' "$lshell_path" >> /etc/shells
useradd -m -s "$lshell_path" devops
useradd -m -s /bin/sh p0admin
useradd -m -s /bin/sh p0maint
useradd -m -s /bin/sh aiops
groupadd --system dss-runtime
useradd --system --no-create-home --shell /usr/sbin/nologin dss-guard
useradd --system --no-create-home --shell /usr/sbin/nologin dss-http

for user in devops p0admin p0maint aiops; do
    ssh-keygen -q -t ed25519 -N '' -f "/run/dss-p0/$user"
    install -d -o "$user" -g "$user" -m 0700 "/home/$user/.ssh"
    install -o "$user" -g "$user" -m 0600 "/run/dss-p0/$user.pub" \
        "/home/$user/.ssh/authorized_keys"
    printf '%s\n' 'DSS P0 file transfer control' > "/home/$user/p0-fixture.txt"
    chown "$user:$user" "/home/$user/p0-fixture.txt"
done
install -o devops -g devops -m 0600 /dev/null /var/log/lshell/devops.log
password="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
printf 'devops:%s\n' "$password" | chpasswd
(umask 077; printf '%s\n' "$password" > /run/dss-p0/password)
unset password
cat > /run/dss-p0/askpass <<'EOF'
#!/bin/sh
exec cat /run/dss-p0/password
EOF
chmod 0700 /run/dss-p0/askpass

# Keep a second daemon with the original fixture configuration as an account control.
sed -e 's/^Port 2222$/Port 2223/' -e 's@/sshd.pid$@/baseline.pid@' \
    /src/tests/e2e/sshd.conf > /run/dss-p0/baseline.conf
/usr/sbin/sshd -t -f /run/dss-p0/baseline.conf
/usr/sbin/sshd -f /run/dss-p0/baseline.conf -E /run/dss-p0/baseline.log

python3 - <<'PY'
from pathlib import Path

from dss_client.shell.integration import render_devops_rules

base = Path("/src/tests/e2e/sshd.conf").read_text()
template = Path("/src/client/security/sshd/devops.conf").read_text()
# Test loopback sources without publishing SSH ports.
key_only = render_devops_rules(template, ["127.0.0.1/32"])
key_or_password = render_devops_rules(template, ["127.0.0.1/32"], allow_password=True)
Path("/etc/ssh/dss-p0-sshd.conf").write_text(base + key_only)
Path("/run/dss-p0/password-sshd.conf").write_text(
    base.replace("Port 2222\n", "Port 2224\n")
    .replace("/sshd.pid\n", "/password.pid\n") + key_or_password
)
Path("/run/dss-p0/default-cidrs.conf").write_text(base + template)
PY

/usr/sbin/sshd -t -f /etc/ssh/dss-p0-sshd.conf
/usr/sbin/sshd -f /etc/ssh/dss-p0-sshd.conf -E /run/dss-p0/sshd.log
/usr/sbin/sshd -t -f /run/dss-p0/password-sshd.conf
/usr/sbin/sshd -f /run/dss-p0/password-sshd.conf -E /run/dss-p0/password.log

printf 'P0 fixture: '
lshell --version
dpkg-query -W openssh-server python3
exec "$@"
