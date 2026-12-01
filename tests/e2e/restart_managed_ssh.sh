#!/bin/sh
set -eu

test "${DSS_P0_FIXTURE:-}" = 1
test -f /.dockerenv

control=/run/dss-p0
if ! test -f "$control/managed-ready"; then
    exec /bin/sh /src/tests/e2e/start-sshd.sh /usr/bin/sleep 600
fi

# Treat runtime files as volatile while retaining protected policies, identity and audit state.
rm -f "$control/managed-ready" "$control/managed-exit" "$control/sshd.pid"
rm -rf /run/dss
install -d -m 0755 /run/dss
python3 -c 'from uuid import uuid4; print(uuid4())' >/run/dss/fixture-boot-id
chmod 0644 /run/dss/fixture-boot-id
/usr/sbin/sshd -t -f /etc/ssh/dss-p0-sshd.conf
/usr/sbin/sshd -f /etc/ssh/dss-p0-sshd.conf -E "$control/sshd.log"
exec /usr/bin/sleep 600
