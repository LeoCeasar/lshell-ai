#!/bin/sh
set -eu

kernel=$(find /guest/boot -maxdepth 1 -name 'vmlinuz-*' | sort -V | tail -n 1)
initrd=/guest/boot/initrd.img-${kernel##*/vmlinuz-}
if gzip -t "$kernel" 2>/dev/null; then
    gzip -dc "$kernel" > /tmp/dss-guest-kernel
else
    cp "$kernel" /tmp/dss-guest-kernel
fi
test -s "$initrd"

cat > /guest/root/dss-kernel-fixture.py
cat > /guest/etc/systemd/system/dss-kernel-fixture.service <<'EOF'
[Unit]
Description=Run the isolated DSS kernel acceptance fixture
After=systemd-user-sessions.service
Wants=systemd-user-sessions.service

[Service]
Type=exec
ExecStart=/bin/sh -c '/usr/bin/python3 -I /root/dss-kernel-fixture.py; result=$?; if [ "$result" = 75 ]; then exec /usr/bin/systemctl --no-block reboot; fi; echo DSS_KERNEL_FIXTURE_EXIT=$result; /usr/bin/systemctl --no-block poweroff'
StandardOutput=journal+console
StandardError=journal+console
RuntimeMaxSec=460
EOF
mkdir -p /guest/etc/systemd/system/multi-user.target.wants
ln -s ../dss-kernel-fixture.service /guest/etc/systemd/system/multi-user.target.wants/dss-kernel-fixture.service
mke2fs -q -F -t ext4 -d /guest /tmp/dss-guest.img 4G

set -- -nic none
if [ "${DSS_KERNEL_MANAGED_NETWORK:-0}" = 1 ]; then
    test -x /usr/bin/nc
    center='guestfwd=tcp:10.0.2.100:8443-cmd:/usr/bin/nc -N fixture-center 8443'
    engine='guestfwd=tcp:10.0.2.101:9445-cmd:/usr/bin/nc -N fixture-engine 9445'
    clock='guestfwd=tcp:10.0.2.100:9123-cmd:/usr/bin/date +%s'
    set -- -netdev "user,id=dssnet,restrict=on,ipv6=off,$center,$engine,$clock" -device virtio-net-pci,netdev=dssnet,romfile=
fi

exec qemu-system-aarch64 \
    -machine virt,gic-version=3 -cpu cortex-a72 -accel tcg -m 2048 -smp 2 \
    -nographic -nodefaults -serial stdio -monitor none "$@" \
    -kernel /tmp/dss-guest-kernel -initrd "$initrd" \
    -drive file=/tmp/dss-guest.img,if=none,id=dssroot,format=raw \
    -device virtio-blk-pci,drive=dssroot \
    -append 'root=/dev/vda rw console=ttyAMA0 audit=1 apparmor=1 security=apparmor systemd.unit=multi-user.target systemd.show_status=0 loglevel=4'
