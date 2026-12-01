"""Correlate the UID, denial, and Unix socket in raw kernel audit records."""

import os
import re
import socket
import struct


KEY = "dss_ipc_denied"
_RECORD = re.compile(r'^(?:node=\S+ )?type=(SYSCALL|SOCKADDR) msg=audit\((\d+)\.(\d{3}):(\d+)\): (.*)$')
_FIELD = re.compile(r'(?:^|\s)(uid|pid|success|exit|key|saddr)=("[^"]*"|\S+)')
_UNIX = struct.pack("=H", socket.AF_UNIX)


def saw_denied_connect(records, *, pid, uid, error, earliest_ms, path):
    expected = {"pid": str(pid), "uid": str(uid), "success": "no", "exit": str(-error), "key": KEY}
    syscalls, addresses = set(), set()
    for line in records.splitlines():
        match = _RECORD.match(line)
        if not match:
            continue
        kind, seconds, millis, serial, payload = match.groups()
        timestamp = 1000 * int(seconds) + int(millis)
        if timestamp < earliest_ms:
            continue
        event = (timestamp, serial)
        fields = {key: value.strip('"') for key, value in _FIELD.findall(payload)}
        if kind == "SYSCALL" and all(fields.get(key) == value for key, value in expected.items()):
            syscalls.add(event)
        if kind == "SOCKADDR" and "saddr" in fields:
            try:
                address = bytes.fromhex(fields["saddr"])
            except ValueError:
                continue
            if address.startswith(_UNIX) and address[2:].split(b"\0", 1)[0] == os.fsencode(path):
                addresses.add(event)
    return bool(syscalls & addresses)
