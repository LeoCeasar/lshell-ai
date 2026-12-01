"""Exercise the Client preview against real Ubuntu NSS, sudo, OpenSSH and pip."""

import os
from subprocess import run

import pytest


IMAGE = os.environ.get("DSS_T10_CLIENT_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE or os.environ.get("DSS_P0_FIXTURE") == "1",
                                reason="set DSS_T10_CLIENT_IMAGE to the Ubuntu Client deployment fixture")

_LINUX_SCENARIOS = r"""
import hashlib
import os
from pathlib import Path
import shutil
import socket
import subprocess


def run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True)


def files():
    candidates = [Path('/etc/passwd'), Path('/etc/shadow'), Path('/etc/group'), Path('/etc/gshadow'),
                  Path('/etc/sudoers'), Path('/etc/ssh/sshd_config')]
    candidates.extend(sorted(Path('/etc/ssh/sshd_config.d').glob('*.conf')))
    candidates.extend(sorted(Path('/etc/pam.d').iterdir()))
    candidates.extend(sorted(Path('/etc/sudoers.d').iterdir()))
    candidates.extend(sorted(Path('/src/client').rglob('*.pyc')))
    candidates.extend(sorted(Path('/wheelhouse').iterdir()))
    return [(str(path), path.stat().st_mode, hashlib.sha256(path.read_bytes()).hexdigest()) for path in candidates]


def preview(*args, success=True):
    before = files()
    invocation = ["/src/client/deploy/install-client.sh", "--preview", "--user", "devops",
                  "--wheelhouse", "/wheelhouse", "--source", "127.0.0.1/32", *args]
    result = subprocess.run(invocation, capture_output=True, text=True, timeout=30)
    assert bool(result.returncode == 0) == success, result.stdout + result.stderr
    assert files() == before
    for location in ('/etc/dss', '/opt/dss', '/run/dss', '/var/lib/dss', '/var/log/dss'):
        assert not os.path.lexists(location), location
    return result


def reject(reason, *args):
    result = preview(*args, success=False)
    assert reason in result.stderr, result.stderr


with open('/etc/hosts', 'a') as hosts:
    hosts.write('127.0.1.1 ' + os.uname().nodename + '\n')
Path('/run/sshd').mkdir(mode=0o755, exist_ok=True)
run('/usr/bin/ssh-keygen', '-A')
clean = preview()
assert 'create devops' in clean.stdout and 'standalone / disabled' in clean.stdout
assert '127.0.0.1/32' in clean.stdout and 'limited_shell-0.12.0rc1-' in clean.stdout
assert '+session substack dss-sshd-environment' in clean.stdout
wheelhouse = Path('/wheelhouse')
python_parser = next(wheelhouse.glob('pyparsing-*.whl'))
external = Path('/outside-wheelhouse')
external.mkdir()
shutil.move(python_parser, external / python_parser.name)
manifest = wheelhouse / 'SHA256SUMS'
checksums = manifest.read_text()
manifest.write_text(''.join(line for line in checksums.splitlines(keepends=True) if python_parser.name not in line))
pip_config = Path('/etc/pip.conf')
pip_config.write_text(f'[global]\nfind-links = {external}\n')
reject('cannot resolve the Client wheelhouse offline')
pip_config.unlink()
shutil.move(external / python_parser.name, python_parser)
manifest.write_text(checksums)

sudoers = Path('/etc/sudoers.d/70-dss-fixture')
sudoers.write_text('devops ALL=(root) NOPASSWD: /usr/bin/true\n')
sudoers.chmod(0o440)
assert 'verify effective privileges after creating the locked account' in preview().stdout
run('/usr/sbin/useradd', '-m', 'devops')
reject('sudo rights')
sudoers.unlink()
run('/usr/sbin/useradd', '-m', 'aiops')
run('/usr/sbin/useradd', '-m', 'fixtureadmin')
main = Path('/etc/ssh/sshd_config')
main.write_bytes(main.read_bytes() + b'\nMatch User aiops\n    MaxSessions 4\nMatch all\n')
existing = preview('--ssh-control-user', 'fixtureadmin')
assert 'retain devops' in existing.stdout and '+# BEGIN DSS devops' in existing.stdout

run('/usr/sbin/usermod', '-aG', 'sudo', 'devops')
reject('privileged group')
run('/usr/bin/gpasswd', '-d', 'devops', 'sudo')
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
    listener.bind('/run/docker.sock')
    os.chmod('/run/docker.sock', 0o222)
    reject('Docker socket access')
Path('/run/docker.sock').unlink()

included = Path('/etc/ssh/sshd_config.d/70-fixture.conf')
included.write_text('AllowUsers root aiops fixtureadmin\n')
reject('AllowUsers')
included.write_text('AllowUsers devop[s]\n')
reject('AllowUsers')
included.write_text('DenyGroups devops\n')
reject('DenyGroups')
included.write_text('AllowGroups root\n')
reject('AllowGroups')
included.write_text('Match User devops\n    DisableForwarding no\nMatch all\n')
reject('disableforwarding')
included.write_text('Match User devops Address 127.0.0.5\n    DisableForwarding no\nMatch all\n')
reject('disableforwarding', '--source', '127.0.0.0/24')
included.write_text('Port 22\nPort 2211\nMatch User devops LocalAddress 192.0.2.55 LocalPort 2211\n'
                    '    DisableForwarding no\nMatch all\n')
reject('disableforwarding')
included.write_text('Port 22\nPort 2211\nMatch User devops LocalPort 22\n    DisableForwarding yes\n'
                    'Match User devops\n    DisableForwarding no\nMatch all\n')
reject('disableforwarding')
included.unlink()
contents = main.read_text()
main.write_text(contents.replace('/usr/lib/openssh/sftp-server', 'internal-sftp'))
reject('unsupported SFTP')
main.write_text(contents)
assert 'retain devops' in preview().stdout
print('fresh host, existing SSH, privileged accounts and unsafe SSH all checked')
"""


def test_client_preview_is_read_only_on_fresh_and_existing_ubuntu():
    result = run(["docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "python3", IMAGE, "-I", "-"],
                 input=_LINUX_SCENARIOS, text=True, capture_output=True, timeout=150)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "fresh host, existing SSH, privileged accounts and unsafe SSH all checked" in result.stdout
