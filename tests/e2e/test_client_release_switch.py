"""Exercise the Client program exchange using independently built Ubuntu wheels."""

from pathlib import Path

import pytest

from test_client_install import _RUN
from test_client_release_preview import IMAGE, run_release_guest


pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_RELEASE_PREVIEW_IMAGE to the offline release fixture")

_GUEST = _RUN.split("session = old = None", 1)[0] + r'''
sys.path.insert(0, "/src/client/deploy")
import release_preview
import release_switch
from release_switch import ReleaseExchange, build_canonical_candidate, program_fingerprint

run("/usr/bin/systemctl", "start", "ssh.socket")
run(entry, *(value if value != "/wheelhouse" else "/source-release" for value in args))
product = Path("/opt/dss")
current = product / ".dss-release"
old = current.read_text().strip()
stock = json.loads(run(product / "bin/python", "-I", "-c",
                       "import json; from importlib.metadata import version; print(json.dumps(version('dss_client')))").stdout)
assert stock == "0.1.0"
working = Path("/opt/.dss-switch-test")
working.mkdir(mode=0o700)
switch = ReleaseExchange(product, working)
candidate = working / "candidate"
candidate.mkdir(mode=0o755)
wheels = release_preview.stage_wheelhouse(Path("/candidate"), working / "wheels")
offered = release_preview._release_identity(working / "wheels")
build_canonical_candidate(candidate, wheels)
assert (candidate / "bin/dssctl").read_bytes().splitlines()[0] == b"#!/opt/dss/bin/python"
launcher = candidate / "bin/dss-shell"
assert launcher.read_bytes() == (candidate / "share/dss/login/dss-shell").read_bytes()
assert launcher.stat().st_mode & 0o777 == 0o755
assert current.read_text().strip() == old
checked_source = program_fingerprint(product)
checked_target = program_fingerprint(candidate)

with release_preview.TemporaryDirectory(prefix=".compat-", dir=release_preview.STATE) as area:
    proof = release_preview.check_candidate(candidate, Path(area))
    assert proof["mode"] == "standalone" and proof["generation"] > 0
assert not release_preview.compare_control_assets(product, candidate)
switch.record_verified_candidate(old, offered, checked_source=checked_source, checked_target=checked_target)
assert switch.position() == "staged"
from uninstall import UNITS
run("systemctl", "stop", *UNITS)
durable = [Path("/etc/ssh/sshd_config"), Path("/etc/dss/security.yaml"),
           Path("/var/lib/dss/approved-manifest.sha256"), Path("/var/lib/dss/authorization/local.sqlite3")]
before = {path: (path.stat().st_ino, path.read_bytes()) for path in durable}

sync_directory = release_switch._sync_directory
def fail_to_persist_journal(path):
    if path == working:
        raise OSError("fixture cannot persist the journal")
    sync_directory(path)
release_switch._sync_directory = fail_to_persist_journal
try:
    switch.publish()
except OSError as error:
    assert "cannot persist the journal" in str(error)
else:
    raise AssertionError("the transaction did not observe the journal sync error")
finally:
    release_switch._sync_directory = sync_directory
assert switch.position() == "staged"

from ssh_cutover import install_lock
with install_lock(working):
    try:
        switch.publish()
    except BlockingIOError:
        pass
    else:
        raise AssertionError("a second exchange obtained the already held lock")
assert switch.position() == "staged"

crash = run("/usr/bin/python3", "-I", "-B", "-c", """
import os, sys
from pathlib import Path
sys.path.insert(0, "/src/client/deploy")
import release_switch
original = release_switch._exchange
def interrupt_after_exchange(first, second):
    original(first, second)
    os._exit(71)
release_switch._exchange = interrupt_after_exchange
release_switch.ReleaseExchange(Path('/opt/dss'), Path('/opt/.dss-switch-test')).publish()
""", check=False)
assert crash.returncode == 71, crash.stderr
assert switch.position() == "published"
assert switch.publish() is False
assert current.read_text().strip() == offered
assert (candidate / ".dss-release").read_text().strip() == old
assert run(product / "bin/dssctl", "--help").returncode == 0
assert run(product / "bin/python", "-I", "-c",
           "from importlib.metadata import version; print(version('dss_client'))").stdout.strip() == "0.1.1"
from tempfile import TemporaryDirectory
release_hold = Path("/var/lib/dss/control/platform-release-hold")
release_hold.write_bytes(b"1" * 64 + b"\n")
with TemporaryDirectory(dir=release_preview.STATE, prefix=".compat-") as snapshot:
    preview = "/src/client/deploy/release_preview.py"
    captured = run(product / "bin/python", "-I", "-B", preview, "--capture", snapshot, check=False)
    assert captured.returncode == 1 and "release maintenance" in captured.stderr, captured.stderr
    assert not list(Path(snapshot).iterdir())
    captured = run(product / "bin/python", "-I", "-B", preview, "--capture", snapshot,
                   "--maintenance-id", "1" * 64)
    assert json.loads(captured.stdout)["mode"] == "standalone"
release_hold.unlink()
run(product / "bin/python", "-I", "-B", "-c", """
from dss_client.policy import platform_admission as admission
from dss_client.policy.activation import PolicyActivation
from dss_client.policy.gate import PublicationGate
from dss_shared.policy import PolicyError

gate = PublicationGate()
release_hold = gate.directory / admission.RELEASE_HOLD
emergency = gate.directory / admission.HOLD
release_hold.write_bytes(b'release transaction\\n')
try:
    with gate.writer():
        raise AssertionError('ordinary writers remained active during the switch')
except PolicyError as error:
    assert 'release maintenance' in str(error)
PolicyActivation().emergency_pause()
assert gate.pause_ticket() == b''
with gate.writer(allow_release_maintenance=True):
    emergency.write_bytes(b'disabled:v1:' + admission.requirement(gate.directory))
    release_hold.unlink()
try:
    admission.require_unheld(gate.directory)
except PolicyError:
    emergency.unlink()
else:
    raise AssertionError('removing the maintenance hold erased emergency admission denial')
""")

assert switch.restore() is True
assert switch.restore() is False
assert switch.position() == "staged"
assert current.read_text().strip() == old
assert run(product / "bin/dssctl", "--help").returncode == 0
assert {path: (path.stat().st_ino, path.read_bytes()) for path in durable} == before

launcher = candidate / "bin/dssctl"
launcher_bytes = launcher.read_bytes()
launcher.write_bytes(launcher_bytes + b"\n# state changed after compatibility check\n")
try:
    switch.publish()
except ValueError as error:
    assert "release trees" in str(error)
else:
    raise AssertionError("changed contents under the pinned candidate directory were selected")
launcher.write_bytes(launcher_bytes)
assert switch.position() == "staged"

# A replaced tree with a duplicated marker must never be selected.
candidate.rename(working / "displaced")
candidate.mkdir(mode=0o755)
(candidate / ".dss-release").write_text(offered + "\n")
(candidate / ".dss-release").chmod(0o600)
try:
    switch.publish()
except ValueError as error:
    assert "release trees" in str(error)
else:
    raise AssertionError("an unrecorded tree was selected")
assert current.read_text().strip() == old
print("DSS_RELEASE_EXCHANGE_VERIFIED")
'''


def test_release_exchange_recovers_after_process_exit_and_preserves_current_state():
    deploy = Path(__file__).resolve().parents[2] / "client/deploy"
    files = (deploy / "release_switch.py", deploy / "release_preview.py")
    run_release_guest(_GUEST, "DSS_RELEASE_EXCHANGE_VERIFIED", sources=files)


_QUIESCE = _RUN.split("session = old = None", 1)[0] + r'''
from hashlib import sha256
sys.path.insert(0, "/src/client/deploy")

run("/usr/bin/systemctl", "start", "ssh.socket")
run(entry, *(value if value != "/wheelhouse" else "/source-release" for value in args))
python = "/opt/dss/bin/python"
directory = "/src/client/deploy"
state = Path("/var/lib/dss-install")
control = Path("/var/lib/dss/control")
ssh_config = Path("/etc/ssh/sshd_config")
held_ssh = ssh_config.read_bytes()
run(python, "-I", "-B", "-c", """
import sys
sys.path.insert(0, '/src/client/deploy')
import activate
from dss_client.policy.activation import PolicyActivation
from dss_client.policy.gate import standalone_admission_ticket
from ssh_cutover import verified_ssh_service
activation = PolicyActivation()
gate = activation.gate
with gate.writer(), gate.drain(timeout=5):
    policy = activation.verify()
    digest = activation.pin.read_text().strip()
    gate.pause(ticket=standalone_admission_ticket(policy.generation, digest))
    gate.resume()
record = activate._record()
activate._write_ssh(record, record['hold'], activate._candidate(record), verified_ssh_service()[1])
""")
assert ssh_config.read_bytes() != held_ssh
active_ticket = (control / "released").read_bytes()
original_receipt = (state / "wheel-installed").read_bytes()
links = (state / "ssh-cutover.json").read_bytes()
formal = control / "platform-activated"
formal.write_bytes((control / "platform-required").read_bytes())
# A syntactically valid receipt from a different boot is not authority to reopen.
Path("/run/dss/platform-admission").write_bytes(b"0" * 64 + b"\n")
ledger = Path("/var/lib/dss/authorization/local.sqlite3")
identity = ledger.stat().st_ino
token = sha256(b"fixture-release-transaction").hexdigest()
stale = run(python, "-I", "-B", directory + "/release_maintenance.py", "quiesce", token, check=False)
assert stale.returncode == 1 and "lacks current boot admission" in stale.stderr, stale.stderr
assert ssh_config.read_bytes() != held_ssh and not (state / "release-maintenance.json").exists()
formal.unlink()
Path("/run/dss/platform-admission").unlink()

# Stop at the service boundary after the old admission state is fenced.
result = run(python, "-I", "-B", "-c", """
import os, sys
sys.path.insert(0, '/src/client/deploy')
import release_maintenance
release_maintenance._stop_units = lambda units: os._exit(74)
raise SystemExit(release_maintenance.main(['quiesce', sys.argv[1]]))
""", token, check=False)
assert result.returncode == 74, result.stderr
assert ssh_config.read_bytes() == held_ssh
assert (control / "paused").read_bytes() == b"release-maintenance:" + token.encode()
assert (control / "platform-release-hold").read_bytes() == token.encode() + b"\n"
assert (control / "released").read_bytes() == active_ticket
assert not (control / "platform-hold").exists()
assert not Path("/run/dss/platform-admission").exists()
assert_held_by_listener()
compare_controls()

# An explicitly recorded manual pause takes precedence over the transaction's pause.
(control / "paused").write_bytes(b"")
run(python, "-I", "-B", directory + "/release_maintenance.py", "quiesce", token)
run(python, "-I", "-B", directory + "/release_maintenance.py", "quiesce", token)
assert (control / "paused").read_bytes() == b""
for name in ("broker", "admin", "guard-policy", "guard", "health"):
    assert not (Path("/run/dss") / (name + ".sock")).exists()
for unit in ("dss-client.target", "dss-broker.service", "dss-guard.socket", "dss-http.socket"):
    assert run("systemctl", "is-active", unit, check=False).stdout.strip() == "inactive"
assert ssh_config.read_bytes() == held_ssh
assert ledger.stat().st_ino == identity
assert (state / "wheel-installed").read_bytes() == original_receipt
assert (state / "ssh-cutover.json").read_bytes() == links
other = run(python, "-I", "-B", directory + "/release_maintenance.py", "quiesce", "f" * 64, check=False)
assert other.returncode == 1 and "different release transaction" in other.stderr, other.stderr
pending = json.loads((state / "release-maintenance.json").read_bytes())
assert not pending["admitted"]
from tempfile import TemporaryDirectory
with TemporaryDirectory(dir=state, prefix=".compat-") as snapshot:
    preview = directory + "/release_preview.py"
    mark = control / "platform-release-hold"
    saved_hold = mark.read_bytes()
    mark.unlink()
    no_token = run(python, "-I", "-B", preview, "--capture", snapshot, check=False)
    assert no_token.returncode == 1 and "maintenance transaction" in no_token.stderr, no_token.stderr
    mark.write_bytes(saved_hold)
    no_token = run(python, "-I", "-B", preview, "--capture", snapshot, check=False)
    assert no_token.returncode == 1 and "held for release maintenance" in no_token.stderr, no_token.stderr
    wrong_token = run(python, "-I", "-B", preview, "--capture", snapshot, "--maintenance-id", "f" * 64,
                      check=False)
    assert wrong_token.returncode == 1 and "maintenance transaction" in wrong_token.stderr, wrong_token.stderr
    assert not list(Path(snapshot).iterdir())
    matched = run(python, "-I", "-B", preview, "--capture", snapshot, "--maintenance-id", token)
    assert json.loads(matched.stdout)["mode"] == "standalone"
    assert (Path(snapshot) / "state/authorization/local.sqlite3").is_file()
    assert (control / "platform-release-hold").read_bytes() == token.encode() + b"\n"
emergency = control / "platform-hold"
emergency.write_bytes(b"disabled:v1:" + (control / "platform-required").read_bytes())
blocked = run(python, "-I", "-B", directory + "/release_maintenance.py", "resume-source", token, check=False)
assert blocked.returncode == 1 and "emergency disable" in blocked.stderr, blocked.stderr
assert emergency.is_file() and ssh_config.read_bytes() == held_ssh
emergency.unlink()
launcher = Path("/opt/dss/bin/dss-shell")
saved_launcher = launcher.read_bytes()
launcher.write_bytes(saved_launcher + b"\n# fixture drift\n")
blocked = run(python, "-I", "-B", directory + "/release_maintenance.py", "resume-source", token, check=False)
assert blocked.returncode == 1 and "program tree changed" in blocked.stderr, blocked.stderr
assert run("systemctl", "is-active", "dss-broker.service", check=False).stdout.strip() == "inactive"
launcher.write_bytes(saved_launcher)
commit_checkpoint = r"""
import os, sys
sys.path.insert(0, '/src/client/deploy')
import release_maintenance
release_maintenance._archive_restoration = lambda *args: os._exit(79)
raise SystemExit(release_maintenance.main(['resume-source', sys.argv[1]]))
"""
stopped_after_commit = run(python, "-I", "-B", "-c", commit_checkpoint, token, check=False)
assert stopped_after_commit.returncode == 79, stopped_after_commit.stderr
assert json.loads((state / "release-maintenance.json").read_bytes())["ready"]
assert not (control / "platform-release-hold").exists()
sync_failure = r"""
import sys
sys.path.insert(0, '/src/client/deploy')
import release_maintenance
original = release_maintenance._sync_directory
def fail_control_sync(path):
    if path == release_maintenance.PolicyActivation().gate.directory:
        raise OSError('fixture control sync failure')
    original(path)
release_maintenance._sync_directory = fail_control_sync
raise SystemExit(release_maintenance.main(['resume-source', sys.argv[1]]))
"""
blocked = run(python, "-I", "-B", "-c", sync_failure, token, check=False)
assert blocked.returncode == 1 and "fixture control sync failure" in blocked.stderr, blocked.stderr
assert (state / "release-maintenance.json").is_file()
run(python, "-I", "-B", directory + "/release_maintenance.py", "resume-source", token)
assert ssh_config.read_bytes() == held_ssh and not Path("/run/dss/platform-admission").exists()
assert not formal.exists()
assert not (control / "platform-release-hold").exists()
assert (control / "paused").read_bytes() == b""
assert not (state / "release-maintenance.json").exists()
assert json.loads((state / ("release-maintenance-" + token + ".json")).read_bytes())["restored"]
run(python, "-I", "-B", directory + "/release_maintenance.py", "resume-source", token)
launcher.write_bytes(saved_launcher + b"\n# second fixture drift\n")
blocked = run(python, "-I", "-B", directory + "/release_maintenance.py", "resume-source", token, check=False)
assert blocked.returncode == 1 and "program tree changed" in blocked.stderr, blocked.stderr
launcher.write_bytes(saved_launcher)
next_token = sha256(b"next-fixture-release-transaction").hexdigest()

from ssh_cutover import install_lock
def under_install_lock(action, descriptor):
    return subprocess.run([python, "-I", "-B", directory + "/release_maintenance.py", action, next_token,
                           "--install-lock-fd", str(descriptor)], pass_fds=(descriptor,), capture_output=True,
                          text=True, timeout=45)

with install_lock(state) as locked:
    with Path("/dev/null").open("rb") as unrelated:
        result = under_install_lock("quiesce", unrelated.fileno())
        assert result.returncode == 1 and "inherited Client install lock" in result.stderr, result.stderr
    for verb in ("quiesce", "resume-source"):
        result = under_install_lock(verb, locked)
        assert result.returncode == 0, result.stderr
        try:
            with install_lock(state):
                raise AssertionError("child released the controller's installation lock")
        except BlockingIOError:
            pass
compare_controls()
print("DSS_RELEASE_QUIESCENCE_VERIFIED")
'''


def test_release_quiescence_survives_process_exit_and_preserves_manual_pause():
    deploy = Path(__file__).resolve().parents[2] / "client/deploy"
    files = tuple(deploy / name for name in ("release_maintenance.py", "release_preview.py", "release_switch.py",
                                            "ssh_cutover.py"))
    run_release_guest(_QUIESCE, "DSS_RELEASE_QUIESCENCE_VERIFIED", sources=files)
