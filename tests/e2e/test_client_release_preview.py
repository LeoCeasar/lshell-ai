"""Validate separately built Client wheels against a real installed authorization ledger."""

from contextlib import contextmanager
import os
from pathlib import Path
import secrets
from time import monotonic, sleep

import pytest

from test_client_install import _RUN, docker


IMAGE = os.environ.get("DSS_T10_RELEASE_PREVIEW_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_RELEASE_PREVIEW_IMAGE to the offline preview fixture")

_GUEST = _RUN.split("session = old = None", 1)[0] + r'''
import sqlite3

run("/usr/bin/systemctl", "start", "ssh.socket")
run(entry, *(value if value != "/wheelhouse" else "/source-release" for value in args))
python = "/opt/dss/bin/python"
preview = "/src/client/deploy/release_preview.py"
live = Path("/var/lib/dss/authorization/local.sqlite3")
request_id = run(python, "-I", "-B", "-c", """
import pwd
from dss_client.authorization.store import LocalStore, local_machine_id
store = LocalStore(machine_id=local_machine_id())
store.configure("local", actor=0)
request = store.create(pwd.getpwnam("devops").pw_uid, "docker.restart", {"container": "fixture"},
                       generation=store.policy_generation(), resource_id="fixture")
store.terminate(request.request_id, "REVOKED", actor=0)
print(request.request_id)
""").stdout.strip()
protected = [Path("/etc/ssh/sshd_config"), Path("/etc/dss/local-overrides.yaml"),
             Path("/var/lib/dss/approved-manifest.sha256"), Path("/opt/dss/.dss-release"),
             Path("/var/lib/dss/control/paused")]
before = {path: (path.stat().st_ino, path.read_bytes()) for path in protected}

data = json.loads(run("/usr/bin/python3", "-I", "-B", preview, "--preview", "--wheelhouse", "/candidate").stdout)
assert data["mode"] == "standalone" and data["generation"] > 0 and data["center_versions"] == [1]
assert data["control_assets_changed"] == []
assert data["manifest"].encode() == before[protected[2]][1].strip()
assert data["release"].encode() != before[protected[3]][1].strip()

incompatible = run("/usr/bin/python3", "-I", "-B", preview, "--preview", "--wheelhouse", "/incompatible", check=False)
assert incompatible.returncode == 1 and "changed the authorization database" in incompatible.stderr, incompatible.stderr
with sqlite3.connect(live.as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("SELECT state FROM requests WHERE id=?", (request_id,)).fetchone() == ("REVOKED",)
    assert db.execute("PRAGMA user_version").fetchone() == (4,)
assert {path: (path.stat().st_ino, path.read_bytes()) for path in protected} == before
assert not list(Path("/var/lib/dss-install").glob(".compat-*"))

run(python, "-I", "-B", "/fixture/seed-managed.py")
with sqlite3.connect(live.as_uri() + "?mode=ro", uri=True) as db:
    binding = db.execute("SELECT serial, phase, local_generation, lease, credential FROM managed_binding").fetchone()
    stamp = db.execute("SELECT stamp FROM binding_active_stamp").fetchone()
assert binding[1] == "managed"
managed = json.loads(run("/usr/bin/python3", "-I", "-B", preview, "--preview", "--wheelhouse", "/candidate").stdout)
assert managed["mode"] == "managed" and managed["generation"] == binding[2]
with sqlite3.connect(live.as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("SELECT serial, phase, local_generation, lease, credential FROM managed_binding").fetchone() == binding
    assert db.execute("SELECT stamp FROM binding_active_stamp").fetchone() == stamp

damaged = json.loads(binding[3])
damaged["signature"] = "A" * 88
with sqlite3.connect(live) as db:
    db.execute("UPDATE managed_binding SET lease=?", (json.dumps(damaged, sort_keys=True, separators=(",", ":")).encode(),))
invalid = run("/usr/bin/python3", "-I", "-B", preview, "--preview", "--wheelhouse", "/candidate", check=False)
assert invalid.returncode == 1 and "policy signature verification failed" in invalid.stderr, invalid.stderr
with sqlite3.connect(live) as db:
    db.execute("UPDATE managed_binding SET lease=?", (binding[3],))
    assert db.execute("SELECT state FROM requests WHERE id=?", (request_id,)).fetchone() == ("REVOKED",)

compare_controls()
assert_held_by_listener()
print("DSS_RELEASE_PREVIEW_VERIFIED")
'''


@contextmanager
def release_guest(*, network="none", image=IMAGE):
    name = "dss-release-preview-" + secrets.token_hex(5)
    label = "org.dss.fixture=" + name
    launched = docker("run", "-d", "--name", name, "--label", label, "--network", network, "--privileged",
                      "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock", image)
    assert launched.returncode == 0, launched.stderr
    try:
        deadline = monotonic() + 20
        while monotonic() < deadline:
            ready = docker("exec", name, "systemctl", "show", "-p", "Version", "--value")
            if ready.returncode == 0 and ready.stdout.strip():
                break
            sleep(.25)
        else:
            pytest.fail(ready.stderr)
        yield name
    finally:
        owner = docker("inspect", "--format", '{{index .Config.Labels "org.dss.fixture"}}', name)
        if owner.returncode == 0 and owner.stdout.strip() == name:
            docker("rm", "-f", name)


def run_release_guest(payload, expected, *, sources=()):
    with release_guest() as name:
        for source in sources:
            copied = docker("cp", source, name + ":/src/client/deploy/")
            assert copied.returncode == 0, copied.stderr
        result = docker("exec", "-i", name, "/usr/bin/python3", "-I", "-", "fresh", input=payload)
        assert result.returncode == 0, result.stdout + result.stderr
        assert expected in result.stdout, result.stdout


def test_candidate_can_read_current_state_without_changing_live_requests():
    deploy = Path(__file__).resolve().parents[2] / "client/deploy"
    files = (deploy / "release_preview.py", deploy / "release_switch.py")
    run_release_guest(_GUEST, "DSS_RELEASE_PREVIEW_VERIFIED", sources=files)
