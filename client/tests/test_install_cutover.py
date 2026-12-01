"""Installation backup and SSH admission changes survive interrupted preparation."""

import importlib.util
import json
from pathlib import Path
import os

import pytest


DEPLOY = Path(__file__).resolve().parents[1] / "deploy"


@pytest.fixture
def cutover(monkeypatch):
    monkeypatch.syspath_prepend(str(DEPLOY))
    spec = importlib.util.spec_from_file_location("dss_install_cutover", DEPLOY / "ssh_cutover.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cutover_preserves_backup_and_resumes_after_reload_failure(cutover, tmp_path):
    directory = tmp_path.resolve()
    config = directory / "sshd_config"
    old = b"Port 22\nMatch User aiops\n    MaxSessions 4\n"
    config.write_bytes(old)
    config.chmod(0o640)
    state = directory / "install"
    seen = []

    def reload():
        seen.append(config.read_bytes())
        if len(seen) == 1:
            raise OSError("injected reload failure")

    inputs = {"/etc/ssh/sshd_config.d/existing.conf": "a" * 64}
    with cutover.install_lock(state), pytest.raises(OSError, match="injected reload"):
        cutover.hold_ssh(config, state, expected=old, inputs=inputs, context={"release": "test"},
                         verify=lambda candidate: assert_held(candidate, old),
                         quarantine=lambda: pytest.fail("failed reload must precede changes to the account"),
                         reload_service=reload)
    current = config.read_bytes()
    assert_held(current, old)
    assert config.stat().st_mode & 0o777 == 0o640
    backup = state / "ssh-cutover.json"
    saved = backup.read_bytes()
    assert backup.stat().st_mode & 0o777 == 0o600
    inode = config.stat().st_ino
    with cutover.install_lock(state):
        cutover.hold_ssh(config, state, expected=current, inputs=inputs, context={"release": "test"},
                         verify=lambda candidate: assert_held(candidate, old),
                         quarantine=lambda: None, reload_service=reload)
    assert config.stat().st_ino == inode
    assert seen == [current, current]
    assert backup.read_bytes() == saved

    unrelated = current + b"# intervention\n"
    config.write_bytes(unrelated)
    with cutover.install_lock(state), pytest.raises(ValueError, match="OpenSSH main configuration"):
        cutover.hold_ssh(config, state, expected=unrelated, inputs=inputs, context={"release": "test"},
                         verify=lambda _: pytest.fail("must detect configuration drift first"),
                         quarantine=lambda: pytest.fail("must preserve administrator changes"), reload_service=reload)
    assert config.read_bytes() == unrelated


def assert_held(candidate, old):
    assert candidate.startswith(old)
    assert candidate.count(b"# BEGIN DSS installation hold") == 1
    assert candidate.endswith(b"Match User devops\n    DenyUsers devops\nMatch all\n# END DSS installation hold\n")


def test_cutover_journals_before_quarantine_and_never_replaces_on_input_drift(cutover, tmp_path):
    directory = tmp_path.resolve()
    config = directory / "sshd_config"
    old = b"Port 22\n"
    config.write_bytes(old)
    state = directory / "install"

    def interrupt():
        assert (state / "ssh-cutover.json").is_file()
        assert_held(config.read_bytes(), old)
        assert json.loads((state / "ssh-cutover.json").read_bytes())["metadata"][2] == 0o644
        raise OSError("killed after backup")

    with cutover.install_lock(state), pytest.raises(OSError, match="killed"):
        cutover.hold_ssh(config, state, expected=old, inputs={}, context={"release": "first"},
                        verify=lambda candidate: assert_held(candidate, old), quarantine=interrupt, reload_service=lambda: None)
    with cutover.install_lock(state), pytest.raises(ValueError, match="release or OpenSSH inputs"):
        cutover.hold_ssh(config, state, expected=config.read_bytes(), inputs={"/etc/ssh/other": "a" * 64},
                        context={"release": "first"}, verify=lambda _: pytest.fail("must reject drift"),
                        quarantine=lambda: None, reload_service=lambda: None)
    assert_held(config.read_bytes(), old)
    assert os.stat(state).st_mode & 0o777 == 0o700


def test_listener_cannot_combine_an_old_title_with_a_new_execution(cutover, tmp_path, monkeypatch):
    process = tmp_path / "22"
    process.mkdir()
    (process / "exe").symlink_to("/usr/sbin/sshd")
    (process / "cmdline").write_bytes(b"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\0")
    first = ("22", "10", "16384")
    second = ("22", "10", "32768")
    samples = iter((first, second, second, second))
    monkeypatch.setattr(cutover, "_listener_identity", lambda path: next(samples))
    with pytest.raises(ValueError, match="changed during verification"):
        cutover._verified_listener(process)
    assert cutover._verified_listener(process) == second
