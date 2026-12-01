"""Keep the installed shell log intact across a tmpfiles release exchange."""

import os
from pathlib import Path
import stat

import pytest


@pytest.fixture
def files(monkeypatch, tmp_path):
    from dss_client.platform import tmpfiles

    original = (Path(__file__).resolve().parents[1] / "security/tmpfiles/dss.conf").read_bytes()
    offered = original.replace(b"0640", b"0600")
    log, owner = tmp_path / "devops.log", tmp_path / "owner"
    monkeypatch.setattr(tmpfiles, "SHELL_LOG", log)
    monkeypatch.setattr(tmpfiles, "OWNER", owner)
    monkeypatch.setattr(tmpfiles, "require_root_directories", lambda _: None)
    monkeypatch.setattr(tmpfiles, "read_protected_file", lambda path, _limit: path.read_bytes())
    monkeypatch.setattr(tmpfiles, "_identity", lambda: (os.geteuid(), os.getegid()))
    log.write_bytes(b"installation log data\n")
    log.chmod(0o640)
    current = log.stat()
    reservation = b"a" * 32
    owner.write_bytes(reservation + b"\n")
    owner.chmod(0o600)
    def attribute(fd, name):
        if name == tmpfiles._XATTR and os.fstat(fd).st_ino == current.st_ino:
            return reservation
        return None

    monkeypatch.setattr(tmpfiles, "_attribute", attribute)
    return tmpfiles, original, offered, log, owner


def test_tmpfiles_permission_exchange_keeps_contents_and_inode(files):
    tmpfiles, original, offered, log, _ = files
    initial = log.stat()
    tmpfiles.check_release(original, offered)
    tmpfiles.apply_release(original, offered, forward=True)
    tmpfiles.apply_release(original, offered, forward=True)
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    tmpfiles.apply_release(original, offered, forward=False)
    assert stat.S_IMODE(log.stat().st_mode) == 0o640
    assert log.stat().st_ino == initial.st_ino
    assert log.read_bytes() == b"installation log data\n"


def test_tmpfiles_replay_syncs_a_mode_set_before_interruption(files, monkeypatch):
    tmpfiles, original, offered, log, _ = files
    fsync = os.fsync
    commits = []

    def sync(fd):
        commits.append(os.fstat(fd).st_ino)
        if len(commits) == 1:
            raise InterruptedError("stopped before fsync")
        fsync(fd)

    monkeypatch.setattr(tmpfiles.os, "fsync", sync)
    with pytest.raises(InterruptedError):
        tmpfiles.apply_release(original, offered, forward=True)
    tmpfiles.apply_release(original, offered, forward=True)
    assert commits == [log.stat().st_ino] * 2


def test_tmpfiles_never_weakens_a_later_posix_acl(files, monkeypatch):
    tmpfiles, original, offered, log, _ = files
    tmpfiles.apply_release(original, offered, forward=True)
    attribute = tmpfiles._attribute
    monkeypatch.setattr(tmpfiles, "_attribute", lambda fd, name: b"site ACL" if name == tmpfiles._ACL else attribute(fd, name))
    with pytest.raises(ValueError, match="ownership or mode"):
        tmpfiles.apply_release(original, offered, forward=False)
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


@pytest.mark.parametrize("conflict", ["no-ownership", "replacement", "mode-drift", "extra-operation"])
def test_tmpfiles_release_rejects_site_drift_before_any_mutation(files, conflict):
    tmpfiles, original, offered, log, owner = files
    if conflict == "no-ownership":
        owner.unlink()
    elif conflict == "replacement":
        site = log.with_name("site")
        site.write_bytes(b"site log\n")
        site.chmod(0o640)
        site.replace(log)
    elif conflict == "mode-drift":
        log.chmod(0o644)
    else:
        offered += b"R /var/log - - - -\n"
    original_state = log.stat(), log.read_bytes()
    with pytest.raises(ValueError):
        tmpfiles.check_release(original, offered)
    assert (log.stat().st_ino, log.stat().st_mode) == (original_state[0].st_ino, original_state[0].st_mode)
    assert log.read_bytes() == original_state[1]
