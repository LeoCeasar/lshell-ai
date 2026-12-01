"""Scheduler access lists retain their original decisions for other users."""

import os
from pathlib import Path

import pytest


@pytest.fixture
def local(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy"))
    import local_entries

    return local_entries


def test_missing_scheduler_lists_keep_each_ubuntu_default_for_other_users(local):
    originals = dict.fromkeys(local._TARGETS, (None, None))
    originals[local._ACCOUNT] = (b"account required pam_unix.so\n", (0, 0, 0o644))
    present = local._candidates(originals, installed={"cron", "at"})
    assert present["cron.deny"] == b"devops\n"
    assert present["at.allow"] is None and present["at.deny"] is None
    assert local._candidates(originals, installed=set())["cron.deny"] is None


def test_scheduler_allow_precedence_and_deny_list_updates_are_scoped(local):
    originals = dict.fromkeys(local._TARGETS, (None, None))
    originals[local._ACCOUNT] = (b"account required pam_unix.so\n", (0, 0, 0o644))
    originals["cron.allow"] = (b"devops\naiops\n# fixture\ndevops \nsite-tool\n", (0, 0, 0o644))
    originals["cron.deny"] = (b"nobody\n", (0, 0, 0o644))
    originals["at.deny"] = (b"fixture-without-newline", (0, 0, 0o640))
    result = local._candidates(originals, installed={"cron", "at"})
    assert result["cron.allow"] == b"aiops\n# fixture\nsite-tool\n"
    assert result["cron.deny"] == b"nobody\n"
    assert result["at.deny"] == b"devops\nfixture-without-newline"


def test_local_entry_publication_resumes_and_preserves_conflicting_admin_changes(local, tmp_path, monkeypatch):
    etc = tmp_path.resolve() / "etc"
    pam = etc / "pam.d"
    pam.mkdir(parents=True)
    account = pam / "common-account"
    original = b"account required pam_unix.so\n"
    account.write_bytes(original)
    state = tmp_path.resolve() / "install"
    state.mkdir(mode=0o700)
    monkeypatch.setattr(local, "_effective_account_sources", lambda _: {str(pam / "cron"): ["fixture"]})
    monkeypatch.setattr(local, "_verify_acl_sources", lambda *args: None)
    plan = local.inspect_local_entries(state, etc=etc)
    original_swap = local.replace_file

    def pause_before_cron(path, *args, **options):
        if path.name == "cron.deny":
            raise OSError("interrupted before cron update")
        return original_swap(path, *args, **options)

    with monkeypatch.context() as interrupted:
        interrupted.setattr(local, "replace_file", pause_before_cron)
        with pytest.raises(OSError, match="interrupted before cron update"):
            local.prepare_local_entries(plan, state)
    assert account.read_bytes() == local.ACCOUNT_PREFIX + original
    assert (state / local.JOURNAL).stat().st_mode & 0o777 == 0o600
    inode = account.stat().st_ino
    local.prepare_local_entries(local.inspect_local_entries(state, etc=etc), state)
    assert account.stat().st_ino == inode
    denied = etc / "cron.deny"
    assert denied.read_bytes() == b"devops\n"
    assert denied.stat().st_gid == os.getegid()
    denied.write_bytes(b"devops\nsite-user\n")
    with pytest.raises(ValueError, match="changed outside"):
        local.inspect_local_entries(state, etc=etc)
    assert denied.read_bytes() == b"devops\nsite-user\n"


def test_supported_pam_service_must_reach_common_account_before_success(local, tmp_path, monkeypatch):
    etc = tmp_path.resolve()
    pam = etc / "pam.d"
    pam.mkdir()
    for name in ("sshd", "login", "su", "su-l", "other", "cron", "atd"):
        (pam / name).write_text("@include common-account\n")
    monkeypatch.setattr(local, "selector_source", lambda: ("test selector", []))
    assert str(pam / "login") in local._effective_account_sources(etc)
    (pam / "login").write_text("account sufficient pam_permit.so\n@include common-account\n")
    with pytest.raises(ValueError, match="may return before reaching DSS"):
        local._effective_account_sources(etc)
