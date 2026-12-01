"""Client PAM planning preserves other accounts and detects unsupported stacks."""

import importlib
import os
from pathlib import Path

import pytest


@pytest.fixture
def pam_layout(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy"))
    from pam_cutover import _verify_environment_file

    def fixture_environment(path):
        if not str(path).startswith("/etc/"):
            _verify_environment_file(path)

    monkeypatch.setattr("pam_cutover._verify_environment_file", fixture_environment)
    monkeypatch.setattr("pam_cutover._selector_source", lambda: ("fixture selector", "verified"))
    root = tmp_path.resolve()
    pam = root / "pam.d"
    pam.mkdir()
    (pam / "other").write_text("auth required pam_deny.so\nsession required pam_deny.so\n")
    state = root / "state"
    state.mkdir(mode=0o700)
    return pam, state


def test_scoped_pam_change_is_idempotent_and_preserves_admin_changes(pam_layout):
    from pam_cutover import prepare_pam, inspect_pam

    pam, state = pam_layout
    original = b"@include common-session\nsession required pam_env.so user_readenv=1 envfile=/etc/default/locale\n"
    main = pam / "sshd"
    main.write_bytes(original)
    main.chmod(0o640)
    common = pam / "common-session"
    common.write_bytes(b"session optional pam_umask.so\n")
    expected = inspect_pam(state, path=main)
    assert main.read_bytes() == original
    prepare_pam(expected, state)
    assert main.read_bytes() == b"@include common-session\nsession substack dss-sshd-environment\n"
    assert main.stat().st_mode & 0o777 == 0o640
    before = main.stat().st_ino
    prepare_pam(inspect_pam(state, path=main), state)
    assert main.stat().st_ino == before
    assert (state / "pam-cutover.json").stat().st_mode & 0o777 == 0o600
    common.write_bytes(common.read_bytes() + b"# administrator edit\n")
    with pytest.raises(ValueError, match="included PAM"):
        inspect_pam(state, path=main)
    assert common.read_bytes().endswith(b"# administrator edit\n")


def test_custom_pam_cannot_enable_user_environments_through_an_include(pam_layout):
    pam, state = pam_layout
    inspect = importlib.import_module("pam_cutover").inspect_pam
    main = pam / "sshd"
    main.write_text("session substack custom\n")
    (pam / "custom").write_text("@include nested\n")
    (pam / "nested").write_text("-session required pam_env.so user_readenv=1\n")
    with pytest.raises(ValueError, match="user environment"):
        inspect(state, path=main)
    assert os.listdir(state) == []


@pytest.mark.parametrize("options", ["[user_readenv=1]", "user_readenv=0 user_readenv=1", "[envfile=/home/devops/site env]"])
def test_pam_rejects_ambiguous_environment_arguments(pam_layout, options):
    from pam_cutover import inspect_pam

    pam, state = pam_layout
    main = pam / "sshd"
    main.write_text(f"session required pam_env.so {options}\n")
    with pytest.raises(ValueError, match="PAM user environment options"):
        inspect_pam(state, path=main)


def test_pam_can_resume_after_publishing_the_substack(pam_layout, monkeypatch):
    import pam_cutover

    pam, state = pam_layout
    main = pam / "sshd"
    main.write_bytes(pam_cutover._UBUNTU_RULE + b"\n")
    plan = pam_cutover.inspect_pam(state, path=main)

    def interrupt(*args, **options):
        raise OSError("interrupted before selecting the substack")

    with monkeypatch.context() as fault:
        fault.setattr(pam_cutover, "replace_file", interrupt)
        with pytest.raises(OSError, match="interrupted before selecting"):
            pam_cutover.prepare_pam(plan, state)
    branch = pam / "dss-sshd-environment"
    inode = branch.stat().st_ino
    assert main.read_bytes() == plan.original
    pam_cutover.prepare_pam(pam_cutover.inspect_pam(state, path=main), state)
    assert main.read_bytes() == plan.candidate
    assert branch.stat().st_ino == inode


@pytest.mark.parametrize("line", [
    "auth required pam_env.so user_readenv=1",
    "session required [pam_env.so] user_readenv=1",
    "session [include] nested",
])
def test_pam_rejects_user_environment_paths_via_implicit_fallback(pam_layout, line):
    from pam_cutover import inspect_pam

    pam, state = pam_layout
    (pam / "sshd").write_text("account required pam_unix.so\n")
    (pam / "other").write_text(line + "\n")
    (pam / "nested").write_text("session required pam_env.so user_readenv=1\n")
    with pytest.raises(ValueError, match="PAM"):
        inspect_pam(state, path=pam / "sshd")
