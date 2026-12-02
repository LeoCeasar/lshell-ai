"""The installed AppArmor profile has one retained inode and a separate receipt."""

import os

import pytest

from dss_client.platform import owned_rule_file, persistent_file
from dss_client.policy import activation


OLD = b"old release profile"
NEW = b"new release profile"
TRANSACTION = "a" * 64


@pytest.fixture
def asset(tmp_path, monkeypatch):
    from dss_client.platform import apparmor_asset

    def no_replace(source, target):
        if os.path.lexists(target):
            raise FileExistsError(target)
        source.rename(target)

    def exchange(first, second):
        temporary = second.with_name("temporary")
        first.rename(temporary)
        second.rename(first)
        temporary.rename(second)

    for module in (owned_rule_file, activation, persistent_file):
        monkeypatch.setattr(module, "require_root_directories", lambda _path: None)
    monkeypatch.setattr(persistent_file, "rename_without_replace", no_replace)
    monkeypatch.setattr(owned_rule_file, "rename_without_replace", no_replace)
    monkeypatch.setattr(owned_rule_file, "exchange_paths", exchange)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    return apparmor_asset, tmp_path / "profile", state


def test_matching_site_profile_is_never_claimed(asset):
    module, profile, state = asset
    profile.write_bytes(OLD)
    inode = profile.stat().st_ino
    module.install(profile, state, OLD)
    with pytest.raises(ValueError, match="ownership"):
        module.verify_owned(profile, state, OLD)
    assert profile.stat().st_ino == inode and profile.stat().st_nlink == 1


def test_first_publish_replays_after_atomic_move(asset, monkeypatch):
    module, profile, state = asset
    move = owned_rule_file.rename_without_replace

    def interrupted(source, target):
        move(source, target)
        raise InterruptedError("interrupted after publication")

    with monkeypatch.context() as patch:
        patch.setattr(owned_rule_file, "rename_without_replace", interrupted)
        with pytest.raises(InterruptedError, match="interrupted after publication"):
            module.install(profile, state, OLD)
    inode = profile.stat().st_ino
    module.install(profile, state, OLD)
    module.verify_owned(profile, state, OLD)
    assert profile.stat().st_ino == inode and profile.stat().st_nlink == 1


def test_first_publish_preserves_a_matching_file_created_at_the_site(asset, monkeypatch):
    module, profile, state = asset
    move = owned_rule_file.rename_without_replace

    def site_created(source, target):
        target.write_bytes(OLD)
        move(source, target)

    with monkeypatch.context() as patch:
        patch.setattr(owned_rule_file, "rename_without_replace", site_created)
        with pytest.raises(FileExistsError):
            module.install(profile, state, OLD)
    inode = profile.stat().st_ino
    with pytest.raises(ValueError, match="ownership"):
        module.install(profile, state, OLD)
    assert profile.stat().st_ino == inode and profile.read_bytes() == OLD


def test_identical_replacement_invalidates_receipt(asset):
    module, profile, state = asset
    module.install(profile, state, OLD)
    replacement = profile.with_suffix(".site")
    replacement.write_bytes(OLD)
    inode = replacement.stat().st_ino
    replacement.replace(profile)
    with pytest.raises(ValueError, match="ownership"):
        module.select(profile, state, TRANSACTION, OLD, NEW, forward=True)
    assert profile.stat().st_ino == inode and profile.read_bytes() == OLD


def test_exchange_replays_and_returns_the_original_single_link(asset, monkeypatch):
    module, profile, state = asset
    module.install(profile, state, OLD)
    original = profile.stat().st_ino
    exchange = owned_rule_file.exchange_paths

    def interrupted(source, target):
        exchange(source, target)
        raise InterruptedError("interrupted after exchange")

    with monkeypatch.context() as patch:
        patch.setattr(owned_rule_file, "exchange_paths", interrupted)
        with pytest.raises(InterruptedError, match="interrupted after exchange"):
            module.select(profile, state, TRANSACTION, OLD, NEW, forward=True)
    assert profile.read_bytes() == NEW and profile.stat().st_nlink == 1
    module.select(profile, state, TRANSACTION, OLD, NEW, forward=True)
    module.verify_owned(profile, state, NEW)
    module.select(profile, state, TRANSACTION, OLD, NEW, forward=False)
    module.select(profile, state, TRANSACTION, OLD, NEW, forward=False)
    module.verify_owned(profile, state, OLD)
    assert profile.stat().st_ino == original and profile.stat().st_nlink == 1


def test_exchange_returns_a_concurrently_replaced_site_profile(asset, monkeypatch):
    module, profile, state = asset
    module.install(profile, state, OLD)
    exchange = owned_rule_file.exchange_paths
    site = profile.with_suffix(".site")
    site.write_bytes(b"site config")
    inode = site.stat().st_ino

    def changed(source, target):
        site.replace(source)
        exchange(source, target)

    monkeypatch.setattr(owned_rule_file, "exchange_paths", changed)
    with pytest.raises(ValueError, match="site"):
        module.select(profile, state, TRANSACTION, OLD, NEW, forward=True)
    assert profile.stat().st_ino == inode and profile.read_bytes() == b"site config"


def test_rollback_persists_a_timestamp_newer_than_the_boot_cache_before_exchange(asset, monkeypatch):
    module, profile, state = asset
    module.install(profile, state, OLD)
    original = profile.stat().st_ino
    module.select(profile, state, TRANSACTION, OLD, NEW, forward=True, cache_mtime_ns=0)
    cache_mtime_ns = profile.stat().st_mtime_ns + 2_000_000_000
    exchange, sync = owned_rule_file.exchange_paths, os.fsync
    synced = []

    def sync_selected(descriptor):
        info = os.fstat(descriptor)
        if info.st_ino == original:
            assert info.st_mtime_ns > cache_mtime_ns
            synced.append(info.st_ino)
        sync(descriptor)

    def interrupted(public, staged):
        assert synced == [original]
        assert staged.stat().st_ino == original and staged.stat().st_mtime_ns > cache_mtime_ns
        exchange(public, staged)
        raise InterruptedError("interrupted at publication")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", sync_selected)
        patch.setattr(owned_rule_file, "exchange_paths", interrupted)
        with pytest.raises(InterruptedError, match="at publication"):
            module.select(profile, state, TRANSACTION, OLD, NEW, forward=False, cache_mtime_ns=cache_mtime_ns)
    assert profile.read_bytes() == OLD and profile.stat().st_ino == original
    assert profile.stat().st_mtime_ns > cache_mtime_ns
    module.select(profile, state, TRANSACTION, OLD, NEW, forward=False, cache_mtime_ns=cache_mtime_ns)
    module.verify_owned(profile, state, OLD)


def test_boot_cache_checks_existing_ancestors_of_a_missing_feature_directory(tmp_path, monkeypatch):
    from dss_client.platform import kernel_apparmor

    root = tmp_path / "cache"
    root.mkdir(mode=0o700)
    feature = root / "future.0"
    monkeypatch.setattr(kernel_apparmor, "_invoke", lambda *_: os.fsencode(feature) + b"\n")

    def protect(path):
        if path.lstat().st_mode & 0o022:
            raise ValueError("cache directory is writable")

    monkeypatch.setattr(kernel_apparmor, "require_root_directories", protect)
    assert kernel_apparmor._boot_cache_mtime() == 0
    root.chmod(0o777)
    with pytest.raises(ValueError, match="cache directory is writable"):
        kernel_apparmor._boot_cache_mtime()


@pytest.mark.parametrize("location", [b"", b"relative/cache\n"])
def test_boot_cache_rejects_missing_or_non_absolute_parser_output(location, monkeypatch):
    from dss_client.platform import kernel_apparmor

    monkeypatch.setattr(kernel_apparmor, "_invoke", lambda *_: location)
    with pytest.raises(ValueError, match="AppArmor boot cache location"):
        kernel_apparmor._boot_cache_mtime()


def test_live_rule_exchange_retries_a_failed_reload_and_reverses(asset, tmp_path, monkeypatch):
    import hashlib

    from dss_client.platform import kernel_apparmor

    monkeypatch.setattr(kernel_apparmor, "_jammy", lambda: False)
    module, profile, state = asset
    header = (b"abi <abi/4.0>,\n\nprofile dss-login /opt/dss/bin/dss-shell "
              b"flags=(attach_disconnected, attach_disconnected.path=/dss-apparmor-disconnected) {\n")
    previous, offered = tmp_path / "0.1.0", tmp_path / "0.1.1"
    previous.write_bytes(header + b"}\n")
    offered.write_bytes(header + b"  deny /run/test r,\n}\n")
    module.install(profile, state, previous.read_bytes())

    def compiled(path):
        return b"binary:" + path.read_bytes()

    def digest(data):
        return "enforce", hashlib.sha256(data).hexdigest()

    live = [digest(compiled(previous))]
    reloads = []

    def parse(*args, content):
        if args == ("-Q", "-N"):
            return b"dss-login\n"
        if args == ("-Q", "-S"):
            return b"binary:" + content
        assert args == ("-r", "-B")
        reloads.append(content)
        if len(reloads) == 1:
            raise InterruptedError("kernel reload interrupted")
        live[0] = digest(content)
        return b""

    monkeypatch.setattr(kernel_apparmor, "POLICY_FILE", profile)
    monkeypatch.setattr(kernel_apparmor, "read_protected_file", lambda path, _limit: path.read_bytes())
    monkeypatch.setattr(kernel_apparmor, "require_executable", lambda _path: None)
    monkeypatch.setattr(kernel_apparmor, "_verify_site_markers", lambda: None)
    monkeypatch.setattr(kernel_apparmor, "_boot_cache_mtime", lambda: 0)
    monkeypatch.setattr(kernel_apparmor, "_parse", parse)
    monkeypatch.setattr(kernel_apparmor, "live_profile", lambda: live[0])

    kernel_apparmor.check_profile_release(previous, offered, state)
    with pytest.raises(InterruptedError, match="kernel reload interrupted"):
        kernel_apparmor.apply_profile_release(previous, offered, state, TRANSACTION, forward=True)
    assert profile.read_bytes() == offered.read_bytes() and live[0] == digest(compiled(previous))
    kernel_apparmor.apply_profile_release(previous, offered, state, TRANSACTION, forward=True)
    assert live[0] == digest(compiled(offered))
    kernel_apparmor.apply_profile_release(previous, offered, state, TRANSACTION, forward=True)
    kernel_apparmor.apply_profile_release(previous, offered, state, TRANSACTION, forward=False)
    assert profile.read_bytes() == previous.read_bytes() and live[0] == digest(compiled(previous))
    assert reloads == [compiled(offered), compiled(offered), compiled(previous)]


@pytest.mark.parametrize("change", [
    "attachment", "extra-profile", "complain", "include", "hash-include", "preamble", "alternate-abi",
])
def test_release_precheck_rejects_a_different_apparmor_scope(change, asset, tmp_path, monkeypatch):
    from dss_client.platform import kernel_apparmor

    monkeypatch.setattr(kernel_apparmor, "_jammy", lambda: False)
    module, profile, state = asset
    previous, offered = tmp_path / "current", tmp_path / "candidate"
    baseline = (b"abi <abi/4.0>,\n\nprofile dss-login /opt/dss/bin/dss-shell "
                b"flags=(attach_disconnected, attach_disconnected.path=/dss-apparmor-disconnected) {\n}\n")
    previous.write_bytes(baseline)
    if change == "attachment":
        offered.write_bytes(baseline.replace(b"/opt/dss/bin/dss-shell", b"/usr/bin/ssh"))
    elif change == "complain":
        offered.write_bytes(baseline.replace(b"flags=(", b"flags=(complain, "))
    elif change in ("include", "hash-include"):
        directive = b"#include" if change == "hash-include" else b"include if exists"
        offered.write_bytes(baseline.replace(b"{\n", b"{\n  " + directive + b" <site-extra>\n"))
    elif change == "preamble":
        offered.write_bytes(baseline.replace(b"\n\n", b'\n@{EXTRA} = "value\ncontinued"\n'))
    elif change == "alternate-abi":
        offered.write_bytes(baseline.replace(b"abi/4.0", b"site-abi"))
    else:
        offered.write_bytes(previous.read_bytes() + b"profile another-profile {\n}\n")
    module.install(profile, state, previous.read_bytes())
    monkeypatch.setattr(kernel_apparmor, "POLICY_FILE", profile)
    monkeypatch.setattr(kernel_apparmor, "read_protected_file", lambda path, _limit: path.read_bytes())
    monkeypatch.setattr(kernel_apparmor, "require_executable", lambda _path: None)
    monkeypatch.setattr(kernel_apparmor, "_verify_site_markers", lambda: None)

    def names(*args, content):
        assert args == ("-Q", "-N")
        assert not any(token in content for token in (b"include", b"EXTRA", b"site-abi"))
        return b"dss-login\nanother-profile\n" if b"another-profile" in content else b"dss-login\n"

    monkeypatch.setattr(kernel_apparmor, "_parse", names)
    with pytest.raises(ValueError, match="attachment|single DSS AppArmor login profile|include directives|preamble"):
        kernel_apparmor.check_profile_release(previous, offered, state)
    assert profile.read_bytes() == previous.read_bytes()


def test_first_install_checks_profile_scope_before_any_load(tmp_path, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from dss_client.platform import kernel_apparmor

    profile = tmp_path / "profile"
    template = tmp_path / "template"
    template.write_bytes(
        b"abi <abi/4.0>,\n\nprofile dss-login /opt/dss/bin/dss-shell "
        b"flags=(attach_disconnected, attach_disconnected.path=/dss-apparmor-disconnected) {\n}\n"
        b"profile site-profile {\n}\n",
    )
    monkeypatch.setattr(kernel_apparmor.os, "getuid", lambda: 0)
    monkeypatch.setattr(kernel_apparmor.os, "geteuid", lambda: 0)
    monkeypatch.setattr(kernel_apparmor, "POLICY_FILE", profile)
    monkeypatch.setattr(kernel_apparmor, "TEMPLATE", template)
    monkeypatch.setattr(kernel_apparmor, "read_protected_file", lambda path, _limit: path.read_bytes())
    monkeypatch.setattr(kernel_apparmor, "require_executable", lambda _path: None)
    monkeypatch.setattr(kernel_apparmor, "controlled_account", lambda: object())
    monkeypatch.setattr(kernel_apparmor, "require_dedicated_uid", lambda _account: None)
    monkeypatch.setattr(kernel_apparmor, "_verify_site_markers", lambda: None)
    monkeypatch.setattr(kernel_apparmor, "live_profile", lambda: None)
    monkeypatch.setattr(kernel_apparmor, "PublicationGate", lambda: SimpleNamespace(
        writer=nullcontext, pause_ticket=lambda: b"",
    ))
    calls = []

    def parse(*args, content):
        calls.append(args)
        if args == ("-Q", "-N"):
            return b"dss-login\nsite-profile\n"
        if args == ("-Q", "-S"):
            return b"compiled"
        pytest.fail("attempted to load an out-of-scope AppArmor profile")

    monkeypatch.setattr(kernel_apparmor, "_parse", parse)
    with pytest.raises(ValueError, match="single DSS AppArmor login profile"):
        kernel_apparmor.enforce(check_only=False)
    assert calls == [("-Q", "-N")]
    assert not profile.exists()
