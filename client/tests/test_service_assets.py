"""Only assets demonstrably published by the installer may be removed."""

import importlib
import os
from pathlib import Path

import pytest


@pytest.fixture
def load_assets(monkeypatch, tmp_path):
    from dss_client.platform import persistent_file

    # The runtime's no-replace syscall is Linux-specific, including when these tests run on macOS.
    move = os.rename

    def no_replace(source, destination):
        if os.path.lexists(destination):
            raise FileExistsError(destination)
        move(source, destination)

    monkeypatch.setattr(persistent_file, "rename_without_replace", no_replace)
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy"))
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    source = tmp_path / "release" / "dss-broker.service"
    source.parent.mkdir()
    source.write_bytes(b"[Service]\nExecStart=/opt/dss/bin/dss-broker\n")
    destination = tmp_path / "system" / source.name
    destination.parent.mkdir()
    return source, destination, state


def assets_module():
    assert importlib.util.find_spec("service_assets"), "service asset ownership is not implemented"
    return importlib.import_module("service_assets")


def test_matching_preexisting_unit_stays_installed(load_assets):
    source, destination, state = load_assets
    assets = assets_module()
    destination.write_bytes(source.read_bytes())
    original = destination.stat().st_ino
    assets.publish_service_asset(source, destination, state)
    assert not assets.remove_service_asset(destination, state)
    assert destination.stat().st_ino == original


def test_owned_only_publication_keeps_a_matching_site_inode_unrecorded(load_assets):
    source, destination, state = load_assets
    assets = assets_module()
    destination.write_bytes(source.read_bytes())
    original = destination.stat().st_ino
    with pytest.raises(ValueError, match="over a site unit"):
        assets.publish_service_asset(source, destination, state, owned_only=True)
    assert assets.service_asset_record(destination, state) is None
    assert destination.stat().st_ino == original


def test_ownership_journal_recovers_a_publish_interrupted_after_the_link(load_assets, monkeypatch):
    source, destination, state = load_assets
    assets = assets_module()
    link = assets.os.link

    def interrupted(*args, **kwargs):
        link(*args, **kwargs)
        raise InterruptedError("interrupted after publish and before staging cleanup")

    with monkeypatch.context() as patch:
        patch.setattr(assets.os, "link", interrupted)
        with pytest.raises(InterruptedError, match="interrupted after publish"):
            assets.publish_service_asset(source, destination, state)
    inode = destination.stat().st_ino
    assets.publish_service_asset(source, destination, state)
    assert destination.stat().st_ino == inode
    assert destination.stat().st_nlink == 2
    assert assets.remove_service_asset(destination, state)
    assert not assets.remove_service_asset(destination, state)


def test_matching_but_replaced_product_unit_is_not_removed(load_assets):
    source, destination, state = load_assets
    assets = assets_module()
    assets.publish_service_asset(source, destination, state)
    replacement = destination.with_suffix(".replacement")
    replacement.write_bytes(source.read_bytes())
    replacement.replace(destination)
    with pytest.raises(ValueError, match="ownership"):
        assets.remove_service_asset(destination, state)
    assert destination.read_bytes() == source.read_bytes()


def test_site_file_replaced_during_retirement_is_restored(load_assets, monkeypatch):
    source, destination, state = load_assets
    assets = assets_module()
    assets.publish_service_asset(source, destination, state)
    move = assets.os.rename

    def changed(path, retired):
        replacement = destination.with_suffix(".site")
        replacement.write_bytes(b"[Service]\n# site deployment\n")
        move(replacement, destination)
        move(path, retired)

    monkeypatch.setattr(assets.os, "rename", changed)
    with pytest.raises(ValueError, match="ownership"):
        assets.remove_service_asset(destination, state)
    assert destination.read_bytes().endswith(b"# site deployment\n")


def test_resume_restores_site_file_moved_immediately_before_interruption(load_assets, monkeypatch):
    source, destination, state = load_assets
    assets = assets_module()
    assets.publish_service_asset(source, destination, state)
    move = assets.os.rename

    def interrupted(path, retired):
        replacement = destination.with_suffix(".site")
        replacement.write_bytes(b"[Service]\n# site deployment\n")
        move(replacement, destination)
        move(path, retired)
        raise InterruptedError("power loss after move")

    with monkeypatch.context() as patch:
        patch.setattr(assets.os, "rename", interrupted)
        with pytest.raises(InterruptedError, match="power loss"):
            assets.remove_service_asset(destination, state)
    assert not destination.exists()
    with pytest.raises(ValueError, match="ownership"):
        assets.remove_service_asset(destination, state)
    assert destination.read_bytes().endswith(b"# site deployment\n")


@pytest.mark.parametrize("preexisting", [False, True])
def test_boot_enablement_is_removed_only_if_the_client_created_it(load_assets, preexisting):
    source, destination, state = load_assets
    assets = assets_module()
    if preexisting:
        destination.symlink_to(source)
    assets.publish_boot_link(destination, source, state)
    assert destination.resolve() == source
    assert assets.remove_service_asset(destination, state) is (not preexisting)
    assert destination.is_symlink() is preexisting
