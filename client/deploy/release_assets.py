"""Reversibly exchange install-owned control assets while Client admission is held."""

import hashlib
import json
import os
import re

import preflight
from extra_units import extra_unit, extra_units, verify_extra_unit
from install import PRODUCT, _command
from release_preview import compare_control_assets
from release_switch import _exchange, _move_without_replace, _private_contents
from service_assets import (
    _anchor, _check, _fingerprint, _journal, check_service_asset_publication, remove_service_asset,
    restore_service_asset, service_asset_record, verify_service_asset,
)
from ssh_cutover import _sync_directory, _unit_fields, new_file, replace_file, systemctl
from uninstall import SYSTEMD, TMPFILES, _PROPERTIES, _asset_pairs, verify_optional_destination, verify_unit


_PROFILE = "apparmor/dss-login"
_AUDIT = "auditd/denied-connect.rules"
_NETWORK = "network/devops.nft"
_TMPFILES = "tmpfiles/dss.conf"
_LOGIN_BUS = "dbus/dss-devops-login.conf"
_SSH = "sshd/devops.conf"
_PAM = "pam/dss-sshd-environment"
_PLATFORM_ASSETS = {_PROFILE, _AUDIT, _NETWORK, _TMPFILES, _LOGIN_BUS, _SSH, _PAM}


def _source(path):
    preflight._protected_directories(path.parent, 0)
    with preflight._protected_file(path, 0) as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError(f"Client service asset exceeds the size limit: {path}")
    return data, hashlib.sha256(data).hexdigest()


def _identities(path, shadow, previous, offered):
    inode = path.lstat().st_ino
    shadow_inode = shadow.lstat().st_ino
    if (inode, shadow_inode) == (previous["identity"][1], offered["identity"][1]):
        current, alternate = previous, offered
    elif (inode, shadow_inode) == (offered["identity"][1], previous["identity"][1]):
        current, alternate = offered, previous
    else:
        raise ValueError(f"Client service asset exchange has unrecognized file identities: {path}")
    _check(path, current, links=2)
    _check(shadow, alternate, links=2)
    return current


def _move_asset(source, destination):
    _move_without_replace(source, destination)
    _sync_directory(destination.parent)
    if source.parent != destination.parent:
        _sync_directory(source.parent)


def _restore_site_path(path, shadow, previous, offered, claim):
    """Return a displaced site file without replacing a concurrent site edit."""
    owned = {record["identity"][1]: record for record in (previous, offered)}
    if not os.path.lexists(claim):
        site = shadow.lstat()
        current = path.lstat()
        if site.st_ino in owned or current.st_ino not in owned:
            return
        _check(path, owned[current.st_ino], links=2)
        _move_asset(path, claim)

    captured = owned.get(claim.lstat().st_ino)
    if captured is None:
        _move_asset(claim, path)
        raise ValueError(f"a later site edit was restored to {path}; the earlier edit is retained at {shadow}")
    _check(claim, captured, links=2)
    if os.path.lexists(shadow):
        _move_asset(shadow, path)
    elif not os.path.lexists(path):
        raise ValueError(f"displaced site service asset is missing during recovery: {path}")
    _move_asset(claim, shadow)


def _verify_public_pair(path, shadow, previous, offered):
    claim = shadow.with_name(shadow.name + ".site-recovery")
    if os.path.lexists(claim):
        _restore_site_path(path, shadow, previous, offered, claim)
        raise ValueError(f"the site service asset was restored during recovery: {path}")
    try:
        return _identities(path, shadow, previous, offered)
    except ValueError:
        _restore_site_path(path, shadow, previous, offered, claim)
        raise


def _switch_pair(path, shadow, previous, offered, target, *, public=False):
    verify = _verify_public_pair if public else _identities
    current = verify(path, shadow, previous, offered)
    if current != target:
        _exchange(path, shadow)
        if verify(path, shadow, previous, offered) != target:
            raise ValueError(f"Client service asset exchange did not select the target: {path}")
    _sync_directory(path.parent)
    if shadow.parent != path.parent:
        _sync_directory(shadow.parent)


def _stage(path, state, previous_digest, offered, offered_digest, paths, *, forward):
    anchor, alternate_anchor, alternate_link, journal = paths
    previous = verify_service_asset(path, state)
    if previous is None or not previous["created"] or previous["kind"] != "file":
        raise ValueError(f"cannot replace an untracked or site-owned Client service asset: {path}")
    if previous["digest"] != previous_digest:
        raise ValueError(f"Client service asset drifted before the release exchange: {path}")
    if not forward:
        return None
    if not os.path.lexists(alternate_anchor):
        new_file(alternate_anchor, offered, mode=0o644)
    if not os.path.lexists(alternate_link):
        existing = _fingerprint(alternate_anchor, "file", 1)
        if existing["digest"] != offered_digest:
            raise ValueError(f"staged Client service asset has unexpected content: {path}")
        os.link(alternate_anchor, alternate_link, follow_symlinks=False)
    fingerprint = _fingerprint(alternate_anchor, "file", 2)
    if fingerprint["digest"] != offered_digest:
        raise ValueError(f"staged Client service asset has unexpected content: {path}")
    target = {**previous, **fingerprint}
    _check(alternate_link, target, links=2)
    _check(anchor, previous, links=2)
    _sync_directory(alternate_anchor.parent)
    new_file(journal, json.dumps({"version": 1, "previous": previous, "offered": target}, sort_keys=True).encode("ascii"),
             mode=0o600)
    return previous, target


def _load(path, journal, previous_digest, offered_digest):
    data = json.loads(_private_contents(journal, 4096))
    if not isinstance(data, dict) or data.keys() != {"version", "previous", "offered"} or data["version"] != 1:
        raise ValueError(f"invalid Client service asset exchange record: {path}")
    previous, offered = data["previous"], data["offered"]
    for record, digest in ((previous, previous_digest), (offered, offered_digest)):
        if (not isinstance(record, dict) or record.keys() != {"version", "path", "created", "kind", "digest", "identity"}
                or record["version"] != 1 or record["path"] != str(path) or record["created"] is not True
                or record["kind"] != "file" or record["digest"] != digest or not isinstance(record["identity"], list)
                or len(record["identity"]) != 5 or any(type(value) is not int for value in record["identity"])):
            raise ValueError(f"invalid Client service asset exchange identity: {path}")
    if previous["identity"][1] == offered["identity"][1]:
        raise ValueError(f"Client service asset exchange identifies the same file twice: {path}")
    _sync_directory(journal.parent)
    return previous, offered


def select_service_asset(path, state, transaction, previous_source, offered_source, *, forward):
    """Select one of a retained pair, called under the installation lock with services stopped."""
    if not re.fullmatch(r"[a-f0-9]{64}", transaction):
        raise ValueError("invalid Client service asset transaction identifier")
    _, previous_digest = _source(previous_source)
    offered_data, offered_digest = _source(offered_source)
    if previous_digest == offered_digest:
        raise ValueError("Client service asset exchange requires distinct contents")
    ownership, anchor = _journal(path, state), _anchor(path)
    journal = ownership.with_suffix(f".switch-{transaction}.json")
    alternate_anchor = anchor.with_suffix(f".{transaction}.anchor")
    alternate_link = anchor.with_suffix(f".{transaction}.installed")
    if os.path.lexists(journal):
        pair = _load(path, journal, previous_digest, offered_digest)
    else:
        pair = _stage(path, state, previous_digest, offered_data, offered_digest,
                      (anchor, alternate_anchor, alternate_link, journal), forward=forward)
    if pair is None:
        return
    previous, offered = pair
    target = offered if forward else previous
    record = service_asset_record(path, state)
    if record not in pair:
        raise ValueError(f"Client service asset ownership changed before the exchange: {path}")
    _verify_public_pair(path, alternate_link, previous, offered)
    _identities(anchor, alternate_anchor, previous, offered)
    _switch_pair(path, alternate_link, previous, offered, target, public=True)
    _switch_pair(anchor, alternate_anchor, previous, offered, target)

    def unchanged():
        if service_asset_record(path, state) != record:
            raise ValueError(f"Client service asset ownership changed during the exchange: {path}")

    if record != target:
        replace_file(ownership, json.dumps(target, sort_keys=True).encode("ascii"), mode=0o600, owner=0,
                     unchanged=unchanged)
    _sync_directory(ownership.parent)
    if verify_service_asset(path, state) != target:
        raise ValueError(f"Client service asset exchange could not verify ownership: {path}")


def _changes(previous, offered):
    changes = compare_control_assets(previous, offered)
    known = {path.relative_to(previous / "share/dss").as_posix(): destination
             for path, destination in _asset_pairs(previous) if path.parent.name == "systemd"}
    optional = {"systemd/" + name for name in (*extra_units(previous), *extra_units(offered))}
    known.update({name: SYSTEMD / name.split("/", 1)[1] for name in optional})
    unsupported = [name for name in changes if name not in optional
                   and ((name not in _PLATFORM_ASSETS and name not in known)
                        or not (previous / "share/dss" / name).is_file() or not (offered / "share/dss" / name).is_file())]
    if unsupported:
        raise ValueError("Client security asset version change requires a coordinated deployment: " + ", ".join(unsupported))
    services = tuple((known[name], previous / "share/dss" / name, offered / "share/dss" / name)
                     for name in changes if name not in _PLATFORM_ASSETS)
    assets = {name: (previous / "share/dss" / name, offered / "share/dss" / name)
              for name in changes if name in _PLATFORM_ASSETS}
    return services, assets


def platform_asset_changed(current, alternate, name):
    path = "share/dss/" + name
    if name == _PAM and not all(os.path.lexists(program / path) for program in (current, alternate)):
        return name in compare_control_assets(current, alternate)
    return _source(current / path)[1] != _source(alternate / path)[1]


def _supports_layout(program, name, version):
    layout = program / "share/dss" / name
    return os.path.lexists(layout) and _source(layout)[0] == version


def check_asset_changes(current, candidate, state, *, masks=None):
    changes, assets = _changes(current, candidate)
    service_changes = (*changes, (TMPFILES, *assets[_TMPFILES])) if _TMPFILES in assets else changes
    for path, original, offered in service_changes:
        if extra_unit(path.name):
            mask = (masks or {}).get(path.name)
            verify_optional_destination(path, mask=mask, allow_public=original.is_file())
            if not original.is_file():
                check_service_asset_publication(offered, path, state)
                continue
        record = verify_service_asset(path, state)
        if record is None or not record["created"] or record["kind"] != "file":
            raise ValueError(f"cannot replace an untracked or site-owned Client service asset: {path}")
        if record["digest"] != _source(original)[1]:
            raise ValueError(f"Client service asset drifted before the release exchange: {path}")
    if _PROFILE in assets:
        _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
import sys
from pathlib import Path
from dss_client.platform.kernel_apparmor import check_profile_release
check_profile_release(*map(Path, sys.argv[1:]))
""", *assets[_PROFILE], state, timeout=70)
    if _AUDIT in assets:
        _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
import sys
from pathlib import Path
from dss_client.platform.kernel_audit import check_audit_release
check_audit_release(*map(Path, sys.argv[1:]))
""", *assets[_AUDIT], state, timeout=30)
    network_args = ("nftables-layout", b"owned-chain-v1\n")
    candidate_owned = _supports_layout(candidate, *network_args)
    if _NETWORK in assets:
        if not candidate_owned or not _supports_layout(current, *network_args):
            raise ValueError("both Client releases must support the owned nftables layout for an asset exchange")
        _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
import sys
from pathlib import Path
from dss_client.platform.network import check_network_release
check_network_release(*map(Path, sys.argv[1:]))
""", *assets[_NETWORK])
    elif (not candidate_owned and _supports_layout(current, *network_args)
          and os.path.lexists(state / "nftables-owner")):
        _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
from dss_client.platform.network import check_legacy_candidate
check_legacy_candidate()
""")
    tmpfiles_args = ("tmpfiles-layout", b"owned-shell-log-v1\n")
    tmpfiles_supported = _supports_layout(candidate, *tmpfiles_args)
    if not tmpfiles_supported and os.path.lexists(state / "tmpfiles-shell-log-owner"):
        raise ValueError("the Client candidate does not support the owned tmpfiles layout")
    if _TMPFILES in assets:
        if not tmpfiles_supported or not _supports_layout(current, *tmpfiles_args):
            raise ValueError("both Client releases must support the owned tmpfiles layout for an asset exchange")
        _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
import sys
from pathlib import Path
from dss_client.platform.tmpfiles import check_release
from dss_client.policy.snapshot import read_protected_file
check_release(*(read_protected_file(Path(path), 65536) for path in sys.argv[1:]))
""", *assets[_TMPFILES])
    bus_args = ("login-bus-layout", b"owned-login-bus-v1\n")
    bus_supported = _supports_layout(candidate, *bus_args)
    if not bus_supported and os.path.lexists(state / "login-bus-policy.json"):
        raise ValueError("the Client candidate does not support the owned login bus layout")
    if _LOGIN_BUS in assets:
        if not bus_supported or not _supports_layout(current, *bus_args):
            raise ValueError("both Client releases must support the owned login bus layout for an asset exchange")
        _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
import sys
from pathlib import Path
sys.path.insert(0, "/opt/dss/share/dss/deploy")
from user_manager import check_bus_release
check_bus_release(*map(Path, sys.argv[1:]))
""", *assets[_LOGIN_BUS], state, timeout=35)
    if _SSH in assets:
        _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
import sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).resolve().parent))
from activate import check_ssh_release
check_ssh_release(*map(Path, sys.argv[2:]))
""", __file__, *assets[_SSH], state, timeout=115)
    if _PAM in assets:
        _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
import sys
from pathlib import Path
sys.path.insert(0, "/opt/dss/share/dss/deploy")
from pam_cutover import check_pam_release
check_pam_release(*map(Path, sys.argv[1:]))
""", *assets[_PAM], state, timeout=35)


def verify_service_syntax(current, candidate):
    changed = []
    changes, _ = _changes(current, candidate)
    for destination, previous, offered in changes:
        if extra_unit(destination.name):
            if previous.is_file():
                verify_extra_unit(_source(previous)[0])
            if offered.is_file():
                verify_extra_unit(_source(offered)[0])
                changed.append(offered)
            continue
        if _unit_scope(_source(previous)[0]) != _unit_scope(_source(offered)[0]):
            raise ValueError(f"Client service dependencies or boot scope changed: {destination}")
        changed.append(offered)
    if changed:
        _command("/usr/bin/systemd-analyze", "verify", *changed, timeout=30)


def _unit_scope(data):
    section = b""
    lines = []
    for line in data.splitlines():
        text = line.strip()
        if text.endswith(b"\\"):
            raise ValueError("Client service unit line continuations require a coordinated deployment")
        if text.startswith(b"[") and text.endswith(b"]"):
            section = text
        elif section in (b"[Unit]", b"[Install]") and text and not text.startswith((b"#", b";")):
            lines.append((section, line))
    return lines


def apply_asset_changes(previous, offered, state, transaction, *, forward, masks=None):
    changes, assets = _changes(previous, offered)
    if _PROFILE in assets:
        from dss_client.platform.kernel_apparmor import apply_profile_release

        apply_profile_release(*assets[_PROFILE], state, transaction, forward=forward)
    if _AUDIT in assets:
        from dss_client.platform.kernel_audit import apply_audit_release

        apply_audit_release(*assets[_AUDIT], state, transaction, forward=forward)
    if _NETWORK in assets:
        from dss_client.platform.network import apply_network_release

        apply_network_release(*assets[_NETWORK], forward=forward)
    if _TMPFILES in assets:
        from dss_client.platform.tmpfiles import apply_release

        old, new = assets[_TMPFILES]
        previous, offered = _source(old)[0], _source(new)[0]
        select_service_asset(TMPFILES, state, transaction, old, new, forward=forward)
        apply_release(previous, offered, forward=forward)
    if _LOGIN_BUS in assets:
        from user_manager import apply_bus_release

        apply_bus_release(*assets[_LOGIN_BUS], state, transaction, forward=forward)
    if _PAM in assets:
        from pam_cutover import apply_pam_release

        apply_pam_release(*assets[_PAM], state, transaction, forward=forward)
    for path, old, new in changes:
        if extra_unit(path.name):
            verify_optional_destination(path, mask=(masks or {}).get(path.name), allow_public=True)
        if extra_unit(path.name) and (not old.is_file() or not new.is_file()):
            selected = new if forward else old
            if selected.is_file():
                restore_service_asset(selected, path, state)
            else:
                remove_service_asset(path, state)
                if os.path.lexists(path):
                    raise ValueError(f"the optional Client unit was not removed: {path}")
        else:
            select_service_asset(path, state, transaction, old, new, forward=forward)
    if changes:
        systemctl("daemon-reload")


def verify_removed_units(current, alternate):
    selected = set(extra_units(current))
    for name in selected:
        verify_optional_destination(SYSTEMD / name, allow_public=True)
    for name in set(extra_units(alternate)) - selected:
        path = SYSTEMD / name
        fields = _unit_fields(name, *_PROPERTIES)
        verify_unit(name, path, fields, stopped=True)
        if os.path.lexists(path) or fields.get("LoadState") != "not-found":
            raise ValueError(f"the removed Client unit still has a public entry or active definition: {path}")
