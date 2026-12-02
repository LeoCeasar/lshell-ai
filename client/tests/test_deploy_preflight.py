"""Read-only Client installation checks and candidate construction."""

import hashlib
import importlib.util
import subprocess
import sys
from pathlib import Path
import os

import pytest


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = (ROOT / "security/sshd/devops.conf").read_text()


def test_release_template_can_change_only_dedicated_ssh_keepalive(preflight):
    candidate = TEMPLATE.replace("ClientAliveInterval 300", "ClientAliveInterval 240")
    assert preflight.verify_ssh_template_exchange(TEMPLATE, candidate) == ("300", "240")
    assert preflight.verify_ssh_template_exchange(candidate, TEMPLATE) == ("240", "300")
    with pytest.raises(ValueError, match="outside the supported keepalive"):
        preflight.verify_ssh_template_exchange(TEMPLATE, candidate.replace("PermitUserRC no", "PermitUserRC yes"))
    with pytest.raises(ValueError, match="invalid DSS SSH keepalive"):
        preflight.verify_ssh_template_exchange(TEMPLATE, candidate.replace("ClientAliveInterval 240", "ClientAliveInterval 0"))


@pytest.fixture
def preflight():
    spec = importlib.util.spec_from_file_location("dss_deploy_preflight", ROOT / "deploy/preflight.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_preflight_can_load_only_its_ssh_renderer_before_installation():
    script = """
import sys
sys.path.insert(0, sys.argv[1])
import preflight
assert str(preflight.CLIENT / 'src') not in sys.path
assert callable(preflight.render_devops_rules)
assert preflight.render_devops_rules.__module__ == 'dss_install_shell_integration'
"""
    # The deployment starts without DSS installed even when the test environment has it installed.
    reply = subprocess.run([sys.executable, "-I", "-S", "-c", script, str(ROOT / "deploy")],
                           capture_output=True, text=True, check=False)
    assert reply.returncode == 0, reply.stderr


def test_candidate_preserves_unrelated_rules_and_replaces_only_owned_block(preflight):
    original = b"Include /etc/ssh/sshd_config.d/*.conf\n\n# preserve\nMatch User aiops\n    MaxSessions 4\n"
    network = ("10.14.0.0/24", "fd01::/64")
    initial = preflight.candidate_sshd(original, TEMPLATE, network)
    assert initial.startswith(original)
    assert b"Address *,!10.14.0.0/24,!fd01::/64" in initial
    assert initial.count(b"# BEGIN DSS devops") == 1
    assert preflight.candidate_sshd(initial, TEMPLATE, network) == initial
    with_tail = initial + b"Match User other\n    PermitTTY no\n"
    replacement = preflight.candidate_sshd(with_tail, TEMPLATE, ("10.15.0.0/24",), allow_password=True)
    assert replacement.startswith(original)
    assert replacement.endswith(b"Match User other\n    PermitTTY no\n")
    assert b"AuthenticationMethods publickey password" in replacement
    assert b"10.14.0.0" not in replacement
    for markers in (b"# BEGIN DSS devops\n", b"# END DSS devops\n", initial + initial):
        with pytest.raises(ValueError, match="DSS SSH block"):
            preflight.candidate_sshd(original + markers, TEMPLATE, network)
    for unrelated in (b"Match User fixtureadmin\n", b"Match=User fixtureadmin\n", b"Include=/tmp/elsewhere\n"):
        altered = initial.replace(b"Match User devops\n", b"Match User devops\n" + unrelated)
        with pytest.raises(ValueError, match="DSS SSH block"):
            preflight.candidate_sshd(altered, TEMPLATE, network)


def test_preview_probes_each_allowed_network_and_their_boundaries(preflight):
    probes = dict(preflight.source_probes(("192.168.0.0/16", "10.7.0.0/24", "fd01::/64")))
    assert probes["192.168.0.0"] and probes["192.168.255.255"] and probes["10.7.0.0"] and probes["fd01::"]
    assert not probes["192.167.255.255"] and not probes["10.7.1.0"] and not probes["fd01:0:0:1::"]
    with pytest.raises(ValueError, match="specific"):
        preflight.source_probes(("0.0.0.0/0",))


PROFILE = """forcecommand none
subsystem sftp /usr/lib/openssh/sftp-server
pubkeyauthentication yes
passwordauthentication no
authenticationmethods publickey
kbdinteractiveauthentication no
permitemptypasswords no
permittty yes
permituserrc no
permituserenvironment no
disableforwarding yes
permittunnel no
maxsessions 1
clientaliveinterval 300
clientalivecountmax 1
loglevel VERBOSE
usepam yes
"""


def test_profile_requires_explicit_source_denial_and_safe_execution(preflight):
    preflight.check_devops_profile(PROFILE, allowed=True)
    forced = PROFILE.replace("forcecommand none", "forcecommand /opt/dss/bin/dss-shell --ssh-session")
    preflight.check_devops_profile(forced, allowed=True)
    preflight.check_devops_profile(PROFILE + "denyusers devops\n", allowed=False)
    for before, after in (("disableforwarding yes", "disableforwarding no"),
                          ("forcecommand none", "forcecommand /bin/sh"),
                          ("/usr/lib/openssh/sftp-server", "internal-sftp"),
                          ("permituserenvironment no", "permituserenvironment yes"),
                          ("usepam yes", "usepam no"),
                          ("maxsessions 1", "maxsessions 5")):
        with pytest.raises(ValueError):
            preflight.check_devops_profile(PROFILE.replace(before, after), allowed=True)
    with pytest.raises(ValueError, match="source denial"):
        preflight.check_devops_profile(PROFILE, allowed=False)
    with pytest.raises(ValueError, match="allowed source"):
        preflight.check_devops_profile(PROFILE + "denyusers devops\n", allowed=True)
    with pytest.raises(ValueError, match="AllowUsers"):
        preflight.check_devops_profile(PROFILE + "allowusers devop[s]\n", allowed=True)
    preflight.check_devops_profile(PROFILE + "allowusers devop?\n", allowed=True)


def test_manifest_rejects_unpinned_lshell_and_changes_or_extra_artifacts(preflight, tmp_path):
    directory = tmp_path.resolve()
    wheel_names = ["dss_client-0.1.0-py3-none-any.whl", "dss_shared-0.1.0-py3-none-any.whl",
                   "limited_shell-0.12.0rc1-py3-none-any.whl"]

    def write_release(names):
        for wheel in directory.glob("*.whl"):
            wheel.unlink()
        for name in names:
            (directory / name).write_bytes(b"release fixture")
        manifest = "".join(f"{hashlib.sha256((directory / name).read_bytes()).hexdigest()}  {name}\n" for name in names)
        (directory / "SHA256SUMS").write_text(manifest, encoding="ascii")

    write_release(wheel_names)
    assert [item.name for item in preflight.inspect_wheels(directory, owner=os.geteuid())] == wheel_names
    (directory / wheel_names[0]).write_bytes(b"modified")
    with pytest.raises(ValueError, match="checksum"):
        preflight.inspect_wheels(directory, owner=os.geteuid())
    write_release(wheel_names)
    (directory / "extra-1.0-py3-none-any.whl").touch()
    with pytest.raises(ValueError, match="manifest"):
        preflight.inspect_wheels(directory, owner=os.geteuid())
    write_release([*wheel_names[:2], "limited_shell-0.12.0-py3-none-any.whl"])
    with pytest.raises(ValueError, match="pinned lshell"):
        preflight.inspect_wheels(directory, owner=os.geteuid())


def test_ssh_preview_keeps_candidate_ephemeral_and_checks_existing_profiles(preflight, tmp_path, monkeypatch):
    config = tmp_path.resolve() / "sshd_config"
    config.write_text("Include /etc/ssh/sshd_config.d/*.conf\n")
    original = config.read_bytes()
    candidates = set()

    def run_sshd(*args):
        from subprocess import CompletedProcess

        active = Path(args[args.index("-f") + 1])
        candidate = active != config
        if candidate:
            candidates.add(active)
        if args[0] == "-t":
            return CompletedProcess([], 0, "", "")
        if "host=localhost" in args[-1]:
            return CompletedProcess([], 0, "port 22\n")
        values = dict(field.split("=", 1) for field in args[-1].split(","))
        if values["user"] == "devops":
            self_denial = candidate and values["addr"] != "127.0.0.1"
            return CompletedProcess([], 0, PROFILE + ("denyusers devops\n" if self_denial else ""))
        if candidate and values["user"] == "aiops" and drift:
            return CompletedProcess([], 0, "maxsessions 1\n")
        return CompletedProcess([], 0, "maxsessions 4\n")

    monkeypatch.setattr(preflight, "_sshd", run_sshd)
    drift = False
    candidate = preflight.inspect_ssh(config, ("127.0.0.1/32",), controls=("root", "aiops"))
    assert candidate.startswith(original) and config.read_bytes() == original
    assert candidates and all(not item.exists() for item in candidates)
    drift = True
    with pytest.raises(ValueError, match="SSH profile would change for aiops"):
        preflight.inspect_ssh(config, ("127.0.0.1/32",), controls=("root", "aiops"))
    assert config.read_bytes() == original


def test_sudo_query_distinguishes_known_denial_from_unknown_policy(preflight):
    from subprocess import CompletedProcess

    assert preflight._sudo_denied(CompletedProcess([], 1, "", "User devops is not allowed to run sudo on fixture.\n"))
    assert preflight._sudo_denied(CompletedProcess([], 0, "User devops is not allowed to run sudo on fixture.\n", ""))
    assert not preflight._sudo_denied(CompletedProcess([], 0, "(ALL) ALL", ""))
    assert not preflight._sudo_denied(CompletedProcess([], 1, "", "sudo: unable to load sudoers policy"))


def test_offline_dependency_resolution_rejects_direct_references(preflight, tmp_path, monkeypatch):
    from zipfile import ZipFile

    path = tmp_path / "fixture-1.0-py3-none-any.whl"
    with ZipFile(path, "w") as wheel:
        wheel.writestr("fixture-1.0.dist-info/METADATA", "Name: fixture\nRequires-Dist: other @ https://example.invalid/a.whl\n")

    def must_not_run(*_args, **_kwargs):
        pytest.fail("pip should not receive direct URL dependencies")

    monkeypatch.setattr(preflight, "_run", must_not_run)
    with pytest.raises(ValueError, match="direct dependency source"):
        preflight.resolve_wheelhouse([path])


def test_offline_resolution_has_its_own_bounded_timeout(preflight, tmp_path, monkeypatch):
    from zipfile import ZipFile

    path = tmp_path / "fixture-1.0-py3-none-any.whl"
    with ZipFile(path, "w") as wheel:
        wheel.writestr("fixture-1.0.dist-info/METADATA", "Name: fixture\n")
    calls = []

    def run(args, *, timeout, **_options):
        calls.append((args, timeout))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(preflight.subprocess, "run", run)
    preflight.resolve_wheelhouse([path])
    preflight._run(preflight.SSHD, "-t")
    assert "download" in calls[0][0] and "--no-index" in calls[0][0] and "--only-binary=:all:" in calls[0][0]
    assert [timeout for _args, timeout in calls] == [60, 10]


def test_installation_digest_works_without_python311_file_digest(preflight, monkeypatch, tmp_path):
    monkeypatch.delattr(preflight.hashlib, "file_digest", raising=False)
    wheel = tmp_path / "example.whl"
    data = b"wheel contents" * 100000
    wheel.write_bytes(data)
    with wheel.open("rb") as stream:
        assert preflight.file_sha256(stream) == hashlib.sha256(data).hexdigest()
