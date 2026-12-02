"""Test the source installation entry point and its retained wheelhouse."""

import hashlib
import importlib
from pathlib import Path

import pytest


@pytest.fixture
def install(monkeypatch, tmp_path):
    deploy = Path(__file__).resolve().parents[1] / "deploy"
    monkeypatch.syspath_prepend(str(deploy))
    module = importlib.import_module("install")
    monkeypatch.setattr(module, "STATE", tmp_path / "install-state")
    monkeypatch.setattr(module.preflight, "_require_platform", lambda: None)
    monkeypatch.setattr(module.preflight, "_protected_directories", lambda *_args: None)
    return module


def test_source_prepare_uses_the_same_wheels_after_interruption(install, monkeypatch):
    builds, prepared = [], []
    filename = "limited_shell-0.12.0rc1-py3-none-any.whl"

    def build(_program, *args, **_options):
        output = Path(args[args.index("--wheel-dir") + 1])
        output.mkdir(exist_ok=True)
        (output / filename).write_bytes(b"built wheel")
        builds.append(output)

    def prepare(args):
        prepared.append(args.wheelhouse)
        if len(prepared) == 1:
            raise ValueError("interrupted prepare")

    monkeypatch.setattr(install, "_source_build_python", lambda _directory: "/usr/bin/python3")
    monkeypatch.setattr(install, "_command", build)
    monkeypatch.setattr(install, "prepare", prepare)
    monkeypatch.setattr(install.preflight, "inspect_wheels", lambda _path: None)
    monkeypatch.setattr(install.preflight, "resolve_wheelhouse", lambda _wheels: None)
    args = ["--prepare", "--from-source"]
    assert install.main(args) == 1
    assert install.main(args) == 0
    assert len(builds) == 1
    assert prepared[0] == prepared[1]
    assert prepared[0].parent == install.STATE
    digest = hashlib.sha256(b"built wheel").hexdigest()
    assert (prepared[0] / "SHA256SUMS").read_text() == f"{digest}  {filename}\n"


def test_failed_source_build_never_reaches_prepare(install, monkeypatch):
    def build(_program, *args, **_options):
        output = Path(args[args.index("--wheel-dir") + 1])
        output.mkdir(exist_ok=True)
        (output / "partial.whl").touch()
        raise ValueError("build failed")

    monkeypatch.setattr(install, "_source_build_python", lambda _directory: "/usr/bin/python3")
    monkeypatch.setattr(install, "_command", build)
    monkeypatch.setattr(install, "prepare", lambda _args: pytest.fail("prepare ran after a failed build"))
    assert install.main(["--prepare", "--from-source"]) == 1
    assert not list(install.STATE.rglob("*.whl"))
    with pytest.raises(SystemExit) as rejected:
        install.main(["--preview", "--from-source"])
    assert rejected.value.code == 2


def test_jammy_source_build_uses_private_pip_with_the_system_python(install, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(install.sys, "version_info", (3, 10, 12))
    monkeypatch.setattr(install, "_command", lambda program, *args, **kwargs: calls.append((program, args)))
    python = install._source_build_python(tmp_path)
    assert calls[0] == ("/usr/bin/python3", ("-I", "-B", "-m", "venv", tmp_path / "build"))
    assert python == tmp_path / "build/bin/python"
    assert calls[1][0] == python and "pip>=23" in calls[1][1]
