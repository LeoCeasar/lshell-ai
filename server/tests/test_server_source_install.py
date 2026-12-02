"""Test image selection for a Server installation from source."""

import importlib.util
from contextlib import nullcontext
from pathlib import Path
from subprocess import CalledProcessError

import pytest


@pytest.fixture
def lifecycle(monkeypatch):
    path = Path(__file__).resolve().parents[1] / "deploy/lifecycle.py"
    spec = importlib.util.spec_from_file_location("dss_server_deploy_lifecycle", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "_protected_content", lambda *_args: None)
    monkeypatch.setattr(module, "_lock", lambda _key: nullcontext())
    return module


@pytest.mark.parametrize("conflict", [False, True])
def test_source_install_keeps_the_built_id_and_protects_an_existing_tag(lifecycle, monkeypatch, tmp_path, conflict):
    center = "sha256:" + "a" * 64
    ingress = "sha256:" + "b" * 64
    references = {"center": "dss-test-center:local", "ingress": "nginx:stable-alpine"}
    images = {center: center}
    if conflict:
        images[references["center"]] = "sha256:" + "c" * 64
    calls = []

    def image_id(reference):
        if reference not in images:
            raise CalledProcessError(1, "docker image inspect")
        return images[reference]

    def run(command, **_options):
        calls.append(command[1])
        if command[1] == "build":
            Path(command[command.index("--iidfile") + 1]).write_text(center + "\n")
        elif command[1] == "pull":
            images[command[-1]] = ingress
        elif command[1:3] == ["image", "tag"]:
            images[command[-1]] = command[-2]

    monkeypatch.setattr(lifecycle, "_image_id", image_id)
    monkeypatch.setattr(lifecycle.subprocess, "run", run)
    if conflict:
        with pytest.raises(ValueError, match="image tag already names a different image"):
            lifecycle._build_source_images(references, tmp_path)
        assert calls == ["build"]
    else:
        assert lifecycle._build_source_images(references, tmp_path) == {"center": center, "ingress": ingress}
        assert images[references["center"]] == center
        assert calls == ["build", "image", "pull"]
