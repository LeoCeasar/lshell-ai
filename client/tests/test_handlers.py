"""Bounded read-only handlers and resource identity checks."""

import json
import struct

import pytest

from dss_client.handlers.docker import DockerReads
from dss_client.handlers.gpu import GPU_COMMANDS
from dss_client.handlers.http import HealthEndpoint, HealthReads
from dss_client.handlers.system import SYSTEM_COMMANDS, kernel_result
from dss_client.native_guard.runner import Capture
from dss_shared.policy import Constraints, PolicyError


CID = "a" * 64


def packet(channel, data):
    return struct.pack("!B3xI", channel, len(data)) + data


def fake_engine(path, *, limit, deadline):
    if path == "/v1.44/containers/sample/json":
        return json.dumps({
            "Id": CID, "Name": "/sample", "State": {"Status": "running", "Running": True},
            "Config": {"Tty": False, "Env": ["PASSWORD=synthetic-secret"]},
            "HostConfig": {"Privileged": True},
        }).encode(), False
    assert path.startswith(f"/v1.44/containers/{CID}/logs?")
    assert "follow=0" in path and "details=0" in path and "tail=2" in path
    return packet(1, b"ready\n") + packet(2, b"recovering\n"), False


def test_docker_resolves_complete_id_and_only_returns_reviewed_inspect_fields():
    docker = DockerReads(fake_engine)
    limits = Constraints({"containers": ["sample"], "max_lines": 2})
    inspected = docker.inspect(None, {"container": "sample"}, limits)
    assert inspected.fields == {
        "id": CID, "name": "sample", "state": "running", "running": True,
    }
    assert "synthetic-secret" not in str(inspected)
    logs = docker.logs(None, {"container": "sample", "tail": 20}, limits)
    assert logs.argv[:2] == ("docker.logs", CID)
    assert logs.stdout == "ready\n" and logs.stderr == "recovering\n"


def test_docker_denies_out_of_scope_names_and_wrong_canonical_lookups():
    calls = []

    def wrong(path, **options):
        calls.append(path)
        return json.dumps({
            "Id": CID, "Name": "/other", "State": {"Status": "running", "Running": True},
        }).encode(), False

    docker = DockerReads(wrong)
    scope = Constraints({"containers": ["sample"]})
    with pytest.raises(PolicyError):
        docker.inspect(None, {"container": "other"}, scope)
    assert calls == []
    with pytest.raises(PolicyError, match="different container identity"):
        docker.inspect(None, {"container": "sample"}, scope)
    assert calls == ["/v1.44/containers/sample/json"]


def test_health_is_ip_pinned_and_suppresses_redirect_paths_and_bodies():
    endpoint = HealthEndpoint("127.0.0.1", 8080, "/health")
    called = []
    health = HealthReads({"model": endpoint}, lambda target, **opts: called.append(target) or 302)
    scope = Constraints({"services": ["model"]})
    with pytest.raises(PolicyError):
        health.check(None, {"service": "unconfigured"}, scope)
    assert called == []
    result = health.check(None, {"service": "model"}, scope)
    assert result.fields == {"service": "model", "status": 302, "healthy": False}
    assert called == [endpoint]
    for bad in (("example.test", 443, "/health"), ("127.0.0.1", 8080, "//health")):
        with pytest.raises(PolicyError):
            HealthEndpoint(*bad)


def test_reviewed_system_gpu_templates_and_bounded_kernel_tail():
    assert SYSTEM_COMMANDS["system.memory"] == ("/usr/bin/free", "-h")
    assert GPU_COMMANDS["gpu.status"][0] == "/usr/bin/nvidia-smi"
    assert all("reset" not in arg and "set" not in arg for arg in GPU_COMMANDS["gpu.status"])
    result = kernel_result(("/usr/bin/dmesg",), Capture(0, "old\ngood\nlast\n", "", False, False), 2)
    assert result.stdout == "good\nlast\n"
    assert result.truncated


def test_unfinished_lines_are_omitted_before_any_redaction_or_release():
    result = kernel_result(
        ("/usr/bin/dmesg",), Capture(-9, "safe line\npartial secret", "other fragment", True, False), 10,
    )
    assert result.stdout == "safe line\n" and not result.stderr
    def fetch(path, **options):
        if "/logs?" in path:
            return packet(1, b"ready\npartial secret"), True
        return fake_engine(path, **options)
    docker = DockerReads(fetch)
    captured = docker.logs(None, {"container": "sample"}, Constraints({"containers": ["sample"]}))
    assert captured.stdout == "ready\n" and captured.truncated
