"""Create two disposable containers and run the actual Docker restart acceptance test."""

import json
import secrets
import subprocess
from time import monotonic, sleep


IMAGE = "lshell-dss-p0-ssh:latest"


def _docker(*args, capture=True, check=True):
    return subprocess.run(["docker", *args], text=True, capture_output=capture, timeout=90, check=check)


def main():
    tag = "dss-t06-" + secrets.token_hex(5)
    volume, proxy = tag + "-socket", tag + "-proxy"
    try:
        label = ["--label", "org.dss.fixture=" + tag]
        mounted = ["--mount", f"type=volume,source={volume},target=/run/dss-engine"]
        _docker("volume", "create", *label, volume)
        targets = {}
        for style in ("direct", "manual"):
            name = f"{tag}-{style}"
            result = _docker("create", "--network", "none", *label, "--name", name,
                             "--entrypoint", "/usr/bin/sleep", IMAGE, "600")
            full_id = result.stdout.strip()
            targets[name] = full_id
            _docker("start", full_id)
        data = json.dumps(targets)
        _docker("run", "--detach", "--network", "none", *label, "--name", proxy, *mounted,
                "--mount", "type=bind,source=/var/run/docker.sock,target=/run/engine.sock,readonly",
                "--env", "DSS_RESTART_TARGETS=" + data, "--entrypoint", "/usr/bin/python3", IMAGE,
                "/src/tests/e2e/restart_engine_proxy.py")
        deadline = monotonic() + 5
        while _docker("exec", proxy, "test", "-S", "/run/dss-engine/docker.sock", check=False).returncode:
            if monotonic() >= deadline:
                raise RuntimeError("restricted Docker fixture did not start")
            sleep(0.05)
        _docker("run", "--rm", "--init", "--network", "none",
                *label, *mounted, "--env", "DSS_P0_FIXTURE=1", "--env", "DSS_RESTART_TARGETS=" + data,
                IMAGE, "python3", "-m", "pytest", "-q", "tests/e2e/test_docker_restart.py", capture=False)
    finally:
        created = _docker("ps", "--all", "--quiet", "--filter", "label=org.dss.fixture=" + tag, check=False)
        if created.returncode == 0 and created.stdout.strip():
            _docker("rm", "-f", *created.stdout.split(), check=False)
        owned = _docker("volume", "inspect", "--format", '{{index .Labels "org.dss.fixture"}}', volume, check=False)
        if owned.returncode == 0 and owned.stdout.strip() == tag:
            _docker("volume", "rm", volume, check=False)


if __name__ == "__main__":
    main()
