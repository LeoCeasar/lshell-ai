"""The stock lshell adapter can only launch the fixed DSS CLI."""

import os

import pytest

from dss_client.shell import session_command


def test_routes_the_fixed_cli_with_literal_arguments(monkeypatch):
    calls = []
    monkeypatch.setattr(os, "execv", lambda path, argv: calls.append((path, argv)))
    session_command.main(["-c", "/opt/dss/bin/dssctl api health 'test service'"])
    assert calls == [("/opt/dss/bin/dssctl", ["/opt/dss/bin/dssctl", "api", "health", "test service"])]


@pytest.mark.parametrize("arguments", [[], ["-c", ""], ["-c", "/usr/bin/df -h"],
                                        ["-c", "/opt/dss/bin/dssctl 'incomplete"], ["-i"]])
def test_rejects_non_cli_requests(monkeypatch, arguments):
    monkeypatch.setattr(os, "execv", lambda *_args: pytest.fail("unexpected execution"))
    assert session_command.main(arguments) == 126
