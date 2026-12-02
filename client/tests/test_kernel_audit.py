"""Only a correlated denied connect event qualifies as audit evidence."""

import socket
import struct
from types import SimpleNamespace

import pytest

from dss_shared.policy import PolicyError


def test_denied_connect_evidence_requires_matching_event_identity_and_path():
    from dss_client.platform.audit_evidence import saw_denied_connect

    address = (struct.pack("=H", socket.AF_UNIX) + b"/run/dss/admin.sock\0").hex()
    syscall = "type=SYSCALL msg=audit(120.135:90): success=no exit=-13 pid=741 uid=1010 key=\"dss_ipc_denied\""
    sockaddr = f"type=SOCKADDR msg=audit(120.135:90): saddr={address}"
    event = syscall + "\n" + sockaddr
    expected = dict(pid=741, uid=1010, error=13, earliest_ms=120000, path="/run/dss/admin.sock")
    assert saw_denied_connect(event, **expected)
    assert not saw_denied_connect(event.replace("uid=1010", "uid=1110"), **expected)
    assert not saw_denied_connect(event.replace("success=no", "success=yes"), **expected)
    assert not saw_denied_connect(event.replace("120.135", "119.999"), **expected)
    assert not saw_denied_connect(syscall + "\n" + sockaddr.replace(":90)", ":91)"), **expected)
    assert not saw_denied_connect(event, **{**expected, "path": "/run/dss/broker.sock"})


def test_kernel_audit_rules_cover_compat_connect_and_canonical_listing():
    from dss_client.platform.kernel_audit import KEY, expected_rules, rule_identity

    arm = expected_rules(1040, "aarch64")
    assert len(arm) == 4
    assert all("uid=1040" in rule and KEY in rule and "connect" in rule for rule in arm)
    x86 = expected_rules(1040, "x86_64")
    assert len(x86) == 6
    assert all("socketcall" in rule and "a0=3" in rule and "arch=b32" in rule for rule in x86[-2:])
    actual = f"-a always,exit -F arch=b64 -S connect -F uid=1040 -F exit=-EACCES -F key={KEY}"
    assert rule_identity(actual.split()) == rule_identity(arm[0])


def test_release_audit_template_cannot_drop_or_expand_mandatory_coverage():
    from dss_client.platform import kernel_audit as audit

    original = audit._serialize(audit.expected_rules("@UID@", "aarch64"))
    candidate = original.replace(b" -k ", b" -F success=0 -k ", 1)
    rendered = audit._release_rules(candidate, 1040, "x86_64")
    assert len(rendered) == 6
    assert "success=0" in rendered[0]
    assert all("uid=1040" in rule and audit.KEY in rule for rule in rendered)
    assert rendered[-2:] == audit.expected_rules(1040, "x86_64")[-2:]
    for invalid in (original.split(b"\n", 1)[1], original + b"-D\n",
                    original.replace(b"uid=@UID@", b"uid=0", 1),
                    original.replace(b"connect", b"bind", 1),
                    original.replace(b" -k ", b" -F success=1 -k ", 1)):
        with pytest.raises(PolicyError, match="audit.*template"):
            audit._release_rules(invalid, 1040, "aarch64")


def test_rule_switch_resumes_after_adding_the_new_rule(monkeypatch):
    from dss_client.platform import kernel_audit as audit

    prior = audit.expected_rules(1040, "aarch64")
    next_rules = [(*prior[0][:-2], "-F", "success=0", *prior[0][-2:]), *prior[1:]]
    live = {audit.rule_identity(rule) for rule in prior}
    operations = []
    monkeypatch.setattr(audit, "_list_rules", lambda: list(live))
    monkeypatch.setattr(audit, "_audit_state", lambda: (1, 0))

    def auditctl(program, verb, *options):
        assert program == audit.AUDITCTL and verb in ("-a", "-d")
        operations.append(verb)
        rule = audit.rule_identity(("-a", *options))
        if verb == "-a":
            live.add(rule)
            if len(operations) == 1:
                raise InterruptedError("stopped after kernel accepted the new rule")
        else:
            live.remove(rule)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(audit, "_run", auditctl)
    with pytest.raises(InterruptedError):
        audit._select_live_rules(prior, next_rules, forward=True)
    assert live == {audit.rule_identity(rule) for rule in (*prior, *next_rules)}
    audit._select_live_rules(prior, next_rules, forward=True)
    assert operations == ["-a", "-d"] and live == {audit.rule_identity(rule) for rule in next_rules}
    audit._select_live_rules(prior, next_rules, forward=False)
    assert operations == ["-a", "-d", "-a", "-d"] and live == {audit.rule_identity(rule) for rule in prior}


def test_rule_switch_refuses_a_locked_or_unrecognized_kernel(monkeypatch):
    from dss_client.platform import kernel_audit as audit

    prior = audit.expected_rules(1040, "aarch64")
    next_rules = [(*prior[0][:-2], "-F", "success=0", *prior[0][-2:]), *prior[1:]]
    live = [audit.rule_identity(rule) for rule in prior]
    monkeypatch.setattr(audit, "_list_rules", lambda: live.copy())
    monkeypatch.setattr(audit, "_audit_state", lambda: (2, 0))
    monkeypatch.setattr(audit, "_run", lambda *_a, **_kw: pytest.fail("modified the kernel"))
    with pytest.raises(PolicyError, match="locked"):
        audit._select_live_rules(prior, next_rules, forward=True)
    live.append(audit.rule_identity(audit.expected_rules(1100, "aarch64")[0]))
    with pytest.raises(PolicyError, match="outside the verified"):
        audit._select_live_rules(prior, next_rules, forward=True)


def test_release_precheck_refuses_unowned_rules_or_immutable_changes(tmp_path, monkeypatch):
    from dss_client.platform import kernel_audit as audit

    state = tmp_path / "state"
    previous, offered = tmp_path / "previous", tmp_path / "offered"
    source = audit._serialize(audit.expected_rules("@UID@", "aarch64"))
    previous.write_bytes(source)
    offered.write_bytes(source.replace(b" -k ", b" -F success=0 -k ", 1))
    monkeypatch.setattr(audit, "controlled_account", lambda: SimpleNamespace(pw_uid=1040))
    monkeypatch.setattr(audit.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(audit, "require_dedicated_uid", lambda _account: None)
    monkeypatch.setattr(audit, "require_executable", lambda _path: None)
    monkeypatch.setattr(audit, "read_protected_file", lambda path, _limit: path.read_bytes())

    def unowned(*_args):
        raise ValueError("site-owned rules")

    monkeypatch.setattr(audit, "_verify_owned", unowned, raising=False)
    with pytest.raises(ValueError, match="site-owned rules"):
        audit.check_audit_release(previous, offered, state)

    monkeypatch.setattr(audit, "_verify_owned", lambda *_args: None)
    monkeypatch.setattr(audit, "_list_rules", lambda: [
        audit.rule_identity(rule) for rule in audit.expected_rules(1040, "aarch64")
    ])
    monkeypatch.setattr(audit, "_audit_state", lambda: (2, 0))
    with pytest.raises(PolicyError, match="locked"):
        audit.check_audit_release(previous, offered, state)


def test_release_refuses_site_rules_that_could_take_precedence(monkeypatch):
    from dss_client.platform import kernel_audit as audit

    site = "-a always,exit -F arch=b64 -S connect -F uid=1040 -F key=site_ipc"
    original = [" ".join(rule) for rule in audit.expected_rules(1040, "aarch64")]
    full_listing = [*original, site.replace("uid=1040", "uid=0"),
                    "-a always,exit -F arch=b64 -S bind -F key=site_bind",
                    "-w /etc/hostname -p wa -k site_file"]
    monkeypatch.setattr(audit, "_run", lambda *_: SimpleNamespace(returncode=0, stdout="\n".join(full_listing)))
    audit._verify_site_precedence(1040, "aarch64")
    with monkeypatch.context() as patch:
        patch.setattr(audit, "_site_rule_lines", lambda: [("pending.rules", site.encode())])
        with pytest.raises(PolicyError, match="overlapping site audit rule"):
            audit._verify_site_precedence(1040, "aarch64")
        patch.setattr(audit, "_site_rule_lines", lambda: [
            ("unqualified.rules", b"-a always,exit -S bind -F key=site_without_abi"),
        ])
        with pytest.raises(PolicyError, match="overlapping site audit rule"):
            audit._verify_site_precedence(1040, "x86_64")
        patch.setattr(audit, "_site_rule_lines", lambda: [("octal.rules", site.replace("1040", "02020").encode())])
        with pytest.raises(PolicyError, match="overlapping site audit rule"):
            audit._verify_site_precedence(1040, "x86_64")
        patch.setattr(audit, "_site_rule_lines", lambda: [("attached.rules", site.replace("-a ", "-a", 1).encode())])
        with pytest.raises(PolicyError, match="could not interpret"):
            audit._verify_site_precedence(1040, "x86_64")
        patch.setattr(audit, "_site_rule_lines", lambda: [("unrecognized.rules", b"No rules")])
        with pytest.raises(PolicyError, match="could not interpret"):
            audit._verify_site_precedence(1040, "x86_64")
    full_listing.append(site)
    with pytest.raises(PolicyError, match="overlapping site audit rule"):
        audit._verify_site_precedence(1040, "aarch64")


def test_release_refuses_a_second_persistent_owner_of_the_dss_key(tmp_path, monkeypatch):
    from dss_client.platform import kernel_audit as audit

    managed = tmp_path / "40-dss-client.rules"
    source = audit._serialize(audit.expected_rules(1040, "aarch64"))
    managed.write_bytes(source)
    site = tmp_path / "70-site.rules"
    site.write_bytes(b"# dss_ipc_denied appears in a comment only\n-w /etc/hostname -p wa -k site_file\n")
    monkeypatch.setattr(audit, "RULES_FILE", managed)
    monkeypatch.setattr(audit, "read_protected_file", lambda path, _limit: path.read_bytes())
    audit._verify_site_rule_files()
    for key in (b"-F key=dss_ipc_denied", b"-kdss_ipc_denied"):
        site.write_bytes(source.replace(b"-k dss_ipc_denied", key))
        with pytest.raises(PolicyError, match="site.*reserved DSS audit key"):
            audit._verify_site_rule_files()
    assert site.exists() and managed.read_bytes() == source


@pytest.mark.parametrize(("failure", "message"), [
    ("load", "could not load"), ("proof", "proof failed"), ("drift", "live DSS audit rules differ"),
])
def test_an_unverified_install_does_not_publish_persistent_rules(monkeypatch, failure, message):
    from contextlib import nullcontext

    from dss_client.platform import kernel_audit as audit

    account = SimpleNamespace(pw_uid=1040)
    live = []
    monkeypatch.setattr(audit.os, "getuid", lambda: 0)
    monkeypatch.setattr(audit.os, "geteuid", lambda: 0)
    monkeypatch.setattr(audit.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(audit, "controlled_account", lambda: account)
    monkeypatch.setattr(audit, "require_dedicated_uid", lambda _account: None)
    monkeypatch.setattr(audit, "require_executable", lambda _path: None)
    monkeypatch.setattr(audit, "PublicationGate",
                        lambda: SimpleNamespace(writer=nullcontext, pause_ticket=lambda: b""))
    monkeypatch.setattr(audit, "read_protected_file",
                        lambda *_args: audit._serialize(audit.expected_rules("@UID@", "aarch64")))
    monkeypatch.setattr(audit, "_audit_status", lambda: 0)
    monkeypatch.setattr(audit, "_list_rules", lambda: live.copy())
    monkeypatch.setattr(audit, "_site_rule_lines", lambda: [])

    def missing(_content):
        raise FileNotFoundError

    def load(_program, *rule):
        if failure == "load" and live:
            return SimpleNamespace(returncode=1)
        live.append(audit.rule_identity(rule))
        return SimpleNamespace(returncode=0)

    def prove(_account, _lost):
        if failure == "proof":
            raise PolicyError("proof failed")
        live.pop()

    monkeypatch.setattr(audit, "_verify_file", missing)
    monkeypatch.setattr(audit, "_run", load)
    monkeypatch.setattr(audit, "_prove_denial", prove)
    monkeypatch.setattr(audit, "_install_file", lambda _content: pytest.fail("published unverified rules"))
    with pytest.raises(PolicyError, match=message):
        audit.enforce(check_only=False)
