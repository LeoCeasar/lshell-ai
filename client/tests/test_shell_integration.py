"""Check DSS SSH profile rendering before trying it with OpenSSH."""

from pathlib import Path
import unittest

from dss_client.shell.integration import (
    render_devops_rules,
    validate_effective_sshd_profile,
    validate_sftp_subsystem,
)


TEMPLATE = (Path(__file__).resolve().parents[1] / "security/sshd/devops.conf").read_text(
    encoding="utf-8"
)


class ShellIntegrationTests(unittest.TestCase):
    def test_default_template_is_preserved(self):
        self.assertEqual(render_devops_rules(TEMPLATE), TEMPLATE)

    def test_render_test_source_and_explicit_password_or_key(self):
        rendered = render_devops_rules(TEMPLATE, ["127.0.0.1/32"], allow_password=True)
        self.assertIn("Match User devops Address *,!127.0.0.1/32\n", rendered)
        self.assertIn("PasswordAuthentication yes\n", rendered)
        self.assertIn("AuthenticationMethods publickey password\n", rendered)
        self.assertIn("DisableForwarding yes\n", rendered)
        self.assertTrue(rendered.rstrip().endswith("Match all"))

    def test_invalid_source_does_not_produce_a_configuration(self):
        for sources in ([], ["bad-source"], ["0.0.0.0/0"], ["::/0"]):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                render_devops_rules(TEMPLATE, sources)

    def test_incompatible_sftp_subsystems_fail_validation(self):
        for lines in (
            "subsystem sftp internal-sftp\n",
            "subsystem sftp /usr/local/bin/other\n",
            "subsystem sftp /usr/lib/openssh/sftp-server\nsubsystem sftp internal-sftp\n",
        ):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                validate_sftp_subsystem(lines)

    def test_no_subsystem_or_validated_external_subsystem(self):
        validate_sftp_subsystem("port 22\n")
        validate_sftp_subsystem("subsystem sftp /usr/lib/openssh/sftp-server\n")

    def test_effective_profile_accepts_only_dss_ssh_entry_points(self):
        validate_effective_sshd_profile("forcecommand none\n")
        validate_effective_sshd_profile("forcecommand /opt/dss/bin/dss-shell --ssh-session\n")
        for forced in (
            "", "forcecommand internal-sftp\n", "forcecommand /usr/bin/true\n",
            "forcecommand /opt/dss/bin/dss-shell  --ssh-session\n",
            "forcecommand /opt/dss/bin/dss-shell --ssh-session extra\n",
            "forcecommand /opt/dss/bin/dss-shell --ssh-session\nforcecommand none\n",
        ):
            with self.subTest(forced=forced), self.assertRaises(ValueError):
                validate_effective_sshd_profile(forced)
