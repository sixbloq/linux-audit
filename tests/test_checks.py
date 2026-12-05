import os
import tempfile
import unittest
from pathlib import Path

from linuxaudit.checks import (
    CHECKS,
    Context,
    analyze_sockets,
    check_accounts,
    check_password_policy,
    check_ssh,
    check_suid_files,
    check_world_writable,
    classify_firewall,
    ListeningSocket,
    parse_ss_output,
)


class FakeRoot(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.ctx = Context(root=self.root)

    def write(self, relative: str, content: str = "", mode: int | None = None) -> Path:
        path = self.root / relative.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        if mode is not None:
            path.chmod(mode)
        return path

    def mkdir(self, relative: str, mode: int | None = None) -> Path:
        path = self.root / relative.lstrip("/")
        path.mkdir(parents=True, exist_ok=True)
        if mode is not None:
            path.chmod(mode)
        return path


class AccountsTests(FakeRoot):
    def test_duplicate_uid_zero_is_critical(self):
        self.write(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\n"
            "toor:x:0:0::/root:/bin/bash\n"
            "user:x:1000:1000::/home/user:/bin/bash\n",
        )
        self.write("/etc/shadow", "root:!:19000:0:99999:7:::\nuser:!:19000:0:99999:7:::\n")
        findings = check_accounts(self.ctx)
        self.assertTrue(
            any(f.severity == "critical" and "toor" in f.title for f in findings)
        )

    def test_empty_shadow_password_is_critical(self):
        self.write("/etc/passwd", "user:x:1000:1000::/home/user:/bin/bash\n")
        self.write("/etc/shadow", "user::19000:0:99999:7:::\n")
        findings = check_accounts(self.ctx)
        self.assertTrue(
            any(f.severity == "critical" and "contraseña vacía" in f.title for f in findings)
        )

    @unittest.skipIf(os.geteuid() == 0, "root puede leer shadow aunque esté en 000")
    def test_unreadable_shadow_is_reported_as_info(self):
        self.write("/etc/passwd", "user:x:1000:1000::/home/user:/bin/bash\n")
        self.write("/etc/shadow", "user:!:19000:0:99999:7:::\n", mode=0o000)
        findings = check_accounts(self.ctx)
        self.assertTrue(any(f.severity == "info" and "shadow" in f.title for f in findings))


class SshTests(FakeRoot):
    def test_insecure_directives_are_flagged(self):
        self.write(
            "/etc/ssh/sshd_config",
            "# comentario\n"
            "PermitRootLogin yes\n"
            "PasswordAuthentication yes\n"
            "PermitEmptyPasswords yes\n"
            "X11Forwarding no\n",
        )
        findings = check_ssh(self.ctx)
        severities = {f.severity for f in findings}
        self.assertIn("high", severities)
        self.assertIn("medium", severities)
        self.assertIn("critical", severities)

    def test_secure_config_has_no_findings(self):
        self.write(
            "/etc/ssh/sshd_config",
            "PermitRootLogin no\n"
            "PasswordAuthentication no\n"
            "PermitEmptyPasswords no\n"
            "X11Forwarding no\n",
        )
        self.assertEqual(check_ssh(self.ctx), [])

    def test_missing_config_is_info(self):
        findings = check_ssh(self.ctx)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "info")


class PortTests(unittest.TestCase):
    SAMPLE = (
        "tcp   LISTEN 0      4096   0.0.0.0:22     0.0.0.0:*\n"
        "tcp   LISTEN 0      4096   127.0.0.1:631  0.0.0.0:*\n"
        "tcp6  LISTEN 0      4096   [::]:6379      [::]:*\n"
        "udp   UNCONN 0      0      0.0.0.0:68     0.0.0.0:*\n"
    )

    def test_parser(self):
        sockets = parse_ss_output(self.SAMPLE)
        self.assertEqual(len(sockets), 4)
        self.assertIn(ListeningSocket("tcp", "0.0.0.0", 22), sockets)
        self.assertIn(ListeningSocket("tcp", "::", 6379), sockets)
        self.assertIn(ListeningSocket("udp", "0.0.0.0", 68), sockets)

    def test_loopback_is_not_exposed(self):
        findings = analyze_sockets([ListeningSocket("tcp", "127.0.0.1", 631)])
        self.assertTrue(all(f.severity == "info" for f in findings))

    def test_risky_exposed_port_is_flagged(self):
        findings = analyze_sockets(parse_ss_output(self.SAMPLE))
        self.assertTrue(
            any("6379" in f.title and f.severity == "high" for f in findings)
        )
        self.assertFalse(any("631" in (f.evidence or "") for f in findings))


class FirewallTests(unittest.TestCase):
    def test_active_ufw(self):
        findings = classify_firewall("Status: active\n", False, None)
        self.assertEqual(findings[0].severity, "info")

    def test_no_firewall(self):
        findings = classify_firewall(None, False, None)
        self.assertEqual(findings[0].severity, "medium")


class SuidTests(FakeRoot):
    def test_standard_path_is_only_info(self):
        self.write("/usr/bin/ejemplo", "x", mode=0o4755)
        findings = check_suid_files(self.ctx)
        self.assertTrue(all(f.severity == "info" for f in findings))

    def test_unusual_path_is_flagged(self):
        self.write("/home/user/herramienta", "x", mode=0o4755)
        findings = check_suid_files(self.ctx)
        self.assertTrue(
            any(f.severity in {"high", "medium"} and "herramienta" in (f.evidence or "")
                for f in findings)
        )

    def test_world_writable_suid_is_critical(self):
        self.write("/opt/peligro", "x", mode=0o4777)
        findings = check_suid_files(self.ctx)
        self.assertTrue(any(f.severity == "critical" for f in findings))


class WorldWritableTests(FakeRoot):
    def test_flags_world_writable_file(self):
        self.write("/etc/abierto.conf", "x", mode=0o666)
        findings = check_world_writable(self.ctx)
        self.assertTrue(any("abierto.conf" in (f.evidence or "") for f in findings))

    def test_flags_world_writable_dir_without_sticky_bit(self):
        self.mkdir("/etc/compartido", mode=0o777)
        findings = check_world_writable(self.ctx)
        self.assertTrue(any("compartido" in (f.evidence or "") for f in findings))

    def test_sticky_dir_is_allowed(self):
        self.mkdir("/etc/tmp-publico", mode=0o1777)
        findings = check_world_writable(self.ctx)
        self.assertFalse(any("tmp-publico" in (f.evidence or "") for f in findings))

    def test_safe_permissions_are_ignored(self):
        self.write("/etc/seguro.conf", "x", mode=0o644)
        self.assertEqual(check_world_writable(self.ctx), [])


class PasswordPolicyTests(FakeRoot):
    def test_weak_policy_is_flagged(self):
        self.write("/etc/login.defs", "PASS_MAX_DAYS 99999\nPASS_MIN_LEN 5\n")
        findings = check_password_policy(self.ctx)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.severity == "low" for f in findings))

    def test_reasonable_policy_has_no_findings(self):
        self.write("/etc/login.defs", "PASS_MAX_DAYS 365\nPASS_MIN_LEN 8\n")
        self.assertEqual(check_password_policy(self.ctx), [])

    def test_missing_file_is_ignored(self):
        self.assertEqual(check_password_policy(self.ctx), [])


class RegistryTests(unittest.TestCase):
    def test_expected_checks_registered(self):
        self.assertEqual(
            set(CHECKS),
            {
                "accounts",
                "ssh",
                "ports",
                "firewall",
                "password-policy",
                "suid",
                "world-writable",
            },
        )


if __name__ == "__main__":
    unittest.main()
