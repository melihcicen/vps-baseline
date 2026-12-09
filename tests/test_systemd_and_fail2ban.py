import unittest
from fail2ban_check import parse_jail_status
from systemd_check import parse_failed_units


class HostMonitorsTests(unittest.TestCase):
    def test_extracts_failed_systemd_units(self):
        raw = "  nginx.service loaded failed failed Web server\n  backup.service loaded failed failed Backup\n"
        self.assertEqual(parse_failed_units(raw), ["nginx.service", "backup.service"])

    def test_parses_fail2ban_sshd_jail(self):
        raw = """Status for the jail: sshd
`- Actions
   |- Currently banned: 2
   |- Total banned:     7
   `- Banned IP list:   198.51.100.42 203.0.113.9
"""
        parsed = parse_jail_status(raw)
        self.assertEqual(parsed["currently_banned"], 2)
        self.assertEqual(parsed["banned_ips"], ["198.51.100.42", "203.0.113.9"])


if __name__ == "__main__":
    unittest.main()
