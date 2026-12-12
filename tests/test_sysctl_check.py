import unittest
from sysctl_check import audit_sysctl_map, parse_sysctl_output

SAMPLE = """net.ipv4.conf.all.rp_filter = 1
net.ipv4.tcp_syncookies = 0
net.ipv4.conf.all.accept_redirects = 0
fs.protected_symlinks = 1
"""


class SysctlCheckTests(unittest.TestCase):
    def test_detects_disabled_syncookies(self):
        findings = audit_sysctl_map(parse_sysctl_output(SAMPLE))
        self.assertEqual(len(findings), 1)
        self.assertIn("tcp_syncookies=0", findings[0])


if __name__ == "__main__":
    unittest.main()
