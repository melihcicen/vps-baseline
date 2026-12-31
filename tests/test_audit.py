import unittest
from audit import evaluate_sshd, find_unexpected_public_ports, parse_ss_output, parse_sshd_config


SAMPLE_SS = """Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
udp   UNCONN 0      0      127.0.0.53%lo:53    0.0.0.0:*     users:(("systemd-resolve",pid=412,fd=13))
tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*     users:(("sshd",pid=688,fd=3))
tcp   LISTEN 0      511    0.0.0.0:443         0.0.0.0:*     users:(("nginx",pid=901,fd=6))
tcp   LISTEN 0      128    127.0.0.1:5432      0.0.0.0:*     users:(("postgres",pid=811,fd=5))
tcp   LISTEN 0      4096   [::]:3389           [::]:*        users:(("xrdp",pid=1044,fd=11))
"""

SAMPLE_SSHD_WEAK = """
port 22
permitrootlogin yes
passwordauthentication yes
permitemptypasswords no
maxauthtries 6
"""

SAMPLE_SSHD_LOCKED = """
port 22
permitrootlogin no
passwordauthentication no
permitemptypasswords no
maxauthtries 3
"""


class AuditParserTests(unittest.TestCase):
    def test_parse_ss_distinguishes_loopback_from_wildcard(self):
        rows = parse_ss_output(SAMPLE_SS)
        self.assertEqual(len(rows), 5)

        by_port = {r["port"]: r for r in rows}
        self.assertFalse(by_port[53]["public"])
        self.assertFalse(by_port[5432]["public"])
        self.assertTrue(by_port[22]["public"])
        self.assertTrue(by_port[3389]["public"])
        self.assertEqual(by_port[3389]["process"], "xrdp")

    def test_unexpected_public_ports_flags_exposed_rdp(self):
        rows = parse_ss_output(SAMPLE_SS)
        unexpected = find_unexpected_public_ports(rows, {22, 80, 443})
        self.assertEqual([r["port"] for r in unexpected], [3389])

    def test_sshd_config_flags_root_and_password_login(self):
        issues = evaluate_sshd(parse_sshd_config(SAMPLE_SSHD_WEAK))
        self.assertEqual(len(issues), 3)

        clean_issues = evaluate_sshd(parse_sshd_config(SAMPLE_SSHD_LOCKED))
        self.assertEqual(clean_issues, [])

    def test_sshd_flags_weak_crypto_algorithms(self):
        cfg = parse_sshd_config(SAMPLE_SSHD_LOCKED + """
ciphers chacha20-poly1305@openssh.com,aes256-ctr,aes128-cbc,3des-cbc
macs hmac-sha2-256-etm@openssh.com,hmac-md5,hmac-sha1-96
kexalgorithms curve25519-sha256,diffie-hellman-group14-sha256,diffie-hellman-group1-sha1
""")
        self.assertEqual(
            evaluate_sshd(cfg),
            [
                "sshd: weak ciphers enabled: aes128-cbc, 3des-cbc",
                "sshd: weak MACs enabled: hmac-md5, hmac-sha1-96",
                "sshd: weak key exchange enabled: diffie-hellman-group1-sha1",
            ],
        )

    def test_sshd_modern_defaults_pass_crypto_checks(self):
        cfg = parse_sshd_config(SAMPLE_SSHD_LOCKED + """
ciphers chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com
macs umac-128-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1
kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256
""")
        self.assertEqual(evaluate_sshd(cfg), [])


if __name__ == "__main__":
    unittest.main()
