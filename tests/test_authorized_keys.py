import base64
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from authorized_keys_check import audit_authorized_keys, audit_file, rsa_bits


def rsa_blob(bits):
    modulus = b"\x00" + (1 << (bits - 1)).to_bytes(bits // 8, "big")
    parts = [b"ssh-rsa", b"\x01\x00\x01", modulus]
    return base64.b64encode(b"".join(struct.pack(">I", len(p)) + p for p in parts)).decode()


class AuthorizedKeysTest(unittest.TestCase):
    def test_rsa_size(self):
        self.assertEqual(rsa_bits(rsa_blob(1024)), 1024)
        self.assertIsNone(rsa_bits("not-base64"))

    def test_flags_weak_and_duplicate_keys(self):
        text = f"# admin\nssh-rsa {rsa_blob(1024)} a\nssh-ed25519 AAAAC3 b\nssh-ed25519 AAAAC3 c\nssh-dss AAAA d\n"
        issues = audit_authorized_keys(text)
        self.assertEqual(len(issues), 3)
        self.assertIn("1024 bits", issues[0])
        self.assertIn("duplicate of line 3", issues[1])
        self.assertIn("ssh-dss", issues[2])

    def test_key_after_options_is_read(self):
        self.assertEqual(audit_authorized_keys('from="10.0.0.0/8" ssh-ed25519 AAAAC3 ops'), [])

    def test_group_writable_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "authorized_keys")
            Path(path).write_text("")
            os.chmod(path, 0o664)
            self.assertEqual(audit_file(path), ["file is writable by group or others"])


if __name__ == "__main__":
    unittest.main()
