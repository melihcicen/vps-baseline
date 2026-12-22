import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import audit


class ServicesTest(unittest.TestCase):
    def test_failed_unit_makes_the_audit_fail(self):
        report = {"unexpected_public": [], "sshd_issues": []}
        self.assertFalse(audit.has_findings(report))
        with mock.patch.object(audit, "get_failed_units", return_value=["nginx.service"]), mock.patch.object(
            audit, "query_sshd_jail", return_value=None
        ), mock.patch.object(audit, "check_live_sysctl", return_value=[]), mock.patch.object(
            audit.os.path, "exists", return_value=False
        ):
            audit.collect_services(report)
        self.assertEqual(report["failed_units"], ["nginx.service"])
        self.assertTrue(audit.has_findings(report))


if __name__ == "__main__":
    unittest.main()
