import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import log_analyzer

SAMPLE = [
    "Jan  1 10:00:01 host sshd[101]: Failed password for root from 203.0.113.7 port 22 ssh2",
    "Jan  1 10:00:03 host sshd[102]: Failed password for root from 203.0.113.7 port 22 ssh2",
    "Jan  1 10:00:05 host sshd[103]: Failed password for invalid user admin from 203.0.113.7 port 22 ssh2",
    "Jan  1 10:00:07 host sshd[104]: Failed password for root from 203.0.113.7 port 22 ssh2",
    "Jan  1 10:00:09 host sshd[105]: Failed password for root from 203.0.113.7 port 22 ssh2",
    "Jan  1 10:00:11 host sshd[106]: Failed password for root from 203.0.113.7 port 22 ssh2",
    "Jan  1 10:01:00 host sshd[107]: Accepted password for root from 203.0.113.7 port 22 ssh2",
    "Jan  1 10:02:00 host sshd[108]: Accepted publickey for analyst from 198.51.100.4 port 22 ssh2",
    "Jan  1 10:03:00 host sshd[109]: Invalid user oracle from 192.0.2.9 port 22",
    "Jan  1 10:04:00 host sudo: analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/id",
]


class TestAnalyze(unittest.TestCase):
    def setUp(self):
        self.report = log_analyzer.analyze(SAMPLE, brute_force_threshold=5)

    def test_failed_counts(self):
        self.assertEqual(self.report["failed_by_ip"]["203.0.113.7"], 6)
        self.assertEqual(self.report["failed_by_user"]["root"], 5)

    def test_brute_force_flagged(self):
        ips = [c["ip"] for c in self.report["brute_force_candidates"]]
        self.assertEqual(ips, ["203.0.113.7"])

    def test_suspicious_success(self):
        sus = self.report["suspicious_successful_logins"]
        self.assertEqual(len(sus), 1)
        self.assertEqual(sus[0]["user"], "root")

    def test_accepted_and_sudo_and_probes(self):
        self.assertEqual(len(self.report["accepted_logins"]), 2)
        self.assertEqual(self.report["invalid_user_probes"], {"oracle": 1})
        self.assertEqual(self.report["sudo_commands"][0]["command"], "/usr/bin/id")

    def test_clean_log_no_alerts(self):
        report = log_analyzer.analyze(
            ["Jan  1 09:00:00 host sshd[1]: Accepted publickey for a from 198.51.100.4 port 22 ssh2"])
        self.assertEqual(report["brute_force_candidates"], [])


if __name__ == "__main__":
    unittest.main()
