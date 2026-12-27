import unittest
from analyzer import analyze_lines


class AnalyzeLinesTests(unittest.TestCase):

    def test_repeated_failures_create_alert(self):
        lines = [
            "Failed password for admin from 192.0.2.10 port 1 ssh2",
            "Failed password for admin from 192.0.2.10 port 2 ssh2",
            "Failed password for admin from 192.0.2.10 port 3 ssh2",
        ]

        alerts = analyze_lines(lines, threshold=3)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["alert_type"],
            "repeated_failed_logins"
        )
        self.assertEqual(
            alerts[0]["source_ip"],
            "192.0.2.10"
        )

    def test_success_after_repeated_failures(self):
        lines = [
            "Failed password for admin from 192.0.2.10 port 1 ssh2",
            "Failed password for admin from 192.0.2.10 port 2 ssh2",
            "Failed password for admin from 192.0.2.10 port 3 ssh2",
            "Accepted password for admin from 192.0.2.10 port 4 ssh2",
        ]

        alerts = analyze_lines(lines, threshold=3)

        self.assertEqual(len(alerts), 2)
        self.assertEqual(
            alerts[1]["alert_type"],
            "successful_login_after_repeated_failures"
        )

    def test_below_threshold_creates_no_alert(self):
        lines = [
            "Failed password for guest from 198.51.100.23 port 1 ssh2",
            "Failed password for guest from 198.51.100.23 port 2 ssh2",
        ]

        alerts = analyze_lines(lines, threshold=3)

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()
