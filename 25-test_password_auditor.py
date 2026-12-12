"""Tests for the password auditor. Run: python3 -m unittest -v"""

import io
import unittest
from unittest import mock

import strength


class EstimateTests(unittest.TestCase):
    def test_common_password_is_weakest(self):
        report = strength.estimate("password")
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["weakest_pattern"], "common password")

    def test_leet_speaking_common_password(self):
        self.assertEqual(strength.estimate("P@ssw0rd")["score"], 0)

    def test_year_decorated_name_is_not_strong(self):
        self.assertLessEqual(strength.estimate("Bilal@2006")["score"], 2)

    def test_keyboard_walk(self):
        self.assertIn(strength.estimate("asdfghjkl")["weakest_pattern"],
                      ("keyboard walk", "sequence"))

    def test_repeated_block(self):
        self.assertEqual(strength.estimate("abcabcabc")["weakest_pattern"], "repeated block")

    def test_random_password_is_strong(self):
        self.assertEqual(strength.estimate("7x!Kq2mZ#pLw")["score"], 4)

    def test_long_passphrase_is_strong(self):
        self.assertGreaterEqual(strength.estimate("correct-horse-battery-staple")["score"], 3)

    def test_empty_password(self):
        self.assertEqual(strength.estimate("")["score"], 0)

    def test_rejects_non_string(self):
        with self.assertRaises(TypeError):
            strength.estimate(None)

    def test_report_shape(self):
        report = strength.estimate("hello123")
        for key in ("score", "label", "entropy_bits", "guesses", "findings",
                    "suggestions", "crack_times"):
            self.assertIn(key, report)
        self.assertEqual(len(report["crack_times"]), len(strength.GUESS_RATES))


class BreachTests(unittest.TestCase):
    def test_match_returns_count(self):
        # SHA-1("password") = 5BAA1E4C9B93F3F0682250B6CF8331B7EE68FD8
        body = "003CD215739D7C1B2218670D26F81408237:2\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9500000\r\n"
        fake = mock.MagicMock()
        fake.read.return_value = body.encode()
        fake.__enter__.return_value = fake
        with mock.patch("urllib.request.urlopen", return_value=fake) as urlopen:
            result = strength.breach_check("password")
        self.assertTrue(result["checked"])
        self.assertEqual(result["count"], 9500000)
        requested = urlopen.call_args[0][0].full_url
        self.assertTrue(requested.endswith("/range/5BAA6"), requested)

    def test_no_match(self):
        fake = mock.MagicMock()
        fake.read.return_value = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:3\r\n"
        fake.__enter__.return_value = fake
        with mock.patch("urllib.request.urlopen", return_value=fake):
            result = strength.breach_check("a-very-unlikely-password-9f3a")
        self.assertTrue(result["checked"])
        self.assertEqual(result["count"], 0)

    def test_network_failure_is_reported_not_raised(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("no network")):
            result = strength.breach_check("whatever")
        self.assertFalse(result["checked"])
        self.assertIn("unreachable", result["error"])

    def test_breach_forces_low_score(self):
        fake = mock.MagicMock()
        fake.read.return_value = b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:99\r\n"
        fake.__enter__.return_value = fake
        with mock.patch("urllib.request.urlopen", return_value=fake):
            report = strength.audit("password")
        self.assertLessEqual(report["score"], 1)
        self.assertIn("breaches", report["findings"][0])


if __name__ == "__main__":
    unittest.main()
