import unittest

from bounty_scout.cli import selected_checks


class CliTests(unittest.TestCase):
    def test_all_checks(self):
        checks = selected_checks("all")
        self.assertIn("headers", checks)
        self.assertIn("cors", checks)

    def test_unknown_check_fails(self):
        with self.assertRaises(ValueError):
            selected_checks("headers,explode")


if __name__ == "__main__":
    unittest.main()
