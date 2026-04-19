import unittest

from bounty_scout.rate_limit import RateLimiter


class RateLimiterTests(unittest.TestCase):
    def test_rejects_zero_or_negative_rps(self):
        with self.assertRaises(ValueError):
            RateLimiter(0)
        with self.assertRaises(ValueError):
            RateLimiter(-1)


if __name__ == "__main__":
    unittest.main()
