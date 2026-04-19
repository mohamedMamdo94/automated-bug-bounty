import unittest

from bounty_scout.scope import Scope, parse_scope_rule


class ScopeTests(unittest.TestCase):
    def test_parse_wildcard(self):
        rule = parse_scope_rule("*.example.com")
        self.assertEqual(rule.host, "example.com")
        self.assertTrue(rule.wildcard)

    def test_domain_rule_allows_subdomains(self):
        scope = Scope([parse_scope_rule("example.com")])
        self.assertTrue(scope.contains("example.com"))
        self.assertTrue(scope.contains("api.example.com"))
        self.assertFalse(scope.contains("example.org"))

    def test_wildcard_rule_requires_subdomain(self):
        scope = Scope([parse_scope_rule("*.example.com")])
        self.assertFalse(scope.contains("example.com"))
        self.assertTrue(scope.contains("api.example.com"))

    def test_url_rule_keeps_host(self):
        scope = Scope([parse_scope_rule("https://app.example.com")])
        self.assertTrue(scope.contains("https://app.example.com/login"))
        self.assertFalse(scope.contains("https://dev.app.example.com"))
        self.assertFalse(scope.contains("https://evil.example.org"))


if __name__ == "__main__":
    unittest.main()
