import unittest

from core.scope import Scope


class ScopeTests(unittest.TestCase):
    def test_host_scope_allows_only_exact_host(self):
        scope = Scope("192.0.2.10")
        scope.confirmed = True
        self.assertTrue(scope.is_allowed("192.0.2.10"))
        self.assertFalse(scope.is_allowed("192.0.2.11"))

    def test_cidr_scope_allows_host_and_nested_network(self):
        scope = Scope("192.0.2.0/24")
        scope.confirmed = True
        self.assertTrue(scope.is_allowed("192.0.2.88"))
        self.assertTrue(scope.is_allowed("192.0.2.64/26"))
        self.assertFalse(scope.is_allowed("192.0.3.1"))
        self.assertFalse(scope.is_allowed("192.0.2.0/23"))

    def test_unconfirmed_scope_fails_closed(self):
        scope = Scope("192.0.2.10")
        self.assertFalse(scope.is_allowed("192.0.2.10"))

    def test_invalid_and_oversized_scopes_are_rejected(self):
        with self.assertRaises(ValueError):
            Scope("example.com")
        with self.assertRaises(ValueError):
            Scope("192.0.0.0/16")
        with self.assertRaises(ValueError):
            Scope("2001:db8::1")

    def test_assert_allowed_raises_for_out_of_scope_host(self):
        scope = Scope("192.0.2.0/24")
        scope.confirmed = True
        with self.assertRaises(PermissionError):
            scope.assert_allowed("198.51.100.7")


if __name__ == "__main__":
    unittest.main()
