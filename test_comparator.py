
import unittest

from endpoint_comparator import (
    load_openapi_spec,
    path_matches,
    analyze_endpoint,
)


class TestEndpointComparator(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.spec = load_openapi_spec("sample_openapi.json")

    def test_verified_endpoint(self):
        self.assertEqual(
            analyze_endpoint(
                "GET", "/api/v1/products", self.spec
            ),
            "VERIFIED",
        )

    def test_dynamic_path(self):
        self.assertTrue(
            path_matches(
                "/api/v1/billing/{id}",
                "/api/v1/billing/inv_101",
            )
        )

        self.assertEqual(
            analyze_endpoint(
                "GET", "/api/v1/billing/inv_101", self.spec
            ),
            "VERIFIED",
        )

    def test_deprecated_endpoint(self):
        self.assertEqual(
            analyze_endpoint(
                "GET", "/api/v1/old-users", self.spec
            ),
            "ZOMBIE_API",
        )

    def test_shadow_endpoint(self):
        self.assertEqual(
            analyze_endpoint(
                "GET", "/api/v1/admin/debug-dump", self.spec
            ),
            "SHADOW_API",
        )

    def test_undocumented_method(self):
        self.assertEqual(
            analyze_endpoint(
                "POST", "/api/v1/products", self.spec
            ),
            "SHADOW_API",
        )

    def test_trailing_slash(self):
        self.assertEqual(
            analyze_endpoint(
                "GET", "/api/v1/products/", self.spec
            ),
            "VERIFIED",
        )

    def test_query_string(self):
        self.assertEqual(
            analyze_endpoint(
                "GET",
                "/api/v1/products?category=shoes",
                self.spec,
            ),
            "VERIFIED",
        )

    def test_method_is_case_insensitive(self):
        self.assertEqual(
            analyze_endpoint(
                "get", "/api/v1/products", self.spec
            ),
            "VERIFIED",
        )

    def test_deprecated_v0_route(self):
        self.assertEqual(
            analyze_endpoint(
                "GET", "/api/v0/users", self.spec
            ),
            "ZOMBIE_API",
        )



if __name__ == "__main__":
    unittest.main()
