import unittest
from bi_server_source.pgm.validation_engine.config_loader import ConfigLoader


class ConfigLoaderIsolationTests(unittest.TestCase):
    def test_returned_configuration_cannot_mutate_cache(self):
        loader = ConfigLoader()
        first = loader.load_config("structural_rules", reload=True)
        first["structural_validation"]["enabled"] = False
        second = loader.load_config("structural_rules")
        self.assertTrue(second["structural_validation"]["enabled"])

    def test_load_all_returns_independent_nested_objects(self):
        loader = ConfigLoader()
        first = loader.load_all_configs(reload=True)
        first["schema_registry"]["schema_registry"]["datasets"]["fake"] = {}
        second = loader.load_all_configs()
        self.assertNotIn(
            "fake",
            second["schema_registry"]["schema_registry"]["datasets"],
        )


if __name__ == "__main__":
    unittest.main()
