import copy
import unittest
from pathlib import Path

from bi_server_source.pgm.validation_engine.config_loader import ConfigLoader
from bi_server_source.pgm.validation_engine.validation_orchestrator import ValidationOrchestrator
from bi_server_source.pgm.validation_engine.validation_contract import create_schema_profile, create_worksheet_profile, create_column_profile

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "bi_server_race_load" / "sample_employee_data.xlsx"


class ValidationOrchestratorTests(unittest.TestCase):
    def setUp(self):
        self.loader = ConfigLoader()
        self.configs = self.loader.load_all_configs(reload=True)

    def test_sample_runs_through_structural_pipeline_and_requires_approved_registry(self):
        result = ValidationOrchestrator(configs=self.configs).validate_file(SAMPLE)
        self.assertEqual(result["overall_action"], "REVIEW")
        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(result["schema_registry"], "MISSING_OR_NOT_APPROVED")
        self.assertEqual(result["stages"]["file_detection"]["status"], "PASSED")
        self.assertEqual(result["stages"]["file_integrity"]["status"], "PASSED")
        self.assertEqual(result["stages"]["header_validation"]["status"], "PASSED")
        self.assertEqual(result["stages"]["schema_profiling"]["status"], "PASSED")

    def test_approved_registry_schema_is_compared(self):
        base = ValidationOrchestrator(configs=self.configs).validate_file(SAMPLE)
        profile = base["stages"]["schema_profiling"]
        configs = copy.deepcopy(self.configs)
        configs["schema_registry"]["schema_registry"]["datasets"] = {
            "sample_employee_data": {
                "status": "APPROVED",
                "schema": profile,
            }
        }
        result = ValidationOrchestrator(configs=configs).validate_file(SAMPLE)
        self.assertEqual(result["overall_action"], "ALLOW")
        self.assertEqual(
            result["stages"]["schema_comparison"]["comparison_status"],
            "PASSED",
        )

    def test_unapproved_registry_entry_is_not_used(self):
        base = ValidationOrchestrator(configs=self.configs).validate_file(SAMPLE)
        profile = base["stages"]["schema_profiling"]
        configs = copy.deepcopy(self.configs)
        configs["schema_registry"]["schema_registry"]["datasets"] = {
            "sample_employee_data": {
                "status": "PENDING_APPROVAL",
                "schema": profile,
            }
        }
        result = ValidationOrchestrator(configs=configs).validate_file(SAMPLE)
        self.assertEqual(result["overall_action"], "REVIEW")
        self.assertNotIn("schema_comparison", result["stages"])

    def test_non_tabular_source_skips_header_and_schema_profiling(self):
        source = ROOT / "bi_server_source" / "pgm" / "sample_validation.py"
        result = ValidationOrchestrator(configs=self.configs).validate_file(source)
        self.assertEqual(result["overall_action"], "ALLOW")
        self.assertNotIn("header_validation", result["stages"])
        self.assertNotIn("schema_profiling", result["stages"])

    def test_missing_file_is_rejected(self):
        result = ValidationOrchestrator(configs=self.configs).validate_file(ROOT / "missing.csv")
        self.assertEqual(result["overall_action"], "REJECT")
        self.assertEqual(result["findings"][0]["code"], "INTEGRITY_FILE_NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
