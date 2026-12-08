import csv
import tempfile
import unittest
from pathlib import Path

from bi_server_source.pgm.validation_engine.config_loader import ConfigLoader
from bi_server_source.pgm.validation_engine.privacy_validation.pii_detector import PIIDetector
from bi_server_source.pgm.validation_engine.privacy_validation.data_classifier import DataClassifier
from bi_server_source.pgm.validation_engine.privacy_validation.data_masking import DataMasker
from bi_server_source.pgm.validation_engine.privacy_validation.privacy_policy_engine import PrivacyPolicyEngine
from bi_server_source.pgm.validation_engine.privacy_validation.sensitive_data_detector import SensitiveDataDetector
from bi_server_source.pgm.validation_engine.validation_orchestrator import ValidationOrchestrator


class PrivacyValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.configs = ConfigLoader().load_all_configs()

    def make_csv(self, content):
        temp = tempfile.NamedTemporaryFile("w", suffix=".csv", newline="", encoding="utf-8", delete=False)
        temp.write(content)
        temp.close()
        self.addCleanup(lambda: Path(temp.name).unlink(missing_ok=True))
        return Path(temp.name)

    def test_column_and_pattern_detection_never_returns_raw_values(self):
        path = self.make_csv(
            "Employee Name,PAN Number,Email Address,Mobile Number,Salary\n"
            "Synthetic Person,ABCDE1234F,person@example.test,9876543210,900000\n"
        )
        result = SensitiveDataDetector(self.configs["privacy_rules"], self.configs["classification_rules"]).scan_file(path)
        self.assertEqual(result["status"], "PASSED")
        self.assertTrue(result["findings"])
        serialized = str(result)
        for secret in ("ABCDE1234F", "person@example.test", "9876543210", "900000"):
            self.assertNotIn(secret, serialized)
        self.assertTrue(any(f["metadata"]["field_type"] == "PAN" for f in result["findings"]))
        self.assertTrue(any(f["metadata"]["field_type"] == "EMAIL" for f in result["findings"]))

    def test_classification_uses_yaml_mapping(self):
        classifier = DataClassifier(self.configs["privacy_rules"], self.configs["classification_rules"])
        self.assertEqual(classifier.classify("personal_identifiers", "PAN"), "RESTRICTED")
        self.assertEqual(classifier.classify("contact_information", "EMAIL"), "CONFIDENTIAL")

    def test_masking_is_non_reversible_in_report_output(self):
        masker = DataMasker(self.configs["privacy_rules"])
        self.assertEqual(masker.mask("ABCDE1234F", "PAN"), "AB******4F")
        self.assertEqual(masker.mask("person@example.test", "EMAIL"), "p***@example.test")

    def test_restricted_data_maps_to_block_pending_approval(self):
        engine = PrivacyPolicyEngine(self.configs["privacy_rules"], self.configs["classification_rules"])
        result = engine.evaluate([{
            "code": "SENSITIVE_DATA_DETECTED", "type": "sensitive_data_detected",
            "message": "Potential PAN data detected.", "location": {},
            "metadata": {"category": "personal_identifiers", "classification": "RESTRICTED"},
            "action": None, "severity": "ERROR",
        }])
        self.assertEqual(result["overall_action"], "BLOCK")
        self.assertEqual(result["findings"][0]["action"], "BLOCK")

    def test_orchestrator_integrates_privacy_and_structural_results(self):
        path = self.make_csv("Employee Name,PAN Number\nSynthetic Person,ABCDE1234F\n")
        result = ValidationOrchestrator().validate_file(path, dataset_id="synthetic_employee")
        self.assertIn("privacy_validation", result["stages"])
        self.assertEqual(result["overall_action"], "BLOCK")
        self.assertTrue(any(f["type"] == "sensitive_data_detected" for f in result["findings"]))

    def test_detection_methods_configuration_is_enforced(self):
        config = {
            "privacy_validation": {
                "detection": {"minimum_detection_confidence": 0.85},
                "sensitive_categories": {
                    "contact_information": {
                        "enabled": True,
                        "fields": ["EMAIL"],
                        "detection_methods": ["COLUMN_NAME"],
                    }
                },
            }
        }
        detector = PIIDetector(config)
        self.assertIsNotNone(detector.detect_column("email_address"))
        self.assertEqual(detector.detect_value("person@example.test"), [])

    def test_content_detection_can_be_disabled_without_disabling_header_detection(self):
        privacy = dict(self.configs["privacy_rules"])
        privacy["privacy_validation"] = dict(privacy["privacy_validation"])
        privacy["privacy_validation"]["detection"] = dict(
            privacy["privacy_validation"]["detection"]
        )
        privacy["privacy_validation"]["detection"]["content_based_detection"] = False
        path = self.make_csv("Employee Name,Email Address\nSynthetic Person,person@example.test\n")
        result = SensitiveDataDetector(privacy, self.configs["classification_rules"]).scan_file(path)
        self.assertTrue(any(f["metadata"].get("detection_method") == "COLUMN_NAME"
                            for f in result["findings"]))
        self.assertFalse(any(f["metadata"].get("detection_method") == "PATTERN"
                             for f in result["findings"]))

    def test_non_tabular_source_skips_privacy_content_scan(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as stream:
            stream.write("print('synthetic')\n")
            path = Path(stream.name)
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        result = SensitiveDataDetector(self.configs["privacy_rules"], self.configs["classification_rules"]).scan_file(path)
        self.assertEqual(result["status"], "SKIPPED")


if __name__ == "__main__":
    unittest.main()
