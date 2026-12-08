import csv
import tempfile
import unittest
from pathlib import Path

from openpyxl import Workbook

from bi_server_source.pgm.validation_engine.structural_validation.file_detector import detect_file_type
from bi_server_source.pgm.validation_engine.structural_validation.file_integrity import validate_file_integrity
from bi_server_source.pgm.validation_engine.structural_validation.header_validator import validate_file_headers
from bi_server_source.pgm.validation_engine.structural_validation.schema_profiler import SchemaProfiler
from bi_server_source.pgm.validation_engine.structural_validation.structural_policy_engine import (
    evaluate_finding,
    resolve_policy_category,
)
from bi_server_source.pgm.validation_engine.validation_contract import create_finding


ROOT = Path(__file__).resolve().parents[1]


class SharedEncodingAndHeaderDetectionTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.work = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_cp1252_semicolon_csv_with_preamble_is_consistent(self):
        path = self.work / "employees.csv"
        path.write_bytes(
            "Employee dataset – été\n"
            "ID;Name;City\n"
            "1;José;Pune\n"
            "2;Zoë;Nashik\n".encode("cp1252")
        )

        detected = detect_file_type(path)
        integrity = validate_file_integrity(
            path,
            detected_type="CSV",
        )
        headers = validate_file_headers(path)
        profile = SchemaProfiler().profile_file(path)

        self.assertEqual(detected["status"], "PASSED")
        self.assertEqual(detected["delimiter"], ";")
        self.assertEqual(integrity["status"], "PASSED")
        self.assertEqual(integrity["metadata"]["encoding"], "cp1252")
        self.assertEqual(integrity["metadata"]["header_row_number"], 2)
        self.assertTrue(headers["valid"])
        self.assertEqual(headers["encoding"], "cp1252")
        self.assertEqual(headers["delimiter"], ";")
        self.assertEqual(headers["header_row_number"], 2)
        self.assertEqual(headers["headers"], ["ID", "Name", "City"])
        self.assertEqual(profile["status"], "PASSED")
        self.assertEqual(
            profile["worksheets"][0]["header_row_number"],
            headers["header_row_number"],
        )
        self.assertEqual(
            [
                column["column_name"]
                for column in profile["worksheets"][0]["columns"]
            ],
            headers["headers"],
        )

    def test_utf8_bom_csv(self):
        path = self.work / "utf8_bom.csv"
        path.write_bytes(
            "\ufeffID,Name\n1,Élodie\n".encode("utf-8")
        )

        self.assertEqual(detect_file_type(path)["status"], "PASSED")
        self.assertEqual(
            validate_file_integrity(path)["metadata"]["encoding"],
            "utf-8-sig",
        )
        self.assertTrue(validate_file_headers(path)["valid"])
        self.assertEqual(
            SchemaProfiler().profile_file(path)["status"],
            "PASSED",
        )

    def test_utf16_bom_csv(self):
        path = self.work / "utf16.csv"
        path.write_bytes("ID;Name\n1;Miyuki\n".encode("utf-16"))

        self.assertEqual(detect_file_type(path)["status"], "PASSED")
        self.assertEqual(
            validate_file_integrity(path)["metadata"]["encoding"],
            "utf-16",
        )
        headers = validate_file_headers(path)
        self.assertTrue(headers["valid"])
        self.assertEqual(headers["delimiter"], ";")
        self.assertEqual(
            SchemaProfiler().profile_file(path)["status"],
            "PASSED",
        )

    def test_invalid_record_width_is_rejected(self):
        path = self.work / "bad.csv"
        path.write_text(
            "ID,Name,City\n1,A,Pune\n2,B\n",
            encoding="utf-8",
        )

        result = validate_file_integrity(path)
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(
            result["findings"][0]["code"],
            "INTEGRITY_VALIDATION_FAILED",
        )

    def test_header_and_profiler_agree_on_xlsx_header_row(self):
        path = self.work / "preamble.xlsx"
        workbook = Workbook()
        sheet = workbook.active
        sheet.title = "Employees"
        sheet.append(["Employee export"])
        sheet.append(["ID", "Name", "City"])
        sheet.append([1, "José", "Pune"])
        workbook.save(path)
        workbook.close()

        headers = validate_file_headers(path)
        profile = SchemaProfiler().profile_file(path)

        self.assertTrue(headers["valid"])
        self.assertEqual(
            headers["worksheets"][0]["header_row_number"],
            2,
        )
        self.assertEqual(profile["status"], "PASSED")
        self.assertEqual(
            profile["worksheets"][0]["header_row_number"],
            2,
        )

    def test_header_scan_limit_is_read_from_structural_yaml(self):
        path = self.work / "late_header.csv"
        path.write_text(
            "Export metadata\n"
            "Generated by RACE\n"
            "ID,Name\n"
            "1,Ada\n",
            encoding="utf-8",
        )
        config = {
            "structural_validation": {
                "header_validation": {
                    "enabled": True,
                    "detect_headers": True,
                    "header_scan_limit": 3,
                }
            }
        }
        result = validate_file_headers(path, config=config)
        self.assertTrue(result["valid"])
        self.assertEqual(result["header_row_number"], 3)

    def test_duplicate_headers_produce_contract_findings(self):
        path = self.work / "duplicates.csv"
        path.write_text(
            "ID, Name ,name\n1,A,B\n",
            encoding="utf-8",
        )

        result = validate_file_headers(path)
        self.assertFalse(result["valid"])
        self.assertIn(
            "HEADER_DUPLICATE",
            [finding["code"] for finding in result["findings"]],
        )

    def test_header_validation_failure_is_mapped_to_header_policy(self):
        finding = create_finding(
            code="HEADER_VALIDATION_FAILED",
            finding_type="header_validation_failed",
            message="CSV header could not be parsed.",
            severity="ERROR",
        )

        self.assertEqual(
            resolve_policy_category(finding),
            "header_validation_failed",
        )

        config = {
            "structural_validation": {
                "enabled": True,
                "header_validation": {
                    "enabled": False,
                    "detect_headers": True,
                    "reject_blank_headers": True,
                    "reject_duplicate_headers": True,
                },
            }
        }

        result = evaluate_finding(finding, config=config)
        self.assertEqual(result["action"], "ALLOW")


if __name__ == "__main__":
    unittest.main()
