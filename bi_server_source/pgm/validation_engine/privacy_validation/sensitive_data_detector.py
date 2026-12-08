"""Scan supported tabular files without retaining or reporting raw cell values."""

import csv
from itertools import chain
from pathlib import Path

from .pii_detector import PIIDetector
from .data_classifier import DataClassifier
from .data_masking import DataMasker
from ..validation_contract import create_finding
from ..structural_validation.text_file_utils import open_text_file, detect_csv_delimiter
from ..structural_validation.header_detection import detect_header_row
from ..structural_validation.schema_profiler import SchemaProfiler


class SensitiveDataDetector:
    SUPPORTED = {".csv", ".xlsx", ".xls"}

    def __init__(self, privacy_config=None, classification_config=None):
        self.config = (privacy_config or {}).get("privacy_validation", privacy_config or {})
        self.detector = PIIDetector(privacy_config)
        self.classifier = DataClassifier(privacy_config, classification_config)
        self.masker = DataMasker(privacy_config)

    def _rows(self, path):
        ext = path.suffix.lower()
        if ext == ".csv":
            stream, _ = open_text_file(path, newline="")
            with stream:
                sample = stream.read(8192)
                stream.seek(0)
                yield path.name, csv.reader(stream, delimiter=detect_csv_delimiter(sample), strict=True)
        elif ext == ".xlsx":
            import openpyxl
            workbook = openpyxl.load_workbook(path, read_only=True, data_only=True)
            try:
                for sheet in workbook.worksheets:
                    yield sheet.title, sheet.iter_rows(values_only=True)
            finally:
                workbook.close()
        elif ext == ".xls":
            import xlrd
            workbook = xlrd.open_workbook(str(path), on_demand=True)
            try:
                for sheet in workbook.sheets():
                    yield sheet.name, (sheet.row_values(i) for i in range(sheet.nrows))
            finally:
                workbook.release_resources()

    def scan_file(self, file_path, header_row_number=None):
        path = Path(file_path)
        findings, sheet_summaries = [], []
        if not self.config.get("enabled", True):
            return {"status": "SKIPPED", "findings": [], "sheets_scanned": 0}
        if path.suffix.lower() not in self.SUPPORTED:
            return {"status": "SKIPPED", "findings": [], "sheets_scanned": 0,
                    "reason": "Privacy content scanning supports CSV, XLSX and XLS."}
        if not path.is_file():
            return {"status": "FAILED", "findings": [create_finding(
                "PRIVACY_INPUT_UNAVAILABLE", "privacy_scan_failed",
                "Privacy scan input is unavailable.", severity="ERROR")], "sheets_scanned": 0}

        detection_cfg = self.config.get("detection", {})
        scan_content = (detection_cfg.get("content_based_detection", True)
                        and detection_cfg.get("pattern_based_detection", True)
                        and detection_cfg.get("automatic_sensitive_data_profiling", True))
        enabled_types = self.detector.enabled_field_types()
        for sheet_name, rows in self._rows(path):
            iterator = iter(rows)
            scan_limit = max(20, int(detection_cfg.get("header_scan_limit", 20)))
            scan_rows = []
            for _ in range(scan_limit):
                try:
                    scan_rows.append(list(next(iterator)))
                except StopIteration:
                    break
            header_index = detect_header_row(
                scan_rows,
                header_row_number=header_row_number,
                scan_limit=scan_limit,
                infer_datatype=SchemaProfiler.infer_datatype,
            ) if scan_rows else None
            if header_index is None:
                findings.append(create_finding(
                    code="PRIVACY_HEADER_NOT_DETECTED",
                    finding_type="privacy_classification_review",
                    message="Privacy scan could not identify a header row for this worksheet.",
                    location={"sheet": sheet_name},
                    metadata={"classification": "REVIEW", "detection_method": "HEADER_DETECTION"},
                    severity="WARNING",
                ))
                sheet_summaries.append({"sheet_name": sheet_name, "header_row_number": None,
                                        "status": "NO_HEADER_DETECTED"})
                continue
            header = scan_rows[header_index]
            data_rows = chain(scan_rows[header_index + 1:], iterator)
            header_row = header_index + 1
            # Header-based findings are recorded once per column, not once per row.
            for col_index, raw_name in enumerate(header):
                col_name = str(raw_name) if raw_name is not None else f"column_{col_index+1}"
                hit = self.detector.detect_column(col_name) if detection_cfg.get("header_based_detection", True) else None
                if hit:
                    classification = self.classifier.classify(hit["category"], hit["field_type"])
                    findings.append(create_finding(
                        code="SENSITIVE_COLUMN_DETECTED", finding_type="sensitive_data_detected",
                        message=f"Sensitive field {hit['field_type']} identified by column name.",
                        location={"sheet": sheet_name, "row": header_row, "column": col_name,
                                  "column_position": col_index + 1},
                        metadata={"category": hit["category"], "field_type": hit["field_type"],
                                  "detection_method": "COLUMN_NAME", "confidence": hit["confidence"],
                                  "classification": classification}, severity="WARNING"))
            if scan_content:
                for row_number, row in enumerate(data_rows, start=header_row + 1):
                    for col_index, value in enumerate(row):
                        if value is None or not str(value).strip():
                            continue
                        col_name = str(header[col_index]) if col_index < len(header) else f"column_{col_index+1}"
                        if not detection_cfg.get("scan_all_columns", True) and not self.detector.detect_column(col_name):
                            continue
                        hits = self.detector.detect_value(value, enabled_types, column_name=col_name)
                        for hit in hits:
                            classification = self.classifier.classify(hit["category"], hit["field_type"])
                            findings.append(create_finding(
                                code="SENSITIVE_DATA_PATTERN_DETECTED", finding_type="sensitive_data_detected",
                                message=f"Potential {hit['field_type']} data detected by content pattern.",
                                location={"sheet": sheet_name, "row": row_number, "column": col_name,
                                          "column_position": col_index + 1},
                                metadata={"category": hit["category"], "field_type": hit["field_type"],
                                          "detection_method": "PATTERN", "confidence": hit["confidence"],
                                          "classification": classification}, severity="WARNING"))
            sheet_summaries.append({"sheet_name": sheet_name, "header_row_number": header_row,
                                    "status": "SCANNED"})
            if not detection_cfg.get("scan_all_supported_sheets", True):
                break
        return {"status": "PASSED", "findings": findings, "sheets_scanned": len(sheet_summaries),
                "sheet_summaries": sheet_summaries, "raw_values_stored": False}
