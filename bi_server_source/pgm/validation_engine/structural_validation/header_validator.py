"""
RACE Project Automation
Dynamic Header Validator
JIRA: RACEBI-1301

Header validation shares encoding and header-row detection rules with
file integrity validation and schema profiling.
"""

import csv
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from ..validation_contract import create_finding
except ImportError:
    from validation_contract import create_finding

try:
    from .text_file_utils import open_text_file, validate_text_file, detect_csv_delimiter
    from .header_detection import detect_header_row
except ImportError:
    from text_file_utils import open_text_file, validate_text_file, detect_csv_delimiter
    from header_detection import detect_header_row


SUPPORTED_FORMATS = {".csv", ".xlsx"}
DEFAULT_DELIMITERS = ",;\t|"
DEFAULT_HEADER_SCAN_LIMIT = 20


class HeaderValidationError(Exception):
    """Raised when header validation cannot be completed."""


def normalize_header(value: Any) -> str:
    """Normalize whitespace and case for duplicate detection."""
    if value is None:
        return ""
    return " ".join(str(value).strip().split()).casefold()


def _create_header_finding(
    code: str,
    finding_type: str,
    message: str,
    column_positions: Optional[List[int]] = None,
    worksheet: Optional[str] = None,
    metadata: Optional[Dict] = None,
) -> Dict:
    location = {}
    if worksheet is not None:
        location["worksheet"] = worksheet
    if column_positions is not None:
        location["column_positions"] = column_positions

    return create_finding(
        code=code,
        finding_type=finding_type,
        message=message,
        location=location,
        metadata=metadata or {},
        severity="ERROR",
    )


def _failed_result(message, code="HEADER_VALIDATION_FAILED",
                   finding_type="header_validation_failed",
                   worksheet=None, metadata=None):
    finding = _create_header_finding(
        code=code,
        finding_type=finding_type,
        message=message,
        worksheet=worksheet,
        metadata=metadata,
    )
    return {
        "status": "FAILED",
        "valid": False,
        "total_columns": 0,
        "header_row_number": None,
        "findings": [finding],
        "issues": [message],
        "headers": [],
    }


def validate_headers(
    headers: Optional[List[Any]],
    worksheet: Optional[str] = None,
    header_row_number: Optional[int] = None,
) -> Dict:
    """Validate one selected header row and return standardized findings."""
    if headers is None:
        headers = []

    if not isinstance(headers, (list, tuple)):
        raise HeaderValidationError(
            "Headers must be provided as a list or tuple."
        )

    findings = []
    issues = []

    if not headers:
        finding = _create_header_finding(
            code="HEADER_BLANK",
            finding_type="blank_header",
            message="No headers were found.",
            worksheet=worksheet,
            metadata={"reason": "EMPTY_HEADER_ROW"},
        )
        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "header_row_number": header_row_number,
            "findings": [finding],
            "issues": ["No headers found."],
            "headers": [],
        }

    positions = defaultdict(list)
    display_headers = []

    for index, header in enumerate(headers, start=1):
        normalized = normalize_header(header)
        display_headers.append(
            str(header).strip() if header is not None else ""
        )

        if not normalized:
            findings.append(_create_header_finding(
                code="HEADER_BLANK",
                finding_type="blank_header",
                message=f"Blank header detected at column position {index}.",
                column_positions=[index],
                worksheet=worksheet,
                metadata={"column_position": index},
            ))
            issues.append(
                f"Blank header detected at column position {index}."
            )
            continue

        positions[normalized].append(index)

    for normalized_name, indexes in positions.items():
        if len(indexes) > 1:
            findings.append(_create_header_finding(
                code="HEADER_DUPLICATE",
                finding_type="duplicate_header",
                message=(
                    "Duplicate headers detected at column positions "
                    f"{indexes}."
                ),
                column_positions=indexes,
                worksheet=worksheet,
                metadata={"duplicate_count": len(indexes)},
            ))
            issues.append(
                "Duplicate header detected at column positions "
                f"{indexes}."
            )

    valid = not findings
    return {
        "status": "PASSED" if valid else "FAILED",
        "valid": valid,
        "total_columns": len(headers),
        "header_row_number": header_row_number,
        "findings": findings,
        "issues": issues,
        "headers": display_headers,
    }


def _select_header(rows, header_row_number, header_scan_limit):
    scan_count = max(
        header_scan_limit,
        header_row_number or 0,
    )
    return detect_header_row(
        rows,
        header_row_number=header_row_number,
        scan_limit=scan_count,
    )


def validate_csv_headers(
    file_path,
    delimiter: Optional[str] = None,
    header_row_number: Optional[int] = None,
    header_scan_limit: int = DEFAULT_HEADER_SCAN_LIMIT,
) -> Dict:
    """Validate CSV headers using shared encoding and row-detection rules."""
    path = Path(file_path).expanduser()
    if not path.exists() or not path.is_file():
        return _failed_result("CSV file does not exist.")

    if (
        isinstance(header_scan_limit, bool)
        or not isinstance(header_scan_limit, int)
        or header_scan_limit < 1
    ):
        raise HeaderValidationError(
            "header_scan_limit must be a positive integer."
        )

    try:
        encoding = validate_text_file(path)
        file, _ = open_text_file(path, encoding=encoding, newline="")
        with file:
            sample = file.read(8192)
            file.seek(0)

            if not sample.strip():
                result = validate_headers(
                    [],
                    header_row_number=header_row_number,
                )
                result.update({
                    "file_name": path.name,
                    "file_type": "CSV",
                    "encoding": encoding,
                    "delimiter": delimiter or ",",
                })
                return result

            if delimiter is None:
                delimiter = detect_csv_delimiter(sample)
            elif not isinstance(delimiter, str) or len(delimiter) != 1:
                raise HeaderValidationError(
                    "CSV delimiter must be a single character."
                )

            reader = csv.reader(
                file,
                delimiter=delimiter,
                strict=True,
            )
            scan_count = max(
                header_scan_limit,
                header_row_number or 0,
            )
            rows = []
            for _ in range(scan_count):
                try:
                    rows.append(next(reader))
                except StopIteration:
                    break

            header_index = _select_header(
                rows,
                header_row_number,
                header_scan_limit,
            )

            if header_index is None:
                result = _failed_result(
                    "Unable to identify a header row in the configured scan range.",
                    code="HEADER_BLANK",
                    finding_type="blank_header",
                    metadata={
                        "scan_limit": scan_count,
                        "explicit_header_row": header_row_number,
                    },
                )
            else:
                result = validate_headers(
                    rows[header_index],
                    header_row_number=header_index + 1,
                )

            result.update({
                "file_name": path.name,
                "file_type": "CSV",
                "encoding": encoding,
                "delimiter": delimiter,
            })
            return result

    except (OSError, UnicodeError, csv.Error, HeaderValidationError) as exc:
        return _failed_result(
            "CSV header validation failed: "
            f"{type(exc).__name__}.",
            metadata={"error_type": type(exc).__name__},
        )


def validate_xlsx_headers(
    file_path,
    sheet_name: Optional[str] = None,
    header_row_number: Optional[int] = None,
    header_scan_limit: int = DEFAULT_HEADER_SCAN_LIMIT,
) -> Dict:
    """Validate selected header rows across one or all XLSX worksheets."""
    path = Path(file_path).expanduser()
    if not path.exists() or not path.is_file():
        return _failed_result("XLSX file does not exist.")

    if (
        isinstance(header_scan_limit, bool)
        or not isinstance(header_scan_limit, int)
        or header_scan_limit < 1
    ):
        raise HeaderValidationError(
            "header_scan_limit must be a positive integer."
        )

    try:
        from openpyxl import load_workbook
    except ImportError:
        return _failed_result(
            "Missing dependency: openpyxl.",
            metadata={"dependency": "openpyxl"},
        )

    workbook = None
    try:
        workbook = load_workbook(
            filename=path,
            read_only=True,
            data_only=False,
        )

        if not workbook.sheetnames:
            return _failed_result(
                "XLSX workbook contains no worksheets.",
                code="HEADER_BLANK",
                finding_type="blank_header",
            )

        if sheet_name is not None:
            if sheet_name not in workbook.sheetnames:
                return _failed_result(
                    "Requested worksheet was not found.",
                    worksheet=sheet_name,
                )
            worksheets = [workbook[sheet_name]]
        else:
            worksheets = workbook.worksheets

        worksheet_results = []
        all_findings = []
        all_issues = []
        total_columns = 0

        for worksheet in worksheets:
            scan_count = max(
                header_scan_limit,
                header_row_number or 0,
            )
            rows = []
            for row in worksheet.iter_rows(
                min_row=1,
                max_row=scan_count,
                values_only=True,
            ):
                rows.append(row)

            header_index = _select_header(
                rows,
                header_row_number,
                header_scan_limit,
            )

            if header_index is None:
                result = _failed_result(
                    "Unable to identify a header row in the configured scan range.",
                    code="HEADER_BLANK",
                    finding_type="blank_header",
                    worksheet=worksheet.title,
                    metadata={
                        "scan_limit": scan_count,
                        "explicit_header_row": header_row_number,
                    },
                )
            else:
                result = validate_headers(
                    list(rows[header_index]),
                    worksheet=worksheet.title,
                    header_row_number=header_index + 1,
                )

            worksheet_results.append({
                "sheet_name": worksheet.title,
                "status": result["status"],
                "valid": result["valid"],
                "total_columns": result["total_columns"],
                "header_row_number": result["header_row_number"],
                "findings": result["findings"],
                "issues": result["issues"],
                "headers": result["headers"],
            })
            total_columns += result["total_columns"]
            all_findings.extend(result["findings"])
            all_issues.extend(result["issues"])

        valid = not all_findings
        return {
            "status": "PASSED" if valid else "FAILED",
            "valid": valid,
            "file_name": path.name,
            "file_type": "XLSX",
            "total_columns": total_columns,
            "worksheet_count": len(worksheet_results),
            "findings": all_findings,
            "issues": all_issues,
            "worksheets": worksheet_results,
        }

    except Exception as exc:
        return _failed_result(
            "XLSX header validation failed: "
            f"{type(exc).__name__}.",
            metadata={"error_type": type(exc).__name__},
        )
    finally:
        if workbook is not None:
            workbook.close()


def validate_file_headers(
    file_path,
    sheet_name: Optional[str] = None,
    delimiter: Optional[str] = None,
    header_row_number: Optional[int] = None,
    header_scan_limit: Optional[int] = None,
    config: Optional[Dict] = None,
) -> Dict:
    """Dispatch header validation by extension and optional YAML settings."""
    if config is not None:
        if not isinstance(config, dict):
            raise HeaderValidationError(
                "Header validation configuration must be a mapping."
            )

        if "structural_validation" in config:
            config = config["structural_validation"]

        if not isinstance(config, dict):
            raise HeaderValidationError(
                "structural_validation configuration must be a mapping."
            )

        header_config = config.get("header_validation", config)
        if not isinstance(header_config, dict):
            raise HeaderValidationError(
                "header_validation configuration must be a mapping."
            )

        configured_limit = header_config.get(
            "header_scan_limit",
            DEFAULT_HEADER_SCAN_LIMIT,
        )
        if header_scan_limit is None:
            header_scan_limit = configured_limit

    if header_scan_limit is None:
        header_scan_limit = DEFAULT_HEADER_SCAN_LIMIT

    if (
        isinstance(header_scan_limit, bool)
        or not isinstance(header_scan_limit, int)
        or header_scan_limit < 1
    ):
        raise HeaderValidationError(
            "header_scan_limit must be a positive integer."
        )
    try:
        path = Path(file_path).expanduser()
    except (TypeError, ValueError):
        return _failed_result("Invalid file path.")

    if not path.exists() or not path.is_file():
        return _failed_result(
            "File does not exist or is not a regular file."
        )

    extension = path.suffix.lower()
    if extension not in SUPPORTED_FORMATS:
        return _failed_result(
            f"Header validation is not supported for extension "
            f"{extension or 'unknown'}.",
            metadata={"extension": extension},
        )

    if extension == ".csv":
        if sheet_name is not None:
            return _failed_result(
                "CSV files do not support worksheet selection."
            )
        return validate_csv_headers(
            path,
            delimiter=delimiter,
            header_row_number=header_row_number,
            header_scan_limit=header_scan_limit,
        )

    return validate_xlsx_headers(
        path,
        sheet_name=sheet_name,
        header_row_number=header_row_number,
        header_scan_limit=header_scan_limit,
    )


if __name__ == "__main__":
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(
        description="Validate CSV/XLSX headers."
    )
    parser.add_argument("file_path")
    parser.add_argument("--sheet")
    parser.add_argument("--delimiter")
    parser.add_argument("--header-row", type=int)
    parser.add_argument("--scan-limit", type=int, default=DEFAULT_HEADER_SCAN_LIMIT)
    args = parser.parse_args()

    result = validate_file_headers(
        args.file_path,
        sheet_name=args.sheet,
        delimiter=args.delimiter,
        header_row_number=args.header_row,
        header_scan_limit=args.scan_limit,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    raise SystemExit(0 if result["valid"] else 1)
