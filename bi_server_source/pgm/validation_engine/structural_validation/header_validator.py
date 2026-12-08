"""
RACE Project Automation
Dynamic Header Validator
JIRA: RACEBI-1301

Responsibilities:
    - Detect missing headers.
    - Detect blank headers.
    - Detect duplicate headers.
    - Normalize headers for comparison.
    - Validate CSV headers.
    - Validate XLSX worksheet headers.
    - Support dynamic column counts.
    - Generate standardized validation findings.

Scope:
    Structural validation only.

Privacy:
    Raw cell values are never included in findings.
"""

import csv
import re

from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from ..validation_contract import create_finding
except ImportError:
    from validation_contract import create_finding


# ==========================================================
# CONSTANTS
# ==========================================================

SUPPORTED_FORMATS = {
    ".csv",
    ".xlsx",
}

DEFAULT_DELIMITERS = ",;\t|"


# ==========================================================
# EXCEPTIONS
# ==========================================================

class HeaderValidationError(Exception):
    """Raised when header validation cannot be completed."""


# ==========================================================
# HEADER NORMALIZATION
# ==========================================================

def normalize_header(value: Any) -> str:
    """
    Normalize a header for duplicate detection.

    Normalization:
        1. Convert to string.
        2. Remove leading/trailing whitespace.
        3. Collapse repeated whitespace.
        4. Apply case folding.

    Examples:
        Employee ID
        employee id
        EMPLOYEE ID

    All normalize to:
        employee id
    """

    if value is None:
        return ""

    value = str(value).strip()

    value = re.sub(
        r"\s+",
        " ",
        value
    )

    return value.casefold()


# ==========================================================
# FINDING GENERATION
# ==========================================================

def _create_header_finding(
    code: str,
    finding_type: str,
    message: str,
    column_positions: Optional[List[int]] = None,
    worksheet: Optional[str] = None,
    metadata: Optional[Dict] = None
) -> Dict:
    """Create a standardized header validation finding."""

    location = {}

    if worksheet is not None:
        location["worksheet"] = worksheet

    if column_positions is not None:
        location["column_positions"] = column_positions

    finding_metadata = metadata or {}

    return create_finding(
        code=code,
        finding_type=finding_type,
        message=message,
        location=location,
        metadata=finding_metadata,
        severity="ERROR"
    )


# ==========================================================
# HEADER VALIDATION ENGINE
# ==========================================================

def validate_headers(
    headers: Optional[List[Any]],
    worksheet: Optional[str] = None
) -> Dict:
    """
    Validate a dynamically discovered header list.

    Checks:
        - Missing headers.
        - Blank headers.
        - Duplicate headers.

    Returns:
        Standardized validation result with legacy-compatible
        valid, total_columns, issues and headers fields.
    """

    findings = []
    issues = []

    if headers is None or len(headers) == 0:

        finding = _create_header_finding(
            code="HEADER_BLANK",
            finding_type="blank_header",
            message="No headers were found.",
            worksheet=worksheet,
            metadata={
                "reason": "EMPTY_HEADER_ROW"
            }
        )

        findings.append(finding)
        issues.append("No headers found.")

        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "findings": findings,
            "issues": issues,
            "headers": []
        }

    if not isinstance(headers, (list, tuple)):
        raise HeaderValidationError(
            "Headers must be provided as a list or tuple."
        )

    positions = defaultdict(list)

    normalized_headers = []

    display_headers = []

    # ------------------------------------------------------
    # INDIVIDUAL HEADER VALIDATION
    # ------------------------------------------------------

    for index, header in enumerate(headers, start=1):

        normalized = normalize_header(header)

        normalized_headers.append(normalized)

        display_headers.append(
            str(header).strip()
            if header is not None
            else ""
        )

        if not normalized:

            finding = _create_header_finding(
                code="HEADER_BLANK",
                finding_type="blank_header",
                message=(
                    f"Blank header detected at column position {index}."
                ),
                column_positions=[index],
                worksheet=worksheet,
                metadata={
                    "column_position": index
                }
            )

            findings.append(finding)

            issues.append(
                f"Blank header detected at column position {index}."
            )

            continue

        positions[normalized].append(index)

    # ------------------------------------------------------
    # DUPLICATE HEADER DETECTION
    # ------------------------------------------------------

    for normalized_name, indexes in positions.items():

        if len(indexes) > 1:

            finding = _create_header_finding(
                code="HEADER_DUPLICATE",
                finding_type="duplicate_header",
                message=(
                    "Duplicate headers detected at column positions "
                    f"{indexes}."
                ),
                column_positions=indexes,
                worksheet=worksheet,
                metadata={
                    "duplicate_count": len(indexes)
                }
            )

            findings.append(finding)

            issues.append(
                "Duplicate header detected at column positions "
                f"{indexes}."
            )

    # ------------------------------------------------------
    # FINAL RESULT
    # ------------------------------------------------------

    valid = len(findings) == 0

    return {
        "status": "PASSED" if valid else "FAILED",
        "valid": valid,
        "total_columns": len(headers),
        "findings": findings,
        "issues": issues,
        "headers": display_headers
    }


# ==========================================================
# CSV HEADER VALIDATION
# ==========================================================

def validate_csv_headers(
    file_path,
    delimiter: Optional[str] = None
) -> Dict:
    """
    Read and validate the first row of a CSV file.

    Supports:
        - UTF-8
        - UTF-8 with BOM
        - Explicit delimiter
        - Automatic delimiter detection

    Does not return raw data rows.
    """

    path = Path(file_path).expanduser()

    if not path.exists() or not path.is_file():

        finding = _create_header_finding(
            code="HEADER_VALIDATION_FAILED",
            finding_type="header_validation_failed",
            message="CSV file does not exist."
        )

        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "findings": [finding],
            "issues": ["CSV file does not exist."],
            "headers": []
        }

    try:

        with path.open(
            "r",
            encoding="utf-8-sig",
            newline=""
        ) as file:

            sample = file.read(8192)

            file.seek(0)

            if not sample.strip():

                return validate_headers(
                    [],
                    worksheet=None
                )

            if delimiter is None:

                try:

                    detected_dialect = csv.Sniffer().sniff(
                        sample,
                        delimiters=DEFAULT_DELIMITERS
                    )

                    delimiter = detected_dialect.delimiter

                except csv.Error:

                    delimiter = ","

            if not isinstance(delimiter, str) or len(delimiter) != 1:
                raise HeaderValidationError(
                    "CSV delimiter must be a single character."
                )

            reader = csv.reader(
                file,
                delimiter=delimiter,
                strict=True
            )

            headers = next(reader, None)

            result = validate_headers(headers)

            result["file_name"] = path.name
            result["file_type"] = "CSV"
            result["delimiter"] = delimiter

            return result

    except UnicodeError:

        finding = _create_header_finding(
            code="HEADER_VALIDATION_FAILED",
            finding_type="header_validation_failed",
            message="Unable to decode CSV header using UTF-8."
        )

        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "findings": [finding],
            "issues": [
                "Unable to decode CSV header using UTF-8."
            ],
            "headers": []
        }

    except (OSError, csv.Error, HeaderValidationError) as exc:

        finding = _create_header_finding(
            code="HEADER_VALIDATION_FAILED",
            finding_type="header_validation_failed",
            message=(
                "CSV header validation failed: "
                f"{type(exc).__name__}."
            )
        )

        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "findings": [finding],
            "issues": [
                f"CSV header validation failed: {type(exc).__name__}."
            ],
            "headers": []
        }


# ==========================================================
# XLSX HEADER VALIDATION
# ==========================================================

def validate_xlsx_headers(
    file_path,
    sheet_name: Optional[str] = None
) -> Dict:
    """
    Read and validate the first row of an XLSX worksheet.

    If sheet_name is None:
        All worksheets are validated.

    If sheet_name is supplied:
        Only the requested worksheet is validated.
    """

    path = Path(file_path).expanduser()

    if not path.exists() or not path.is_file():

        finding = _create_header_finding(
            code="HEADER_VALIDATION_FAILED",
            finding_type="header_validation_failed",
            message="XLSX file does not exist."
        )

        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "findings": [finding],
            "issues": ["XLSX file does not exist."],
            "worksheets": []
        }

    try:

        from openpyxl import load_workbook

    except ImportError:

        finding = _create_header_finding(
            code="HEADER_VALIDATION_FAILED",
            finding_type="header_validation_failed",
            message="Missing dependency: openpyxl."
        )

        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "findings": [finding],
            "issues": ["Missing dependency: openpyxl."],
            "worksheets": []
        }

    workbook = None

    try:

        workbook = load_workbook(
            filename=path,
            read_only=True,
            data_only=False
        )

        if not workbook.sheetnames:

            finding = _create_header_finding(
                code="HEADER_BLANK",
                finding_type="blank_header",
                message="XLSX workbook contains no worksheets."
            )

            return {
                "status": "FAILED",
                "valid": False,
                "total_columns": 0,
                "findings": [finding],
                "issues": [
                    "XLSX workbook contains no worksheets."
                ],
                "worksheets": []
            }

        if sheet_name is not None:

            if sheet_name not in workbook.sheetnames:

                finding = _create_header_finding(
                    code="HEADER_VALIDATION_FAILED",
                    finding_type="header_validation_failed",
                    message="Requested worksheet was not found.",
                    worksheet=sheet_name
                )

                return {
                    "status": "FAILED",
                    "valid": False,
                    "total_columns": 0,
                    "findings": [finding],
                    "issues": [
                        "Requested worksheet was not found."
                    ],
                    "worksheets": []
                }

            selected_sheets = [
                workbook[sheet_name]
            ]

        else:

            selected_sheets = workbook.worksheets

        worksheet_results = []
        all_findings = []
        all_issues = []

        total_columns = 0

        # --------------------------------------------------
        # VALIDATE EACH WORKSHEET
        # --------------------------------------------------

        for worksheet in selected_sheets:

            first_row = next(
                worksheet.iter_rows(
                    min_row=1,
                    max_row=1,
                    values_only=True
                ),
                None
            )

            if first_row is None:

                result = validate_headers(
                    [],
                    worksheet=worksheet.title
                )

            else:

                result = validate_headers(
                    list(first_row),
                    worksheet=worksheet.title
                )

            worksheet_results.append({
                "sheet_name": worksheet.title,
                "status": result["status"],
                "valid": result["valid"],
                "total_columns": result["total_columns"],
                "findings": result["findings"],
                "issues": result["issues"],
                "headers": result["headers"]
            })

            total_columns += result["total_columns"]

            all_findings.extend(
                result["findings"]
            )

            all_issues.extend(
                result["issues"]
            )

        valid = len(all_findings) == 0

        return {
            "status": "PASSED" if valid else "FAILED",
            "valid": valid,
            "file_name": path.name,
            "file_type": "XLSX",
            "total_columns": total_columns,
            "worksheet_count": len(worksheet_results),
            "findings": all_findings,
            "issues": all_issues,
            "worksheets": worksheet_results
        }

    except Exception as exc:

        finding = _create_header_finding(
            code="HEADER_VALIDATION_FAILED",
            finding_type="header_validation_failed",
            message=(
                "XLSX header validation failed: "
                f"{type(exc).__name__}."
            )
        )

        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "findings": [finding],
            "issues": [
                f"XLSX header validation failed: {type(exc).__name__}."
            ],
            "worksheets": []
        }

    finally:

        if workbook is not None:
            workbook.close()


# ==========================================================
# FILE-LEVEL HEADER VALIDATION
# ==========================================================

def validate_file_headers(
    file_path,
    sheet_name: Optional[str] = None,
    delimiter: Optional[str] = None
) -> Dict:
    """
    Automatically select the header validator by extension.

    Supported:
        CSV
        XLSX
    """

    path = Path(file_path).expanduser()

    if not path.exists() or not path.is_file():

        finding = _create_header_finding(
            code="HEADER_VALIDATION_FAILED",
            finding_type="header_validation_failed",
            message="File does not exist or is not a regular file."
        )

        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "findings": [finding],
            "issues": [
                "File does not exist or is not a regular file."
            ],
            "headers": []
        }

    extension = path.suffix.lower()

    if extension not in SUPPORTED_FORMATS:

        finding = _create_header_finding(
            code="HEADER_VALIDATION_FAILED",
            finding_type="header_validation_failed",
            message=(
                "Header validation is not supported for "
                f"extension {extension or 'unknown'}."
            ),
            metadata={
                "extension": extension
            }
        )

        return {
            "status": "FAILED",
            "valid": False,
            "total_columns": 0,
            "findings": [finding],
            "issues": [
                "Unsupported header validation format."
            ],
            "headers": []
        }

    if extension == ".csv":

        if sheet_name is not None:

            finding = _create_header_finding(
                code="HEADER_VALIDATION_FAILED",
                finding_type="header_validation_failed",
                message="CSV files do not support worksheet selection."
            )

            return {
                "status": "FAILED",
                "valid": False,
                "total_columns": 0,
                "findings": [finding],
                "issues": [
                    "CSV files do not support worksheet selection."
                ],
                "headers": []
            }

        return validate_csv_headers(
            path,
            delimiter=delimiter
        )

    if extension == ".xlsx":

        return validate_xlsx_headers(
            path,
            sheet_name=sheet_name
        )

    return {
        "status": "FAILED",
        "valid": False,
        "total_columns": 0,
        "findings": [],
        "issues": ["Unsupported format."],
        "headers": []
    }


# ==========================================================
# COMMAND LINE EXECUTION
# ==========================================================

if __name__ == "__main__":

    import json
    import sys

    if len(sys.argv) < 2 or len(sys.argv) > 3:

        print(
            "Usage: python header_validator.py "
            "<file_path> [sheet_name]"
        )

        sys.exit(2)

    input_file = sys.argv[1]

    input_sheet = (
        sys.argv[2]
        if len(sys.argv) == 3
        else None
    )

    result = validate_file_headers(
        input_file,
        sheet_name=input_sheet
    )

    print(
        json.dumps(
            result,
            indent=4,
            default=str
        )
    )

    sys.exit(
        0 if result["valid"] else 1
    )
