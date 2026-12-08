"""
Dynamic Header Validator

Responsibilities:
- Detect blank headers.
- Detect duplicate headers.
- Normalize headers for comparison.
- Validate CSV and XLSX header rows.
- Avoid hardcoded column names or column counts.
"""

import csv
import re
from collections import defaultdict
from pathlib import Path


def normalize_header(value):
    """Normalize a header for duplicate detection."""

    if value is None:
        return ""

    value = str(value).strip()
    value = re.sub(r"\s+", " ", value)

    return value.casefold()


def validate_headers(headers):
    """Validate a dynamically discovered list of headers."""

    issues = []
    normalized_headers = []
    positions = defaultdict(list)

    if not headers:
        return {
            "valid": False,
            "total_columns": 0,
            "issues": ["No headers found."],
            "headers": []
        }

    for index, header in enumerate(headers, start=1):
        normalized = normalize_header(header)

        normalized_headers.append(normalized)

        if not normalized:
            issues.append(
                f"Blank header detected at column position {index}."
            )
            continue

        positions[normalized].append(index)

    for header, indexes in positions.items():
        if len(indexes) > 1:
            issues.append(
                f"Duplicate header detected at column positions {indexes}."
            )

    return {
        "valid": len(issues) == 0,
        "total_columns": len(headers),
        "issues": issues,
        "headers": [
            str(header).strip() if header is not None else ""
            for header in headers
        ]
    }


def validate_csv_headers(file_path, delimiter=None):
    """Read and validate the first row of a CSV file."""

    try:
        with open(
            file_path,
            "r",
            encoding="utf-8-sig",
            newline=""
        ) as file:

            sample = file.read(8192)
            file.seek(0)

            if not sample.strip():
                return {
                    "valid": False,
                    "issues": ["CSV file is empty."]
                }

            if delimiter is None:
                try:
                    delimiter = csv.Sniffer().sniff(sample).delimiter
                except csv.Error:
                    delimiter = ","

            reader = csv.reader(file, delimiter=delimiter)
            headers = next(reader, None)

            return validate_headers(headers)

    except Exception as exc:
        return {
            "valid": False,
            "issues": [
                f"Unable to read CSV headers: {type(exc).__name__}"
            ]
        }


def validate_xlsx_headers(file_path, sheet_name=None):
    """Read and validate the first row of an XLSX worksheet."""

    try:
        from openpyxl import load_workbook

        workbook = load_workbook(
            filename=file_path,
            read_only=True,
            data_only=False
        )

        try:
            if sheet_name:
                if sheet_name not in workbook.sheetnames:
                    return {
                        "valid": False,
                        "issues": [
                            f"Worksheet '{sheet_name}' was not found."
                        ]
                    }

                worksheet = workbook[sheet_name]

            else:
                worksheet = workbook[workbook.sheetnames[0]]

            first_row = next(
                worksheet.iter_rows(
                    min_row=1,
                    max_row=1,
                    values_only=True
                ),
                None
            )

            if first_row is None:
                return {
                    "valid": False,
                    "issues": ["Worksheet is empty."]
                }

            return validate_headers(first_row)

        finally:
            workbook.close()

    except ImportError:
        return {
            "valid": False,
            "issues": [
                "Missing dependency: openpyxl."
            ]
        }

    except Exception as exc:
        return {
            "valid": False,
            "issues": [
                f"Unable to read XLSX headers: {type(exc).__name__}"
            ]
        }


def validate_file_headers(file_path, sheet_name=None):
    """Select the appropriate header validator by file extension."""

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        return {
            "valid": False,
            "issues": ["File does not exist."]
        }

    extension = path.suffix.lower()

    if extension == ".csv":
        return validate_csv_headers(path)

    if extension == ".xlsx":
        return validate_xlsx_headers(path, sheet_name)

    return {
        "valid": False,
        "issues": [
            f"Header validation is not yet implemented for {extension}."
        ]
    }
