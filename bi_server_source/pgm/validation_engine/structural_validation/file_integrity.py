"""
File Integrity Validator

Checks basic file integrity before structural validation.
"""

import csv
import zipfile
from pathlib import Path


SUPPORTED_FORMATS = {".csv", ".xlsx"}


def validate_file_integrity(file_path):
    path = Path(file_path)
    issues = []

    if not path.exists():
        return {
            "valid": False,
            "issues": ["File does not exist."]
        }

    if not path.is_file():
        return {
            "valid": False,
            "issues": ["Path is not a file."]
        }

    if path.stat().st_size == 0:
        return {
            "valid": False,
            "issues": ["File is empty."]
        }

    extension = path.suffix.lower()

    if extension not in SUPPORTED_FORMATS:
        return {
            "valid": False,
            "issues": [
                f"Unsupported file format: {extension or 'unknown'}."
            ]
        }

    try:
        if extension == ".xlsx":
            validate_xlsx(path)

        elif extension == ".csv":
            validate_csv(path)

    except Exception as exc:
        issues.append(
            f"File integrity check failed: {type(exc).__name__}."
        )

    return {
        "valid": len(issues) == 0,
        "file_name": path.name,
        "file_format": extension,
        "file_size_bytes": path.stat().st_size,
        "issues": issues
    }


def validate_xlsx(path):
    """Check XLSX ZIP structure and required workbook content."""

    if not zipfile.is_zipfile(path):
        raise ValueError("Invalid XLSX archive.")

    with zipfile.ZipFile(path, "r") as archive:
        bad_file = archive.testzip()

        if bad_file:
            raise ValueError("Corrupt XLSX archive entry.")

        required_entries = {
            "[Content_Types].xml",
            "xl/workbook.xml"
        }

        available_entries = set(archive.namelist())

        if not required_entries.issubset(available_entries):
            raise ValueError("Missing required XLSX components.")


def validate_csv(path):
    """Check CSV readability and encoding."""

    with open(
        path,
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        sample = file.read(8192)

        if not sample.strip():
            raise ValueError("CSV contains no readable content.")

        file.seek(0)

        try:
            dialect = csv.Sniffer().sniff(sample)
        except csv.Error:
            dialect = csv.excel

        reader = csv.reader(file, dialect)

        first_row = next(reader, None)

        if first_row is None:
            raise ValueError("CSV has no readable rows.")
