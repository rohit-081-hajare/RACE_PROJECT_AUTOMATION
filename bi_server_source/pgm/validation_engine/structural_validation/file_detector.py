"""
RACE PROJECT AUTOMATION
Module: Dynamic File Detector

JIRA: RACEBI-1301

Purpose:
    Identify incoming file formats dynamically.
    Validate file signatures and basic file integrity.
    Detect unsupported and corrupted files.

Supported formats:
    XLSX, XLS, CSV
"""

import csv
from pathlib import Path
import zipfile


SUPPORTED_FORMATS = {
    ".xlsx": "XLSX",
    ".xls": "XLS",
    ".csv": "CSV",
}

XLS_SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")


def detect_file_type(file_path):

    path = Path(file_path)

    result = {
        "file_name": path.name,
        "file_type": None,
        "status": "FAILED",
        "message": None,
    }

    # 1. File existence
    if not path.exists() or not path.is_file():
        result["message"] = "File does not exist or is not a regular file."
        return result

    # 2. Empty file detection
    if path.stat().st_size == 0:
        result["message"] = "Empty file detected."
        return result

    extension = path.suffix.lower()

    # 3. XLSX detection
    if extension == ".xlsx":

        try:
            with zipfile.ZipFile(path, "r") as archive:

                required_files = {
                    "[Content_Types].xml",
                    "xl/workbook.xml",
                }

                if not required_files.issubset(set(archive.namelist())):
                    result["message"] = "Invalid XLSX workbook structure."
                    return result

            result["file_type"] = "XLSX"
            result["status"] = "PASSED"
            result["message"] = "Valid XLSX container detected."

        except (zipfile.BadZipFile, OSError):
            result["message"] = "Corrupted or invalid XLSX file."

        return result

    # 4. XLS detection
    if extension == ".xls":

        try:
            with path.open("rb") as file:
                signature = file.read(8)

            if signature != XLS_SIGNATURE:
                result["message"] = "Invalid XLS file signature."
                return result

            result["file_type"] = "XLS"
            result["status"] = "PASSED"
            result["message"] = "XLS file signature detected."

        except OSError:
            result["message"] = "Unable to read XLS file."

        return result

    # 5. CSV detection
    if extension == ".csv":

        try:
            with path.open("rb") as file:
                sample = file.read(8192)

            if not sample:
                result["message"] = "Empty CSV file."
                return result

            if b"\x00" in sample:
                result["message"] = "Invalid text encoding or binary content."
                return result

            text = sample.decode("utf-8-sig")

            try:
                dialect = csv.Sniffer().sniff(
                    text,
                    delimiters=",;\t|"
                )

                delimiter = dialect.delimiter

            except csv.Error:
                # A single-column CSV may not contain delimiters.
                delimiter = None

            result["file_type"] = "CSV"
            result["status"] = "PASSED"
            result["message"] = "CSV text content detected."
            result["delimiter"] = delimiter

        except (UnicodeDecodeError, OSError):
            result["message"] = "Unable to decode CSV content."

        return result

    # 6. Unsupported format
    result["message"] = (
        f"Unsupported file extension: {extension or 'No extension'}"
    )

    return result


# ----------------------------------------------------------
# MAIN EXECUTION
# ----------------------------------------------------------

if __name__ == "__main__":

    import sys

    if len(sys.argv) != 2:
        print("Usage: python file_detector.py <file_path>")
        sys.exit(2)

    detection = detect_file_type(sys.argv[1])

    print("\nRACE FILE DETECTION RESULT")
    print("-" * 40)

    for key, value in detection.items():
        print(f"{key}: {value}")

    sys.exit(0 if detection["status"] == "PASSED" else 1)
