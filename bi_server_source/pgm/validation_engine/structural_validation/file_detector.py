"""
RACE Project Automation - Dynamic File Detector
JIRA: RACEBI-1301

Identifies supported incoming files using extension and content checks.

Supported:
    Tabular: XLSX, XLS, CSV
    Source: PY, SAS, SQL, SH
    Text: TXT
    Container: AVRO

Full integrity validation is handled separately.
"""

from __future__ import annotations

import csv
import codecs
import json
import os
import zipfile

from pathlib import Path
from typing import Any, Dict, Optional, Set

try:
    from ..validation_contract import create_finding
except ImportError:
    try:
        from validation_contract import create_finding
    except ImportError:
        create_finding = None


FORMAT_FAMILIES = {
    ".xlsx": ("XLSX", "TABULAR"),
    ".xls": ("XLS", "TABULAR"),
    ".csv": ("CSV", "TABULAR"),
    ".avro": ("AVRO", "CONTAINER"),
    ".py": ("PYTHON", "SOURCE"),
    ".sas": ("SAS", "SOURCE"),
    ".sql": ("SQL", "SOURCE"),
    ".sh": ("SHELL", "SOURCE"),
    ".txt": ("TEXT", "TEXT"),
}

SUPPORTED_FORMATS = {
    extension: details[0]
    for extension, details in FORMAT_FAMILIES.items()
}

XLS_SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")
AVRO_SIGNATURE = b"Obj\x01"

XLSX_REQUIRED_ENTRIES = {
    "[Content_Types].xml",
    "xl/workbook.xml",
}

SAMPLE_BYTES = 8192


class FileDetectionError(ValueError):
    """Raised when detector configuration is invalid."""


def _finding(code, finding_type, message, **metadata):

    if create_finding is not None:
        return create_finding(
            code=code,
            finding_type=finding_type,
            message=message,
            metadata=metadata,
            severity="ERROR",
        )

    return {
        "code": code,
        "type": finding_type,
        "message": message,
        "location": {},
        "metadata": metadata,
        "action": None,
        "severity": "ERROR",
    }


def _decode_text_sample(sample):

    if sample.startswith((
        codecs.BOM_UTF16_LE,
        codecs.BOM_UTF16_BE
    )):
        return sample.decode("utf-16")

    return sample.decode("utf-8-sig")


def _configured_extensions(config):

    if config is None:
        return set(FORMAT_FAMILIES)

    if not isinstance(config, dict):
        raise FileDetectionError(
            "file_detection configuration must be a mapping."
        )

    configured = config.get("supported_formats")

    if configured is None:
        return set(FORMAT_FAMILIES)

    if not isinstance(configured, list):
        raise FileDetectionError(
            "file_detection.supported_formats must be a list."
        )

    extensions = set()

    for item in configured:

        if not isinstance(item, str) or not item.strip():
            raise FileDetectionError(
                "Every supported format must be a non-empty string."
            )

        extension = item.strip().lower()

        if not extension.startswith("."):
            extension = f".{extension}"

        if extension not in FORMAT_FAMILIES:
            raise FileDetectionError(
                f"Unsupported configured format: {item}"
            )

        extensions.add(extension)

    return extensions


def _inspect_xlsx(path):

    if not zipfile.is_zipfile(path):
        raise ValueError("Invalid XLSX container.")

    with zipfile.ZipFile(path, "r") as archive:

        bad_entry = archive.testzip()

        if bad_entry is not None:
            raise ValueError("Corrupt XLSX archive entry.")

        names = set(archive.namelist())

        if not XLSX_REQUIRED_ENTRIES.issubset(names):
            raise ValueError(
                "Required XLSX workbook components are missing."
            )


def _inspect_csv(path):

    with path.open("rb") as stream:
        sample = stream.read(SAMPLE_BYTES)

    if not sample:
        raise ValueError("CSV contains no content.")

    if (
        b"\x00" in sample
        and not sample.startswith((
            codecs.BOM_UTF16_LE,
            codecs.BOM_UTF16_BE
        ))
    ):
        raise ValueError("CSV may contain binary content.")

    text = _decode_text_sample(sample)

    if not text.strip():
        raise ValueError("CSV contains only whitespace.")

    try:
        dialect = csv.Sniffer().sniff(
            text,
            delimiters=",;\t|"
        )
        return dialect.delimiter

    except csv.Error:
        # Single-column CSV files are valid.
        return None


def _inspect_text(path):

    with path.open("rb") as stream:
        sample = stream.read(SAMPLE_BYTES)

    if not sample:
        raise ValueError("File contains no content.")

    if (
        b"\x00" in sample
        and not sample.startswith((
            codecs.BOM_UTF16_LE,
            codecs.BOM_UTF16_BE
        ))
    ):
        raise ValueError("File may contain binary content.")

    _decode_text_sample(sample)


def _inspect_file(path, file_type):

    if file_type == "XLSX":
        _inspect_xlsx(path)

    elif file_type == "XLS":

        with path.open("rb") as stream:
            signature = stream.read(len(XLS_SIGNATURE))

        if signature != XLS_SIGNATURE:
            raise ValueError("Invalid XLS signature.")

    elif file_type == "CSV":
        return _inspect_csv(path)

    elif file_type == "AVRO":

        with path.open("rb") as stream:
            signature = stream.read(len(AVRO_SIGNATURE))

        if signature != AVRO_SIGNATURE:
            raise ValueError("Invalid Avro signature.")

    elif file_type in {
        "PYTHON",
        "SAS",
        "SQL",
        "SHELL",
        "TEXT",
    }:
        _inspect_text(path)

    return None


def detect_file_type(file_path, config=None):
    """
    Identify an incoming file.

    Args:
        file_path: Incoming file path.
        config: Optional file_detection YAML section.

    Returns:
        Standardized detection result.
    """

    try:
        path = Path(file_path).expanduser()

    except (TypeError, ValueError):

        path = None

    result = {
        "file_name": path.name if path is not None else None,
        "file_extension": (
            path.suffix.lower()
            if path is not None else None
        ),
        "file_type": None,
        "file_family": None,
        "status": "FAILED",
        "message": None,
        "delimiter": None,
        "findings": [],
    }

    def fail(code, finding_type, message, **metadata):

        result["message"] = message

        result["findings"].append(
            _finding(
                code,
                finding_type,
                message,
                **metadata
            )
        )

        return result

    if path is None:
        return fail(
            "FILE_INVALID_PATH",
            "invalid_path",
            "File path is invalid."
        )

    try:

        if not path.exists() or not path.is_file():
            return fail(
                "FILE_NOT_FOUND",
                "file_not_found",
                "File does not exist or is not a regular file."
            )

        if path.stat().st_size == 0:
            return fail(
                "FILE_EMPTY",
                "empty_file",
                "Empty file detected."
            )

        extension = path.suffix.lower()

        allowed = _configured_extensions(config)

        if extension not in allowed:
            return fail(
                "FILE_UNSUPPORTED_FORMAT",
                "unsupported_format",
                f"Unsupported file extension: "
                f"{extension or 'no extension'}.",
                extension=extension,
            )

        file_type, family = FORMAT_FAMILIES[extension]

        delimiter = _inspect_file(path, file_type)

        result.update({
            "file_type": file_type,
            "file_family": family,
            "status": "PASSED",
            "message": (
                f"{file_type} format identified successfully."
            ),
            "delimiter": delimiter,
        })

        return result

    except FileDetectionError as exc:

        return fail(
            "FILE_DETECTOR_CONFIGURATION_ERROR",
            "configuration_error",
            str(exc)
        )

    except (
        OSError,
        UnicodeError,
        ValueError,
        zipfile.BadZipFile,
        csv.Error
    ) as exc:

        return fail(
            "FILE_FORMAT_VALIDATION_FAILED",
            "format_validation_failed",
            f"File format identification failed "
            f"({type(exc).__name__}).",
            detected_extension=result.get("file_extension"),
        )


if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser(
        description="Identify an incoming RACE file."
    )

    parser.add_argument(
        "file_path",
        help="Path to the incoming file"
    )

    args = parser.parse_args()

    detection = detect_file_type(args.file_path)

    print(json.dumps(detection, indent=2))

    raise SystemExit(
        0 if detection["status"] == "PASSED" else 1
    )
