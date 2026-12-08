"""
RACE Project Automation
File Integrity Validator
JIRA: RACEBI-1301

Performs deeper integrity validation after file detection.

Supported:
    XLSX, XLS, CSV, AVRO, PY, SAS, SQL, SH, TXT

Does not perform:
    Schema comparison
    Business validation
    Privacy classification
"""

import csv
import codecs
import struct
import zipfile

from pathlib import Path

try:
    import olefile
except ImportError:
    olefile = None

try:
    import openpyxl
except ImportError:
    openpyxl = None

try:
    import xlrd
except ImportError:
    xlrd = None

try:
    from ..validation_contract import create_finding
except ImportError:
    from validation_contract import create_finding

try:
    from .text_file_utils import validate_text_file, open_text_file, detect_csv_delimiter
    from .header_detection import detect_header_row
except ImportError:
    from text_file_utils import validate_text_file, open_text_file, detect_csv_delimiter
    from header_detection import detect_header_row


SUPPORTED_FORMATS = {
    ".xlsx": "XLSX",
    ".xls": "XLS",
    ".csv": "CSV",
    ".avro": "AVRO",
    ".py": "PYTHON",
    ".sas": "SAS",
    ".sql": "SQL",
    ".sh": "SHELL",
    ".txt": "TEXT"
}

XLS_SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")
AVRO_SIGNATURE = b"Obj\x01"

DEFAULT_MAX_FILE_SIZE_MB = 500
READ_CHUNK_SIZE = 1024 * 1024


class IntegrityValidationError(Exception):
    """Raised for file integrity validation failures."""


def _finding(code, finding_type, message, metadata=None):

    return create_finding(
        code=code,
        finding_type=finding_type,
        message=message,
        metadata=metadata or {},
        severity="ERROR"
    )


def _read_text_file(path):
    """Use the shared encoding policy used by all text-aware modules."""
    return validate_text_file(path)


def _validate_csv(path):
    """
    Validate CSV encoding and record widths.

    Leading title/preamble rows are permitted. The same shared header-row
    heuristic used by header_validator and schema_profiler establishes the
    structural record width.
    """
    import itertools

    encoding = _read_text_file(path)
    file, _ = open_text_file(path, encoding=encoding, newline="")

    with file:
        sample = file.read(8192)
        file.seek(0)

        delimiter = detect_csv_delimiter(sample)
        reader = csv.reader(
            file,
            delimiter=delimiter,
            strict=True
        )

        scan_rows = []
        for _ in range(20):
            try:
                scan_rows.append(next(reader))
            except StopIteration:
                break

        if not scan_rows:
            raise IntegrityValidationError("CSV contains no records.")

        header_index = detect_header_row(
            scan_rows,
            scan_limit=20
        )

        # If no automatic header can be inferred (e.g. one-column data),
        # use the first non-empty record for structural width checking.
        if header_index is None:
            header_index = next(
                (
                    index for index, row in enumerate(scan_rows)
                    if row and any(str(value).strip() for value in row)
                ),
                None
            )

        if header_index is None:
            raise IntegrityValidationError(
                "CSV contains no non-empty records."
            )

        expected_columns = len(scan_rows[header_index])
        if expected_columns == 0:
            raise IntegrityValidationError(
                "CSV contains an empty header/data record."
            )

        remaining = itertools.chain(
            scan_rows[header_index + 1:],
            reader
        )

        try:
            for record_number, row in enumerate(
                remaining,
                start=header_index + 2
            ):
                if not row or not any(str(value).strip() for value in row):
                    continue

                if len(row) != expected_columns:
                    raise IntegrityValidationError(
                        "CSV record has an inconsistent field count "
                        f"at record {record_number}."
                    )

        except csv.Error as exc:
            raise IntegrityValidationError(
                "CSV parsing failed due to malformed structure."
            ) from exc

    return {
        "encoding": encoding,
        "delimiter": delimiter,
        "header_row_number": header_index + 1,
        "column_count": expected_columns,
    }


def _validate_xlsx(path):

    if not zipfile.is_zipfile(path):
        raise IntegrityValidationError(
            "Invalid XLSX ZIP container."
        )

    with zipfile.ZipFile(path, "r") as archive:

        bad_entry = archive.testzip()

        if bad_entry:
            raise IntegrityValidationError(
                "Corrupt XLSX archive entry detected."
            )

        entries = set(archive.namelist())

        required = {
            "[Content_Types].xml",
            "xl/workbook.xml"
        }

        if not required.issubset(entries):
            raise IntegrityValidationError(
                "Required XLSX workbook components are missing."
            )

    if openpyxl is None:
        raise IntegrityValidationError(
            "Missing dependency: openpyxl."
        )

    workbook = openpyxl.load_workbook(
        filename=path,
        read_only=True,
        data_only=False
    )

    try:

        if not workbook.sheetnames:
            raise IntegrityValidationError(
                "XLSX contains no worksheets."
            )

        for worksheet in workbook.worksheets:

            if worksheet.max_row < 1:
                continue

            next(
                worksheet.iter_rows(
                    min_row=1,
                    max_row=1,
                    values_only=True
                ),
                None
            )

    finally:
        workbook.close()

    return {
        "worksheet_count": len(workbook.sheetnames)
    }


def _validate_xls(path):

    with path.open("rb") as file:
        signature = file.read(8)

    if signature != XLS_SIGNATURE:
        raise IntegrityValidationError(
            "Invalid XLS OLE compound-file signature."
        )

    if xlrd is None:
        raise IntegrityValidationError(
            "Missing dependency: xlrd."
        )

    workbook = xlrd.open_workbook(
        str(path),
        on_demand=True
    )

    try:

        if workbook.nsheets == 0:
            raise IntegrityValidationError(
                "XLS contains no worksheets."
            )

        sheet_count = workbook.nsheets

    finally:
        workbook.release_resources()

    return {
        "worksheet_count": sheet_count
    }


def _validate_avro(path):

    with path.open("rb") as file:

        signature = file.read(4)

        if signature != AVRO_SIGNATURE:
            raise IntegrityValidationError(
                "Invalid Avro object-container signature."
            )

        metadata_count = file.read(1)

        if not metadata_count:
            raise IntegrityValidationError(
                "Truncated Avro container header."
            )

        first_byte = metadata_count[0]

        # Avro map block count uses zigzag variable-length encoding.
        # Validate that a complete metadata block count is available.
        if first_byte & 0x80:
            complete = False

            for _ in range(9):
                byte = file.read(1)

                if not byte:
                    raise IntegrityValidationError(
                        "Truncated Avro metadata header."
                    )

                if not byte[0] & 0x80:
                    complete = True
                    break

            if not complete:
                raise IntegrityValidationError(
                    "Invalid Avro metadata block encoding."
                )

        file.seek(0, 2)

        if file.tell() <= 4:
            raise IntegrityValidationError(
                "Incomplete Avro container."
            )

    return {
        "container_signature_valid": True
    }


def validate_file_integrity(
    file_path,
    detected_type=None,
    config=None
):
    """
    Validate file integrity.

    Args:
        file_path: Input file path.
        detected_type: Optional file type from file_detector.
        config: Optional file_integrity YAML section.

    Returns:
        Standardized integrity validation result.
    """

    path = Path(file_path).expanduser()

    result = {
        "file_name": path.name,
        "file_type": None,
        "status": "FAILED",
        "file_size_bytes": None,
        "findings": [],
        "metadata": {}
    }

    def fail(code, finding_type, message, metadata=None):

        result["findings"].append(
            _finding(
                code,
                finding_type,
                message,
                metadata
            )
        )

        result["status"] = "FAILED"
        return result

    try:

        if not path.exists() or not path.is_file():

            return fail(
                "INTEGRITY_FILE_NOT_FOUND",
                "file_not_found",
                "File does not exist or is not a regular file."
            )

        size = path.stat().st_size

        result["file_size_bytes"] = size

        if size == 0:

            return fail(
                "INTEGRITY_EMPTY_FILE",
                "empty_file",
                "Empty file detected."
            )

        extension = path.suffix.lower()

        if extension not in SUPPORTED_FORMATS:

            return fail(
                "INTEGRITY_UNSUPPORTED_FORMAT",
                "unsupported_format",
                "Unsupported file format.",
                {"extension": extension}
            )

        file_type = SUPPORTED_FORMATS[extension]

        if detected_type is not None and detected_type != file_type:

            return fail(
                "INTEGRITY_TYPE_MISMATCH",
                "type_mismatch",
                "Detected file type does not match extension.",
                {
                    "detected_type": detected_type,
                    "expected_type": file_type
                }
            )

        result["file_type"] = file_type

        max_size_mb = DEFAULT_MAX_FILE_SIZE_MB

        if config is not None:

            if not isinstance(config, dict):
                raise IntegrityValidationError(
                    "Integrity configuration must be a mapping."
                )

            configured_size = config.get(
                "max_file_size_mb",
                DEFAULT_MAX_FILE_SIZE_MB
            )

            if (
                isinstance(configured_size, bool)
                or not isinstance(configured_size, (int, float))
                or configured_size <= 0
            ):
                raise IntegrityValidationError(
                    "Invalid max_file_size_mb configuration."
                )

            max_size_mb = configured_size

        if size > max_size_mb * 1024 * 1024:

            return fail(
                "INTEGRITY_FILE_SIZE_EXCEEDED",
                "file_size_exceeded",
                "File exceeds configured maximum size.",
                {
                    "maximum_size_mb": max_size_mb,
                    "actual_size_bytes": size
                }
            )

        if file_type == "XLSX":
            result["metadata"] = _validate_xlsx(path)

        elif file_type == "XLS":
            result["metadata"] = _validate_xls(path)

        elif file_type == "CSV":
            result["metadata"] = _validate_csv(path)

        elif file_type == "AVRO":
            result["metadata"] = _validate_avro(path)

        else:
            result["metadata"] = {
                "encoding": _read_text_file(path)
            }

        result["status"] = "PASSED"

        return result

    except (
        OSError,
        UnicodeError,
        ValueError,
        zipfile.BadZipFile,
        csv.Error,
        IntegrityValidationError
    ) as exc:

        return fail(
            "INTEGRITY_VALIDATION_FAILED",
            "integrity_validation_failed",
            f"Integrity validation failed: {type(exc).__name__}."
        )
