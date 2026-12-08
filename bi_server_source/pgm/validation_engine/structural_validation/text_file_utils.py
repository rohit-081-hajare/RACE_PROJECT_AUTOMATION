"""
Shared text-file encoding utilities for structural validation.

Supported encodings are intentionally aligned across detection,
integrity validation, header validation and schema profiling:
UTF-8 (with/without BOM), UTF-16 with BOM, and Windows-1252.
"""

import codecs
from pathlib import Path
import csv
import io
from typing import BinaryIO


SAMPLE_SIZE = 65536


class TextFileEncodingError(UnicodeError):
    """Raised when a file cannot be decoded as supported text."""


def _encoding_from_bom(sample: bytes):
    if sample.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if sample.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    return None


def detect_text_encoding(file_path, sample_size: int = SAMPLE_SIZE) -> str:
    """
    Detect the first supported encoding that decodes the sample.

    UTF-8 is preferred. UTF-16 is recognized when a BOM is present.
    Windows-1252 is the legacy fallback used by the existing integrity
    validator. NUL characters are rejected as likely binary content.
    """
    path = Path(file_path)

    with path.open("rb") as stream:
        sample = stream.read(sample_size)

    if not sample:
        raise TextFileEncodingError("File contains no content.")

    encoding = _encoding_from_bom(sample)
    candidates = [encoding] if encoding else ["utf-8-sig", "cp1252"]

    for candidate in candidates:
        try:
            decoder = codecs.getincrementaldecoder(candidate)(errors="strict")
            decoded = decoder.decode(sample, final=False)
        except UnicodeError:
            continue

        if "\x00" in decoded:
            raise TextFileEncodingError(
                "Unexpected null character in text file."
            )

        return candidate

    raise TextFileEncodingError(
        "Unable to decode file using supported text encodings."
    )


def validate_text_file(file_path, encoding=None, chunk_size: int = 1024 * 1024) -> str:
    """Validate the complete file using the shared encoding policy."""
    path = Path(file_path)
    selected_encoding = encoding or detect_text_encoding(path)

    decoder = codecs.getincrementaldecoder(selected_encoding)(errors="strict")

    try:
        with path.open("rb") as stream:
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break

                decoded = decoder.decode(chunk, final=False)
                if "\x00" in decoded:
                    raise TextFileEncodingError(
                        "Unexpected null character in text file."
                    )

            tail = decoder.decode(b"", final=True)
            if "\x00" in tail:
                raise TextFileEncodingError(
                    "Unexpected null character in text file."
                )
    except UnicodeError as exc:
        raise TextFileEncodingError(
            "File contains invalid text encoding."
        ) from exc

    return selected_encoding


def open_text_file(file_path, encoding=None, **kwargs):
    """Open a text file using the shared encoding policy."""
    path = Path(file_path)
    selected_encoding = encoding or detect_text_encoding(path)
    return path.open(
        "r",
        encoding=selected_encoding,
        **kwargs
    ), selected_encoding


def detect_csv_delimiter(sample: str, delimiters: str = ",;\t|") -> str:
    """
    Detect a delimiter while tolerating preamble/title rows.

    Scores candidates by the number of multi-field records and the
    consistency of field counts. A one-column file falls back to comma.
    """
    if not isinstance(sample, str):
        raise TypeError("CSV sample must be text.")

    candidates = []
    for priority, delimiter in enumerate(delimiters):
        try:
            rows = list(csv.reader(io.StringIO(sample), delimiter=delimiter, strict=False))
        except csv.Error:
            continue

        counts = [len(row) for row in rows if row and any(cell.strip() for cell in row)]
        multi = [count for count in counts if count > 1]
        if not multi:
            continue

        frequency = {}
        for count in multi:
            frequency[count] = frequency.get(count, 0) + 1

        dominant_count = max(frequency.values())
        consistency = dominant_count / len(multi)
        candidates.append((
            len(multi),
            consistency,
            sum(multi) / len(multi),
            -priority,
            delimiter,
        ))

    if not candidates:
        return ","

    return max(candidates)[-1]
