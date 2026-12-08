"""
Shared header-row detection used by header validation and schema profiling.
"""

from typing import Callable, Iterable, Optional


def detect_header_row(
    rows,
    header_row_number: Optional[int] = None,
    scan_limit: int = 20,
    infer_datatype: Optional[Callable] = None,
):
    """
    Return a zero-based header row index or None.

    When header_row_number is supplied, it is one-based and takes
    precedence over heuristic detection.

    The heuristic selects the row with the greatest number of non-empty
    textual values, then the greatest number of non-empty values. Rows
    with fewer than two non-empty values are not accepted automatically.
    """
    if isinstance(scan_limit, bool) or not isinstance(scan_limit, int) or scan_limit < 1:
        raise ValueError("scan_limit must be a positive integer.")

    rows = list(rows)

    if header_row_number is not None:
        if (
            isinstance(header_row_number, bool)
            or not isinstance(header_row_number, int)
            or header_row_number < 1
        ):
            raise ValueError("header_row_number must be a positive integer.")

        index = header_row_number - 1
        if index >= len(rows):
            return None

        row = rows[index]
        return index if any(
            value is not None and str(value).strip()
            for value in row
        ) else None

    candidates = []

    for index, row in enumerate(rows[:scan_limit]):
        non_empty = [
            value for value in row
            if value is not None and str(value).strip()
        ]

        if not non_empty:
            continue

        if infer_datatype is not None:
            text_count = sum(
                1 for value in non_empty
                if infer_datatype(value) == "STRING"
            )
        else:
            text_count = sum(
                1 for value in non_empty
                if _looks_like_text_header(value)
            )

        candidates.append({
            "index": index,
            "non_empty": len(non_empty),
            "text_count": text_count,
        })

    if not candidates:
        return None

    candidates.sort(
        key=lambda item: (item["text_count"], item["non_empty"], -item["index"]),
        reverse=True,
    )

    best = candidates[0]
    if best["non_empty"] < 2 or best["text_count"] == 0:
        return None

    return best["index"]


def _looks_like_text_header(value):
    """Fallback classifier used when no profiler is supplied."""
    import re
    from decimal import Decimal, InvalidOperation

    text = str(value).strip()
    if not text:
        return False

    if text.casefold() in {"true", "false"}:
        return False

    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return False

    try:
        Decimal(text)
        return False
    except InvalidOperation:
        return True
