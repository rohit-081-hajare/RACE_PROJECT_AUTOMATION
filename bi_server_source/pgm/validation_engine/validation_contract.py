```python
"""
RACE Project Automation
Shared Validation Contract
JIRA: RACEBI-1301

Purpose:
    Define consistent data structures for all validation modules.

Used by:
    - File detector
    - File integrity validator
    - Header validator
    - Schema profiler
    - Schema comparator
    - Structural policy engine
    - Privacy validation engine
    - Validation orchestrator

Important:
    Detection modules create findings without policy decisions.
    Policy engines add actions to findings.
    The orchestrator combines results.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


CONTRACT_VERSION = "1.0"

VALID_ACTIONS = {
    "ALLOW",
    "REVIEW",
    "REJECT",
    "BLOCK",
    "QUARANTINE"
}

STRUCTURAL_ACTIONS = {
    "ALLOW",
    "REVIEW",
    "REJECT"
}

VALID_STATUSES = {
    "PASSED",
    "FAILED",
    "REVIEW",
    "COMPLETED",
    "ERROR"
}

VALID_CLASSIFICATIONS = {
    "PUBLIC",
    "INTERNAL",
    "CONFIDENTIAL",
    "RESTRICTED",
    "UNKNOWN"
}


def utc_timestamp() -> str:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc).isoformat()


def _require_non_empty_string(value: Any, field_name: str) -> str:
    """Validate and normalize mandatory string fields."""

    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"{field_name} must be a non-empty string."
        )

    return value.strip()


def _validate_dictionary(value: Any, field_name: str) -> Dict:
    """Validate dictionary inputs."""

    if value is None:
        return {}

    if not isinstance(value, dict):
        raise TypeError(
            f"{field_name} must be a dictionary."
        )

    return value.copy()


def create_finding(
    code: str,
    finding_type: str,
    message: str,
    location: Optional[Dict] = None,
    metadata: Optional[Dict] = None,
    action: Optional[str] = None,
    severity: Optional[str] = None
) -> Dict[str, Any]:
    """
    Create a standardized validation finding.

    Detection modules should normally leave action as None.
    Policy engines assign the action later.

    Raw sensitive values must never be placed in:
        - message
        - location
        - metadata
    """

    code = _require_non_empty_string(code, "code")
    finding_type = _require_non_empty_string(
        finding_type, "finding_type"
    )
    message = _require_non_empty_string(message, "message")

    location = _validate_dictionary(location, "location")
    metadata = _validate_dictionary(metadata, "metadata")

    if action is not None:
        action = _require_non_empty_string(action, "action").upper()

        if action not in VALID_ACTIONS:
            raise ValueError(
                f"Invalid finding action: {action}"
            )

    if severity is not None:
        severity = _require_non_empty_string(
            severity, "severity"
        ).upper()

    return {
        "code": code.upper(),
        "type": finding_type.lower(),
        "message": message,
        "location": location,
        "metadata": metadata,
        "action": action,
        "severity": severity
    }


def create_column_profile(
    column_position: int,
    column_name: str,
    inferred_datatype: str,
    datatype_distribution: Optional[Dict] = None,
    total_values_profiled: int = 0,
    non_null_count: int = 0,
    null_count: int = 0
) -> Dict[str, Any]:
    """
    Create standardized column-level structural metadata.

    No actual cell values are stored.
    """

    if not isinstance(column_position, int) or column_position < 1:
        raise ValueError(
            "column_position must be a positive integer."
        )

    column_name = _require_non_empty_string(
        column_name, "column_name"
    )

    inferred_datatype = _require_non_empty_string(
        inferred_datatype, "inferred_datatype"
    ).upper()

    for field_name, value in (
        ("total_values_profiled", total_values_profiled),
        ("non_null_count", non_null_count),
        ("null_count", null_count)
    ):
        if not isinstance(value, int) or value < 0:
            raise ValueError(
                f"{field_name} must be a non-negative integer."
            )

    if non_null_count + null_count != total_values_profiled:
        raise ValueError(
            "non_null_count + null_count must equal "
            "total_values_profiled."
        )

    distribution = _validate_dictionary(
        datatype_distribution,
        "datatype_distribution"
    )

    null_percentage = (
        round(null_count / total_values_profiled * 100, 2)
        if total_values_profiled
        else 0.0
    )

    return {
        "column_position": column_position,
        "column_name": column_name,
        "inferred_datatype": inferred_datatype,
        "datatype_distribution": distribution,
        "total_values_profiled": total_values_profiled,
        "non_null_count": non_null_count,
        "null_count": null_count,
        "null_percentage": null_percentage,
        "is_empty_column": non_null_count == 0,
        "has_mixed_datatypes": inferred_datatype == "MIXED"
    }


def create_worksheet_profile(
    sheet_name: str,
    status: str,
    header_row_number: Optional[int],
    total_columns: int,
    total_data_rows: int,
    rows_profiled: int,
    columns: Optional[List[Dict]] = None,
    duplicate_headers: Optional[List[str]] = None,
    message: Optional[str] = None
) -> Dict[str, Any]:
    """Create standardized worksheet-level metadata."""

    sheet_name = _require_non_empty_string(
        sheet_name, "sheet_name"
    )

    status = _require_non_empty_string(
        status, "status"
    ).upper()

    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid worksheet status: {status}")

    if header_row_number is not None:
        if not isinstance(header_row_number, int) or header_row_number < 1:
            raise ValueError(
                "header_row_number must be positive or None."
            )

    for field_name, value in (
        ("total_columns", total_columns),
        ("total_data_rows", total_data_rows),
        ("rows_profiled", rows_profiled)
    ):
        if not isinstance(value, int) or value < 0:
            raise ValueError(
                f"{field_name} must be a non-negative integer."
            )

    if rows_profiled > total_data_rows:
        raise ValueError(
            "rows_profiled cannot exceed total_data_rows."
        )

    if columns is None:
        columns = []

    if not isinstance(columns, list):
        raise TypeError("columns must be a list.")

    if duplicate_headers is None:
        duplicate_headers = []

    if not isinstance(duplicate_headers, list):
        raise TypeError("duplicate_headers must be a list.")

    if total_columns != len(columns) and columns:
        raise ValueError(
            "total_columns must match the number of column profiles."
        )

    return {
        "sheet_name": sheet_name,
        "status": status,
        "header_row_number": header_row_number,
        "total_columns": total_columns,
        "total_data_rows": total_data_rows,
        "rows_profiled": rows_profiled,
        "null_statistics_scope": (
            "SAMPLED_ROWS" if rows_profiled < total_data_rows
            else "ALL_DATA_ROWS"
        ),
        "duplicate_headers": duplicate_headers,
        "has_duplicate_headers": bool(duplicate_headers),
        "columns": columns,
        "message": message
    }


def create_schema_profile(
    file_name: str,
    file_extension: str,
    worksheets: Optional[List[Dict]] = None,
    status: str = "PASSED",
    message: Optional[str] = None
) -> Dict[str, Any]:
    """Create a standardized file-level schema profile."""

    file_name = _require_non_empty_string(
        file_name, "file_name"
    )

    file_extension = _require_non_empty_string(
        file_extension, "file_extension"
    ).lower()

    status = _require_non_empty_string(
        status, "status"
    ).upper()

    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid schema status: {status}")

    if worksheets is None:
        worksheets = []

    if not isinstance(worksheets, list):
        raise TypeError("worksheets must be a list.")

    return {
        "contract_version": CONTRACT_VERSION,
        "file_name": file_name,
        "file_extension": file_extension,
        "status": status,
        "worksheet_count": len(worksheets),
        "worksheets": worksheets,
        "message": message,
        "profiled_at": utc_timestamp()
    }


def create_validation_result(
    findings: Optional[List[Dict]] = None,
    overall_action: str = "ALLOW",
    status: str = "COMPLETED",
    file_name: Optional[str] = None,
    validation_type: Optional[str] = None
) -> Dict[str, Any]:
    """
    Create a standardized validation result.

    Severity precedence:
        REJECT > BLOCK > QUARANTINE > REVIEW > ALLOW

    The caller must supply the final overall_action.
    """

    overall_action = _require_non_empty_string(
        overall_action, "overall_action"
    ).upper()

    if overall_action not in VALID_ACTIONS:
        raise ValueError(
            f"Invalid overall action: {overall_action}"
        )

    status = _require_non_empty_string(
        status, "status"
    ).upper()

    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid result status: {status}")

    if findings is None:
        findings = []

    if not isinstance(findings, list):
        raise TypeError("findings must be a list.")

    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise TypeError(
                f"Finding at index {index} must be a dictionary."
            )

        required_fields = {
            "code",
            "type",
            "message",
            "location",
            "metadata"
        }

        missing_fields = required_fields - finding.keys()

        if missing_fields:
            raise ValueError(
                f"Finding at index {index} is missing fields: "
                f"{sorted(missing_fields)}"
            )

    action_counts = {
        action: sum(
            1 for finding in findings
            if finding.get("action") == action
        )
        for action in VALID_ACTIONS
    }

    result = {
        "contract_version": CONTRACT_VERSION,
        "status": status,
        "overall_action": overall_action,
        "findings": findings,
        "summary": {
            "total_findings": len(findings),
            "allow_count": action_counts["ALLOW"],
            "review_count": action_counts["REVIEW"],
            "reject_count": action_counts["REJECT"],
            "block_count": action_counts["BLOCK"],
            "quarantine_count": action_counts["QUARANTINE"]
        },
        "generated_at": utc_timestamp()
    }

    if file_name is not None:
        result["file_name"] = _require_non_empty_string(
            file_name, "file_name"
        )

    if validation_type is not None:
        result["validation_type"] = _require_non_empty_string(
            validation_type, "validation_type"
        ).upper()

    return result
```
