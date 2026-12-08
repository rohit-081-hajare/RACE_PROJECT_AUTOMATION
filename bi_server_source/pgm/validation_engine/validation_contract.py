"""
Shared Validation Contract

Defines standard structures for:
- Schema profiles
- Validation findings
- Validation results
- Policy actions

All structural validation modules should follow this contract.
"""

from datetime import datetime, timezone


VALID_ACTIONS = {"ALLOW", "REVIEW", "REJECT"}

VALID_STATUSES = {
    "PASSED",
    "FAILED",
    "REVIEW",
    "COMPLETED",
    "ERROR"
}


def create_finding(
    code,
    finding_type,
    message,
    location=None,
    metadata=None
):
    """Create a standardized validation finding."""

    return {
        "code": str(code),
        "type": str(finding_type),
        "message": str(message),
        "location": location or {},
        "metadata": metadata or {}
    }


def create_schema_profile(
    file_name,
    file_extension,
    worksheets=None,
    status="PASSED"
):
    """Create a standardized schema profile."""

    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid schema status: {status}")

    return {
        "file_name": str(file_name),
        "file_extension": str(file_extension).lower(),
        "status": status,
        "profiled_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "worksheets": worksheets or []
    }


def create_validation_result(
    findings=None,
    overall_action="ALLOW",
    status="COMPLETED"
):
    """Create a standardized validation result."""

    if overall_action not in VALID_ACTIONS:
        raise ValueError(
            f"Invalid validation action: {overall_action}"
        )

    if status not in VALID_STATUSES:
        raise ValueError(
            f"Invalid validation status: {status}"
        )

    findings = findings or []

    allow_count = sum(
        1 for item in findings
        if item.get("action") == "ALLOW"
    )

    review_count = sum(
        1 for item in findings
        if item.get("action") == "REVIEW"
    )

    reject_count = sum(
        1 for item in findings
        if item.get("action") == "REJECT"
    )

    return {
        "status": status,
        "overall_action": overall_action,
        "findings": findings,
        "summary": {
            "total_findings": len(findings),
            "allow_count": allow_count,
            "review_count": review_count,
            "reject_count": reject_count
        },
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat()
    }
