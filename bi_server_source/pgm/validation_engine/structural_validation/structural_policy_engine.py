```python
"""
Structural Policy Engine

Converts structural validation findings into policy actions.

Supported actions:
- ALLOW
- REVIEW
- REJECT

The engine receives normalized policy rules as a dictionary.
Configuration loading and YAML integration will be handled separately.
"""


VALID_ACTIONS = {"ALLOW", "REVIEW", "REJECT"}

DEFAULT_POLICIES = {
    "corrupt_file": "REJECT",
    "empty_file": "REJECT",
    "unsupported_format": "REJECT",
    "blank_header": "REJECT",
    "duplicate_header": "REJECT",
    "new_column": "REVIEW",
    "missing_column": "REVIEW",
    "missing_mandatory_column": "REJECT",
    "datatype_change": "REVIEW",
    "column_order_change": "REVIEW",
    "unknown_issue": "REJECT"
}


def normalize_action(action):
    """Validate and normalize a configured action."""

    if not isinstance(action, str):
        raise ValueError("Policy action must be a string.")

    normalized = action.strip().upper()

    if normalized not in VALID_ACTIONS:
        raise ValueError(f"Unsupported policy action: {action}")

    return normalized


def evaluate_finding(finding, policies=None):
    """
    Evaluate one structural finding.

    Expected finding format:
    {
        "type": "new_column",
        "description": "New column detected."
    }
    """

    if not isinstance(finding, dict):
        raise ValueError("Finding must be a dictionary.")

    finding_type = finding.get("type")

    if not isinstance(finding_type, str) or not finding_type.strip():
        finding_type = "unknown_issue"

    finding_type = finding_type.strip().lower()

    effective_policies = DEFAULT_POLICIES.copy()

    if policies is not None:
        if not isinstance(policies, dict):
            raise ValueError("Policies must be a dictionary.")

        for key, action in policies.items():
            effective_policies[str(key).strip().lower()] = (
                normalize_action(action)
            )

    action = effective_policies.get(
        finding_type,
        effective_policies["unknown_issue"]
    )

    return {
        "finding_type": finding_type,
        "action": action,
        "description": str(
            finding.get("description", "No description provided.")
        )
    }


def evaluate_findings(findings, policies=None):
    """
    Evaluate multiple findings.

    Highest severity wins:
    REJECT > REVIEW > ALLOW
    """

    if not isinstance(findings, list):
        raise ValueError("Findings must be provided as a list.")

    results = [
        evaluate_finding(finding, policies)
        for finding in findings
    ]

    actions = [result["action"] for result in results]

    if "REJECT" in actions:
        overall_action = "REJECT"
    elif "REVIEW" in actions:
        overall_action = "REVIEW"
    else:
        overall_action = "ALLOW"

    return {
        "overall_action": overall_action,
        "total_findings": len(results),
        "allow_count": actions.count("ALLOW"),
        "review_count": actions.count("REVIEW"),
        "reject_count": actions.count("REJECT"),
        "results": results
    }
```
