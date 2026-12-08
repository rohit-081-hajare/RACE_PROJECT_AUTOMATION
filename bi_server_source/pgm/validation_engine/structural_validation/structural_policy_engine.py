"""
RACE Project Automation
Structural Policy Engine
JIRA: RACEBI-1301

Purpose:
    Convert structural validation findings into policy decisions.

Responsibilities:
    - Consume standardized validation findings.
    - Apply structural_rules.yaml configuration.
    - Evaluate file integrity findings.
    - Evaluate header validation findings.
    - Evaluate schema comparison findings.
    - Assign ALLOW, REVIEW or REJECT actions.
    - Calculate the overall structural validation decision.
    - Generate standardized validation results.

Supported actions:
    ALLOW
    REVIEW
    REJECT

Decision precedence:
    REJECT > REVIEW > ALLOW

Scope:
    Structural validation only.

Privacy:
    Raw file contents and sensitive cell values must never
    be included in policy findings or decision reports.
"""

from copy import deepcopy
from typing import Any, Dict, List, Optional

try:
    from ..validation_contract import (
        STRUCTURAL_ACTIONS,
        create_finding,
        create_validation_result,
    )
except ImportError:
    from validation_contract import (
        STRUCTURAL_ACTIONS,
        create_finding,
        create_validation_result,
    )


# ==========================================================
# CONSTANTS
# ==========================================================

VALID_ACTIONS = set(STRUCTURAL_ACTIONS)

ACTION_PRECEDENCE = {
    "ALLOW": 1,
    "REVIEW": 2,
    "REJECT": 3,
}


# Default policy when no explicit configuration is supplied.
DEFAULT_POLICIES = {
    "corrupt_file": "REJECT",
    "empty_file": "REJECT",
    "unsupported_format": "REJECT",
    "type_mismatch": "REJECT",
    "file_size_exceeded": "REJECT",
    "blank_header": "REJECT",
    "duplicate_header": "REJECT",
    "new_column": "REVIEW",
    "missing_column": "REVIEW",
    "missing_mandatory_column": "REJECT",
    "datatype_change": "REVIEW",
    "column_order_change": "REVIEW",
    "column_name_change": "REVIEW",
    "duplicate_column": "REJECT",
    "missing_worksheet": "REVIEW",
    "new_worksheet": "REVIEW",
    "unknown_issue": "REJECT",
}


# Maps standardized finding codes to policy categories.
FINDING_CODE_MAP = {
    # File integrity
    "INTEGRITY_FILE_NOT_FOUND": "corrupt_file",
    "INTEGRITY_EMPTY_FILE": "empty_file",
    "INTEGRITY_UNSUPPORTED_FORMAT": "unsupported_format",
    "INTEGRITY_TYPE_MISMATCH": "type_mismatch",
    "INTEGRITY_FILE_SIZE_EXCEEDED": "file_size_exceeded",
    "INTEGRITY_VALIDATION_FAILED": "corrupt_file",

    # File detection
    "FILE_UNSUPPORTED_FORMAT": "unsupported_format",
    "FILE_TYPE_MISMATCH": "type_mismatch",
    "FILE_DETECTION_FAILED": "corrupt_file",

    # Header validation
    "HEADER_BLANK": "blank_header",
    "HEADER_BLANK_VALUE": "blank_header",
    "HEADER_DUPLICATE": "duplicate_header",
    "HEADER_DUPLICATE_VALUE": "duplicate_header",
    "HEADER_VALIDATION_FAILED": "blank_header",

    # Schema comparison
    "SCHEMA_NEW_COLUMNS": "new_column",
    "SCHEMA_MISSING_COLUMNS": "missing_column",
    "SCHEMA_DATATYPE_CHANGED": "datatype_change",
    "SCHEMA_COLUMN_ORDER_CHANGED": "column_order_change",
    "SCHEMA_DUPLICATE_COLUMNS": "duplicate_column",
    "SCHEMA_COLUMN_NAME_CHANGED": "column_name_change",
    "SCHEMA_MISSING_WORKSHEETS": "missing_worksheet",
    "SCHEMA_NEW_WORKSHEETS": "new_worksheet",
}


# Maps standardized finding types to policy categories.
FINDING_TYPE_MAP = {
    "file_not_found": "corrupt_file",
    "corrupt_file": "corrupt_file",
    "empty_file": "empty_file",
    "unsupported_format": "unsupported_format",
    "type_mismatch": "type_mismatch",
    "file_size_exceeded": "file_size_exceeded",
    "integrity_validation_failed": "corrupt_file",

    "blank_header": "blank_header",
    "blank_headers": "blank_header",
    "duplicate_header": "duplicate_header",
    "duplicate_headers": "duplicate_header",

    "new_column": "new_column",
    "new_columns": "new_column",
    "missing_column": "missing_column",
    "missing_columns": "missing_column",
    "datatype_changed": "datatype_change",
    "datatype_change": "datatype_change",
    "column_order_changed": "column_order_change",
    "column_order_change": "column_order_change",
    "column_name_changed": "column_name_change",
    "duplicate_columns": "duplicate_column",
    "missing_worksheets": "missing_worksheet",
    "new_worksheets": "new_worksheet",
}


# ==========================================================
# EXCEPTIONS
# ==========================================================

class StructuralPolicyError(Exception):
    """Raised when structural policy evaluation fails."""


# ==========================================================
# ACTION VALIDATION
# ==========================================================

def normalize_action(action: str) -> str:
    """
    Validate and normalize a structural policy action.

    Structural policy supports only:
        ALLOW
        REVIEW
        REJECT
    """

    if not isinstance(action, str):
        raise ValueError(
            "Policy action must be a string."
        )

    normalized = action.strip().upper()

    if normalized not in VALID_ACTIONS:
        raise ValueError(
            f"Unsupported structural policy action: {action}"
        )

    return normalized


def get_stronger_action(action_a: str, action_b: str) -> str:
    """Return the action with higher decision precedence."""

    action_a = normalize_action(action_a)
    action_b = normalize_action(action_b)

    if ACTION_PRECEDENCE[action_a] >= ACTION_PRECEDENCE[action_b]:
        return action_a

    return action_b


# ==========================================================
# CONFIGURATION NORMALIZATION
# ==========================================================

def _extract_structural_config(config: Optional[Dict]) -> Dict:
    """
    Accept either:

    1. Entire structural_rules.yaml content:

       {
           "version": 1.0,
           "structural_validation": {...}
       }

    2. Direct structural_validation section:

       {
           "enabled": true,
           "schema_evolution": {...}
       }
    """

    if config is None:
        return {}

    if not isinstance(config, dict):
        raise StructuralPolicyError(
            "Structural configuration must be a dictionary."
        )

    if "structural_validation" in config:

        structural_config = config["structural_validation"]

        if not isinstance(structural_config, dict):
            raise StructuralPolicyError(
                "structural_validation configuration must be a dictionary."
            )

        return structural_config

    return config


def _validate_boolean_setting(config, key, default):
    """Validate a boolean configuration setting."""

    value = config.get(key, default)

    if not isinstance(value, bool):
        raise StructuralPolicyError(
            f"Configuration '{key}' must be boolean."
        )

    return value


def _validate_configuration(config):
    """Validate structural policy configuration."""

    structural_config = _extract_structural_config(config)

    enabled = _validate_boolean_setting(
        structural_config,
        "enabled",
        True
    )

    schema_evolution = structural_config.get(
        "schema_evolution",
        {}
    )

    if not isinstance(schema_evolution, dict):
        raise StructuralPolicyError(
            "schema_evolution must be a dictionary."
        )

    validation_behavior = structural_config.get(
        "validation_behavior",
        {}
    )

    if not isinstance(validation_behavior, dict):
        raise StructuralPolicyError(
            "validation_behavior must be a dictionary."
        )

    file_integrity = structural_config.get(
        "file_integrity",
        {}
    )

    if not isinstance(file_integrity, dict):
        raise StructuralPolicyError(
            "file_integrity must be a dictionary."
        )

    header_validation = structural_config.get(
        "header_validation",
        {}
    )

    if not isinstance(header_validation, dict):
        raise StructuralPolicyError(
            "header_validation must be a dictionary."
        )

    return {
        "enabled": enabled,
        "schema_evolution": schema_evolution,
        "validation_behavior": validation_behavior,
        "file_integrity": file_integrity,
        "header_validation": header_validation,
    }


# ==========================================================
# FINDING NORMALIZATION
# ==========================================================

def _validate_finding(finding):
    """Validate standardized or legacy finding structure."""

    if not isinstance(finding, dict):
        raise StructuralPolicyError(
            "Finding must be a dictionary."
        )

    finding_type = finding.get("type")

    finding_code = finding.get("code")

    if finding_code is not None and not isinstance(
        finding_code, str
    ):
        raise StructuralPolicyError(
            "Finding code must be a string."
        )

    if finding_type is not None and not isinstance(
        finding_type, str
    ):
        raise StructuralPolicyError(
            "Finding type must be a string."
        )

    return {
        "code": finding_code.strip().upper()
        if finding_code else "",

        "type": finding_type.strip().lower()
        if finding_type else "unknown_issue",

        "message": str(
            finding.get(
                "message",
                finding.get(
                    "description",
                    "No description provided."
                )
            )
        ),

        "location": (
            finding.get("location", {})
            if isinstance(finding.get("location", {}), dict)
            else {}
        ),

        "metadata": (
            finding.get("metadata", {})
            if isinstance(finding.get("metadata", {}), dict)
            else {}
        ),

        "severity": finding.get("severity"),
    }


def resolve_policy_category(finding):
    """
    Resolve a standardized finding into a policy category.

    Priority:
        1. Finding code
        2. Finding type
        3. unknown_issue
    """

    normalized = _validate_finding(finding)

    code = normalized["code"]
    finding_type = normalized["type"]

    if code in FINDING_CODE_MAP:
        return FINDING_CODE_MAP[code]

    if finding_type in FINDING_TYPE_MAP:
        return FINDING_TYPE_MAP[finding_type]

    return "unknown_issue"


# ==========================================================
# POLICY RESOLUTION
# ==========================================================

def resolve_policy_action(
    finding,
    structural_config=None,
    custom_policies=None
):
    """
    Resolve the policy action for one finding.

    Configuration-driven rules are applied using the
    actual structural_rules.yaml configuration.
    """

    category = resolve_policy_category(finding)

    policies = DEFAULT_POLICIES.copy()

    if custom_policies is not None:

        if not isinstance(custom_policies, dict):
            raise StructuralPolicyError(
                "Custom policies must be a dictionary."
            )

        for key, action in custom_policies.items():

            if not isinstance(key, str):
                raise StructuralPolicyError(
                    "Policy category names must be strings."
                )

            policies[key.strip().lower()] = normalize_action(action)

    policy = _validate_configuration(
        structural_config
    )

    if not policy["enabled"]:
        return "ALLOW"

    action = policies.get(
        category,
        policies["unknown_issue"]
    )

    # ------------------------------------------------------
    # FILE INTEGRITY POLICIES
    # ------------------------------------------------------

    file_integrity = policy["file_integrity"]

    if category == "corrupt_file":

        reject_corrupted = _validate_boolean_setting(
            file_integrity,
            "reject_corrupted_files",
            True
        )

        action = (
            "REJECT" if reject_corrupted else "REVIEW"
        )

    elif category == "empty_file":

        reject_empty = _validate_boolean_setting(
            file_integrity,
            "reject_empty_files",
            True
        )

        action = (
            "REJECT" if reject_empty else "REVIEW"
        )

    # ------------------------------------------------------
    # HEADER POLICIES
    # ------------------------------------------------------

    header_config = policy["header_validation"]

    if category == "blank_header":

        reject_blank = _validate_boolean_setting(
            header_config,
            "reject_blank_headers",
            True
        )

        action = (
            "REJECT" if reject_blank else "REVIEW"
        )

    elif category in ("duplicate_header", "duplicate_column"):

        reject_duplicates = _validate_boolean_setting(
            header_config,
            "reject_duplicate_headers",
            True
        )

        action = (
            "REJECT" if reject_duplicates else "REVIEW"
        )

    # ------------------------------------------------------
    # SCHEMA EVOLUTION POLICIES
    # ------------------------------------------------------

    schema_evolution = policy["schema_evolution"]

    if category == "new_column":

        action = normalize_action(
            schema_evolution.get(
                "new_columns",
                "REVIEW"
            )
        )

    elif category == "missing_column":

        metadata = _validate_finding(finding)["metadata"]

        is_mandatory = (
            metadata.get("mandatory") is True
            or metadata.get("is_mandatory") is True
        )

        if is_mandatory:

            action = normalize_action(
                schema_evolution.get(
                    "removed_mandatory_columns",
                    "REJECT"
                )
            )

        else:
            action = normalize_action(
                schema_evolution.get(
                    "modified_schema",
                    "REVIEW"
                )
            )

    elif category in (
        "datatype_change",
        "column_order_change",
        "column_name_change",
        "missing_worksheet",
        "new_worksheet"
    ):

        action = normalize_action(
            schema_evolution.get(
                "modified_schema",
                "REVIEW"
            )
        )

    return normalize_action(action)


# ==========================================================
# SINGLE FINDING EVALUATION
# ==========================================================

def evaluate_finding(
    finding,
    policies=None,
    config=None
):
    """
    Evaluate one structural finding.

    Supports standardized findings from validation_contract.py.

    Backward-compatible arguments:
        finding
        policies

    New argument:
        config
    """

    normalized = _validate_finding(finding)

    category = resolve_policy_category(finding)

    action = resolve_policy_action(
        finding,
        structural_config=config,
        custom_policies=policies
    )

    return {
        "code": normalized["code"],
        "finding_type": normalized["type"],
        "policy_category": category,
        "action": action,
        "message": normalized["message"],
        "location": normalized["location"],
        "metadata": normalized["metadata"],
        "severity": normalized["severity"],
    }


# ==========================================================
# OVERALL DECISION
# ==========================================================

def calculate_overall_action(results):
    """
    Calculate final action.

    Precedence:
        REJECT > REVIEW > ALLOW
    """

    overall_action = "ALLOW"

    for result in results:

        action = normalize_action(
            result["action"]
        )

        overall_action = get_stronger_action(
            overall_action,
            action
        )

    return overall_action


# ==========================================================
# MULTIPLE FINDINGS EVALUATION
# ==========================================================

def evaluate_findings(
    findings,
    policies=None,
    config=None,
    file_name=None
):
    """
    Evaluate multiple structural findings.

    Args:
        findings:
            List of standardized findings.

        policies:
            Optional custom policy overrides.

        config:
            Entire structural_rules.yaml content
            or structural_validation section.

        file_name:
            Optional file name for reporting.

    Returns:
        Standardized validation result.
    """

    if not isinstance(findings, list):
        raise StructuralPolicyError(
            "Findings must be provided as a list."
        )

    if findings is None:
        findings = []

    policy_config = _validate_configuration(config)

    if not policy_config["enabled"]:

        return create_validation_result(
            findings=[],
            overall_action="ALLOW",
            status="COMPLETED",
            file_name=file_name,
            validation_type="STRUCTURAL"
        )

    evaluated_results = []

    standardized_findings = []

    for finding in findings:

        evaluation = evaluate_finding(
            finding,
            policies=policies,
            config=config
        )

        evaluated_results.append(evaluation)

        standardized_findings.append(
            create_finding(
                code=(
                    evaluation["code"]
                    or "STRUCTURAL_UNKNOWN_ISSUE"
                ),
                finding_type=evaluation["finding_type"],
                message=evaluation["message"],
                location=evaluation["location"],
                metadata=evaluation["metadata"],
                action=evaluation["action"],
                severity=evaluation["severity"]
            )
        )

    overall_action = calculate_overall_action(
        evaluated_results
    )

    if overall_action == "REJECT":
        status = "FAILED"

    elif overall_action == "REVIEW":
        status = "REVIEW"

    else:
        status = "PASSED"

    result = create_validation_result(
        findings=standardized_findings,
        overall_action=overall_action,
        status=status,
        file_name=file_name,
        validation_type="STRUCTURAL"
    )

    # Additional policy evaluation details.
    result["policy_summary"] = {
        "total_findings": len(evaluated_results),
        "allow_count": sum(
            1 for item in evaluated_results
            if item["action"] == "ALLOW"
        ),
        "review_count": sum(
            1 for item in evaluated_results
            if item["action"] == "REVIEW"
        ),
        "reject_count": sum(
            1 for item in evaluated_results
            if item["action"] == "REJECT"
        ),
    }

    return result


# ==========================================================
# STRUCTURAL POLICY ENGINE CLASS
# ==========================================================

class StructuralPolicyEngine:
    """
    Object-oriented interface for structural policy evaluation.
    """

    def __init__(
        self,
        config=None,
        custom_policies=None
    ):

        self.config = deepcopy(config)
        self.custom_policies = deepcopy(custom_policies)

        _validate_configuration(self.config)

    def evaluate_finding(self, finding):

        return evaluate_finding(
            finding,
            policies=self.custom_policies,
            config=self.config
        )

    def evaluate_findings(
        self,
        findings,
        file_name=None
    ):

        return evaluate_findings(
            findings,
            policies=self.custom_policies,
            config=self.config,
            file_name=file_name
        )


# ==========================================================
# BACKWARD-COMPATIBLE INTERFACE
# ==========================================================

def evaluate_structural_policy(
    findings,
    config=None,
    policies=None,
    file_name=None
):
    """Convenience interface for structural policy evaluation."""

    return evaluate_findings(
        findings=findings,
        policies=policies,
        config=config,
        file_name=file_name
    )


# ==========================================================
# COMMAND LINE EXECUTION
# ==========================================================

if __name__ == "__main__":

    import json
    import sys

    try:
        from ..config_loader import ConfigLoader
    except ImportError:
        ConfigLoader = None

    if ConfigLoader is None:

        print(
            "ConfigLoader is unavailable. "
            "Run this module through the validation package."
        )

        sys.exit(1)

    try:

        loader = ConfigLoader()

        structural_config = loader.load_config(
            "structural_rules"
        )

        sample_findings = [
            create_finding(
                code="SCHEMA_NEW_COLUMNS",
                finding_type="new_columns",
                message="New columns detected.",
                metadata={
                    "count": 1,
                    "differences": ["City"]
                },
                severity="WARNING"
            )
        ]

        engine = StructuralPolicyEngine(
            config=structural_config
        )

        result = engine.evaluate_findings(
            sample_findings,
            file_name="sample_employee_data.xlsx"
        )

        print(
            json.dumps(
                result,
                indent=4,
                default=str
            )
        )

        sys.exit(
            0 if result["status"] != "FAILED" else 1
        )

    except Exception as error:

        print(
            f"Structural policy execution failed: "
            f"{type(error).__name__}"
        )

        sys.exit(1)
