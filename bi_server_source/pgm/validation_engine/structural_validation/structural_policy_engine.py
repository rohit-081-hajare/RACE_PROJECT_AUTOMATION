"""
RACE Project Automation
Structural Policy Engine
JIRA: RACEBI-1301

Purpose:
    Convert structural validation findings into policy decisions.

Responsibilities:
    - Consume standardized validation findings.
    - Apply structural_rules.yaml configuration.
    - Evaluate file detection findings.
    - Evaluate file integrity findings.
    - Evaluate header validation findings.
    - Evaluate schema comparison findings.
    - Assign ALLOW, REVIEW or REJECT actions.
    - Calculate overall structural validation decisions.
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


DEFAULT_POLICIES = {
    "corrupt_file": "REJECT",
    "empty_file": "REJECT",
    "unsupported_format": "REJECT",
    "type_mismatch": "REJECT",
    "file_size_exceeded": "REJECT",
    "blank_header": "REJECT",
    "duplicate_header": "REJECT",
    "header_validation_failed": "REJECT",
    "new_column": "REVIEW",
    "missing_column": "REVIEW",
    "missing_mandatory_column": "REJECT",
    "datatype_change": "REVIEW",
    "column_order_change": "REVIEW",
    "column_name_change": "REVIEW",
    "duplicate_column": "REJECT",
    "missing_worksheet": "REVIEW",
    "new_worksheet": "REVIEW",
    "schema_registry_missing": "REVIEW",
    "unknown_issue": "REJECT",
}


# ==========================================================
# FINDING CODE MAPPING
# ==========================================================

FINDING_CODE_MAP = {

    # File detection
    "FILE_UNSUPPORTED_FORMAT": "unsupported_format",
    "FILE_TYPE_MISMATCH": "type_mismatch",
    "FILE_DETECTION_FAILED": "corrupt_file",

    # File integrity
    "INTEGRITY_FILE_NOT_FOUND": "corrupt_file",
    "INTEGRITY_EMPTY_FILE": "empty_file",
    "INTEGRITY_UNSUPPORTED_FORMAT": "unsupported_format",
    "INTEGRITY_TYPE_MISMATCH": "type_mismatch",
    "INTEGRITY_FILE_SIZE_EXCEEDED": "file_size_exceeded",
    "INTEGRITY_VALIDATION_FAILED": "corrupt_file",

    # Header validation
    "HEADER_BLANK": "blank_header",
    "HEADER_BLANK_VALUE": "blank_header",
    "HEADER_DUPLICATE": "duplicate_header",
    "HEADER_DUPLICATE_VALUE": "duplicate_header",
    "HEADER_VALIDATION_FAILED": "header_validation_failed",

    # Schema comparison
    "SCHEMA_NEW_COLUMNS": "new_column",
    "SCHEMA_MISSING_COLUMNS": "missing_column",
    "SCHEMA_DATATYPE_CHANGED": "datatype_change",
    "SCHEMA_COLUMN_ORDER_CHANGED": "column_order_change",
    "SCHEMA_DUPLICATE_COLUMNS": "duplicate_column",
    "SCHEMA_COLUMN_NAME_CHANGED": "column_name_change",
    "SCHEMA_MISSING_WORKSHEETS": "missing_worksheet",
    "SCHEMA_NEW_WORKSHEETS": "new_worksheet",
    "SCHEMA_REGISTRY_ENTRY_MISSING": "schema_registry_missing",
}


FINDING_TYPE_MAP = {

    # File detection and integrity
    "file_not_found": "corrupt_file",
    "corrupt_file": "corrupt_file",
    "empty_file": "empty_file",
    "unsupported_format": "unsupported_format",
    "type_mismatch": "type_mismatch",
    "file_size_exceeded": "file_size_exceeded",
    "integrity_validation_failed": "corrupt_file",

    # Header validation
    "blank_header": "blank_header",
    "blank_headers": "blank_header",
    "duplicate_header": "duplicate_header",
    "duplicate_headers": "duplicate_header",
    "header_validation_failed": "header_validation_failed",

    # Schema comparison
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
    "schema_registry_missing": "schema_registry_missing",
}


# Categories controlled by each configuration section.
FILE_DETECTION_CATEGORIES = {
    "unsupported_format",
    "type_mismatch",
}

FILE_INTEGRITY_CATEGORIES = {
    "corrupt_file",
    "empty_file",
    "file_size_exceeded",
}

HEADER_VALIDATION_CATEGORIES = {
    "blank_header",
    "duplicate_header",
    "header_validation_failed",
}

SCHEMA_VALIDATION_CATEGORIES = {
    "new_column",
    "missing_column",
    "datatype_change",
    "column_order_change",
    "column_name_change",
    "duplicate_column",
    "missing_worksheet",
    "new_worksheet",
}

SCHEMA_EVOLUTION_CATEGORIES = {
    "new_column",
    "missing_column",
    "datatype_change",
    "column_order_change",
    "column_name_change",
    "missing_worksheet",
    "new_worksheet",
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
    """Validate and normalize a structural policy action."""

    if not isinstance(action, str):
        raise StructuralPolicyError(
            "Policy action must be a string."
        )

    normalized = action.strip().upper()

    if normalized not in VALID_ACTIONS:
        raise StructuralPolicyError(
            f"Unsupported structural policy action: {action}"
        )

    return normalized


def get_stronger_action(
    action_a: str,
    action_b: str
) -> str:
    """Return the action with higher precedence."""

    action_a = normalize_action(action_a)
    action_b = normalize_action(action_b)

    if (
        ACTION_PRECEDENCE[action_a]
        >= ACTION_PRECEDENCE[action_b]
    ):
        return action_a

    return action_b


# ==========================================================
# CONFIGURATION NORMALIZATION
# ==========================================================

def _extract_structural_config(
    config: Optional[Dict]
) -> Dict:
    """
    Accept either the complete YAML configuration or
    its structural_validation section.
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
                "structural_validation must be a dictionary."
            )

        return structural_config

    return config


def _validate_section(
    structural_config: Dict,
    section_name: str
) -> Dict:
    """Validate and return a configuration section."""

    section = structural_config.get(
        section_name,
        {}
    )

    if not isinstance(section, dict):
        raise StructuralPolicyError(
            f"{section_name} must be a dictionary."
        )

    return section


def _validate_boolean_setting(
    config: Dict,
    key: str,
    default: bool = True
) -> bool:
    """Validate a boolean configuration setting."""

    value = config.get(key, default)

    if not isinstance(value, bool):
        raise StructuralPolicyError(
            f"Configuration '{key}' must be boolean."
        )

    return value


def _validate_configuration(config: Optional[Dict]) -> Dict:
    """
    Validate the structural_rules.yaml configuration.

    Supported sections:
        structural_validation
        file_detection
        file_integrity
        header_validation
        column_detection
        schema_validation
        schema_evolution
        validation_behavior
    """

    structural_config = _extract_structural_config(
        config
    )

    normalized = {
        "enabled": _validate_boolean_setting(
            structural_config,
            "enabled",
            True
        ),

        "file_detection": _validate_section(
            structural_config,
            "file_detection"
        ),

        "file_integrity": _validate_section(
            structural_config,
            "file_integrity"
        ),

        "header_validation": _validate_section(
            structural_config,
            "header_validation"
        ),

        "column_detection": _validate_section(
            structural_config,
            "column_detection"
        ),

        "schema_validation": _validate_section(
            structural_config,
            "schema_validation"
        ),

        "schema_evolution": _validate_section(
            structural_config,
            "schema_evolution"
        ),

        "validation_behavior": _validate_section(
            structural_config,
            "validation_behavior"
        ),
    }

    # Validate section-level enabled switches.
    for section_name in (
        "file_detection",
        "file_integrity",
        "header_validation",
        "column_detection",
        "schema_validation",
        "schema_evolution",
    ):

        _validate_boolean_setting(
            normalized[section_name],
            "enabled",
            True
        )

    # Validate individual schema detection switches.
    schema_validation = normalized["schema_validation"]

    for key in (
        "schema_registry_required",
        "detect_added_columns",
        "detect_removed_columns",
        "detect_modified_columns",
    ):

        if key in schema_validation:
            _validate_boolean_setting(
                schema_validation,
                key,
                True
            )

    # Validate header switches.
    header_validation = normalized["header_validation"]

    for key in (
        "detect_headers",
        "reject_blank_headers",
        "reject_duplicate_headers",
    ):

        if key in header_validation:
            _validate_boolean_setting(
                header_validation,
                key,
                True
            )

    # Validate file-integrity switches.
    file_integrity = normalized["file_integrity"]

    for key in (
        "reject_corrupted_files",
        "reject_empty_files",
    ):

        if key in file_integrity:
            _validate_boolean_setting(
                file_integrity,
                key,
                True
            )

    # Validate detection switches.
    file_detection = normalized["file_detection"]

    if "supported_formats" in file_detection:

        supported_formats = file_detection["supported_formats"]

        if not isinstance(supported_formats, list):
            raise StructuralPolicyError(
                "supported_formats must be a list."
            )

        if not all(
            isinstance(item, str) and item.strip()
            for item in supported_formats
        ):
            raise StructuralPolicyError(
                "supported_formats must contain non-empty strings."
            )

    return normalized


# ==========================================================
# FINDING NORMALIZATION
# ==========================================================

def _validate_finding(finding: Dict) -> Dict:
    """Validate standardized or legacy findings."""

    if not isinstance(finding, dict):
        raise StructuralPolicyError(
            "Finding must be a dictionary."
        )

    code = finding.get("code", "")
    finding_type = finding.get("type", "")

    if code is not None and not isinstance(code, str):
        raise StructuralPolicyError(
            "Finding code must be a string."
        )

    if (
        finding_type is not None
        and not isinstance(finding_type, str)
    ):
        raise StructuralPolicyError(
            "Finding type must be a string."
        )

    location = finding.get("location", {})
    metadata = finding.get("metadata", {})

    if location is None:
        location = {}

    if metadata is None:
        metadata = {}

    if not isinstance(location, dict):
        raise StructuralPolicyError(
            "Finding location must be a dictionary."
        )

    if not isinstance(metadata, dict):
        raise StructuralPolicyError(
            "Finding metadata must be a dictionary."
        )

    message = finding.get(
        "message",
        finding.get(
            "description",
            "No description provided."
        )
    )

    if not isinstance(message, str):
        raise StructuralPolicyError(
            "Finding message must be a string."
        )

    return {
        "code": code.strip().upper() if code else "",
        "type": (
            finding_type.strip().lower()
            if finding_type
            else "unknown_issue"
        ),
        "message": message,
        "location": deepcopy(location),
        "metadata": deepcopy(metadata),
        "severity": finding.get("severity"),
    }


def resolve_policy_category(finding: Dict) -> str:
    """Resolve a finding into a policy category."""

    normalized = _validate_finding(finding)

    code = normalized["code"]
    finding_type = normalized["type"]

    if code in FINDING_CODE_MAP:
        return FINDING_CODE_MAP[code]

    if finding_type in FINDING_TYPE_MAP:
        return FINDING_TYPE_MAP[finding_type]

    return "unknown_issue"


# ==========================================================
# CONFIGURATION TOGGLE EVALUATION
# ==========================================================

def is_category_enabled(
    category: str,
    policy: Dict
) -> bool:
    """
    Determine whether the category is enabled.

    Configuration precedence:

        structural_validation.enabled
            |
            +-- file_detection.enabled
            +-- file_integrity.enabled
            +-- header_validation.enabled
            +-- schema_validation.enabled
                    |
                    +-- schema_evolution.enabled
    """

    if not policy["enabled"]:
        return False

    # ------------------------------------------------------
    # FILE DETECTION
    # ------------------------------------------------------

    if category in FILE_DETECTION_CATEGORIES:

        return _validate_boolean_setting(
            policy["file_detection"],
            "enabled",
            True
        )

    # ------------------------------------------------------
    # FILE INTEGRITY
    # ------------------------------------------------------

    if category in FILE_INTEGRITY_CATEGORIES:

        return _validate_boolean_setting(
            policy["file_integrity"],
            "enabled",
            True
        )

    # ------------------------------------------------------
    # HEADER VALIDATION
    # ------------------------------------------------------

    if category in HEADER_VALIDATION_CATEGORIES:

        header_config = policy["header_validation"]

        if not _validate_boolean_setting(
            header_config,
            "enabled",
            True
        ):
            return False

        if not _validate_boolean_setting(
            header_config,
            "detect_headers",
            True
        ):
            return False

        return True

    # ------------------------------------------------------
    # SCHEMA VALIDATION
    # ------------------------------------------------------

    if category in SCHEMA_VALIDATION_CATEGORIES:

        schema_config = policy["schema_validation"]

        if not _validate_boolean_setting(
            schema_config,
            "enabled",
            True
        ):
            return False

        # Individual schema-detection controls.
        if category == "new_column":

            if not _validate_boolean_setting(
                schema_config,
                "detect_added_columns",
                True
            ):
                return False

        elif category == "missing_column":

            if not _validate_boolean_setting(
                schema_config,
                "detect_removed_columns",
                True
            ):
                return False

        elif category in {
            "datatype_change",
            "column_order_change",
            "column_name_change",
        }:

            if not _validate_boolean_setting(
                schema_config,
                "detect_modified_columns",
                True
            ):
                return False

        # Schema evolution controls.
        if category in SCHEMA_EVOLUTION_CATEGORIES:

            return _validate_boolean_setting(
                policy["schema_evolution"],
                "enabled",
                True
            )

        return True

    # Unknown findings remain enabled.
    return True


# ==========================================================
# POLICY ACTION RESOLUTION
# ==========================================================

def resolve_policy_action(
    finding: Dict,
    structural_config: Optional[Dict] = None,
    custom_policies: Optional[Dict] = None
) -> str:
    """
    Resolve the policy action for one finding.

    Disabled validation categories return ALLOW.

    Enabled categories use:
        1. YAML configuration.
        2. Default policy.
        3. Optional custom policy overrides.
    """

    category = resolve_policy_category(finding)

    policy = _validate_configuration(
        structural_config
    )

    # Global and category-level configuration switches.
    if not is_category_enabled(category, policy):
        return "ALLOW"

    policies = DEFAULT_POLICIES.copy()

    if custom_policies is not None:

        if not isinstance(custom_policies, dict):
            raise StructuralPolicyError(
                "Custom policies must be a dictionary."
            )

        for key, action in custom_policies.items():

            if not isinstance(key, str):
                raise StructuralPolicyError(
                    "Custom policy category must be a string."
                )

            policies[key.strip().lower()] = normalize_action(
                action
            )

    action = policies.get(
        category,
        policies["unknown_issue"]
    )

    normalized = _validate_finding(finding)

    metadata = normalized["metadata"]

    # ------------------------------------------------------
    # FILE INTEGRITY POLICIES
    # ------------------------------------------------------

    integrity_config = policy["file_integrity"]

    if category == "corrupt_file":

        reject_corrupted = _validate_boolean_setting(
            integrity_config,
            "reject_corrupted_files",
            True
        )

        action = (
            "REJECT" if reject_corrupted else "REVIEW"
        )

    elif category == "empty_file":

        reject_empty = _validate_boolean_setting(
            integrity_config,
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

    elif category == "duplicate_header":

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

    elif category in {
        "datatype_change",
        "column_order_change",
        "column_name_change",
        "missing_worksheet",
        "new_worksheet",
    }:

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
    finding: Dict,
    policies: Optional[Dict] = None,
    config: Optional[Dict] = None
) -> Dict:
    """Evaluate one structural finding."""

    normalized = _validate_finding(finding)

    category = resolve_policy_category(finding)

    action = resolve_policy_action(
        finding=finding,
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

def calculate_overall_action(
    results: List[Dict]
) -> str:
    """
    Calculate the overall decision.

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
    findings: Optional[List[Dict]],
    policies: Optional[Dict] = None,
    config: Optional[Dict] = None,
    file_name: Optional[str] = None
) -> Dict:
    """
    Evaluate multiple structural findings.

    Args:
        findings:
            List of standardized validation findings.

        policies:
            Optional custom policy overrides.

        config:
            Complete structural_rules.yaml content
            or its structural_validation section.

        file_name:
            Optional source file name.

    Returns:
        Standardized validation result.
    """

    if findings is None:
        findings = []

    if not isinstance(findings, list):
        raise StructuralPolicyError(
            "Findings must be provided as a list."
        )

    policy = _validate_configuration(config)

    # ------------------------------------------------------
    # GLOBAL DISABLE
    # ------------------------------------------------------

    if not policy["enabled"]:

        return create_validation_result(
            findings=[],
            overall_action="ALLOW",
            status="PASSED",
            file_name=file_name,
            validation_type="STRUCTURAL"
        )

    evaluated_results = []
    standardized_findings = []

    # ------------------------------------------------------
    # EVALUATE FINDINGS
    # ------------------------------------------------------

    for finding in findings:

        evaluation = evaluate_finding(
            finding=finding,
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

    # ------------------------------------------------------
    # OVERALL DECISION
    # ------------------------------------------------------

    overall_action = calculate_overall_action(
        evaluated_results
    )

    if overall_action == "REJECT":
        status = "FAILED"

    elif overall_action == "REVIEW":
        status = "REVIEW"

    else:
        status = "PASSED"

    # ------------------------------------------------------
    # STANDARDIZED RESULT
    # ------------------------------------------------------

    result = create_validation_result(
        findings=standardized_findings,
        overall_action=overall_action,
        status=status,
        file_name=file_name,
        validation_type="STRUCTURAL"
    )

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
    """Object-oriented interface for structural policy evaluation."""

    def __init__(
        self,
        config: Optional[Dict] = None,
        custom_policies: Optional[Dict] = None
    ):

        self.config = deepcopy(config)

        self.custom_policies = deepcopy(
            custom_policies
        )

        _validate_configuration(self.config)

    def evaluate_finding(self, finding: Dict) -> Dict:

        return evaluate_finding(
            finding=finding,
            policies=self.custom_policies,
            config=self.config
        )

    def evaluate_findings(
        self,
        findings: Optional[List[Dict]],
        file_name: Optional[str] = None
    ) -> Dict:

        return evaluate_findings(
            findings=findings,
            policies=self.custom_policies,
            config=self.config,
            file_name=file_name
        )


# ==========================================================
# BACKWARD-COMPATIBLE INTERFACE
# ==========================================================

def evaluate_structural_policy(
    findings: Optional[List[Dict]],
    config: Optional[Dict] = None,
    policies: Optional[Dict] = None,
    file_name: Optional[str] = None
) -> Dict:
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
            "Structural policy execution failed: "
            f"{type(error).__name__}: {error}"
        )

        sys.exit(1)
