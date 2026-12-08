"""RACE structural and privacy validation orchestrator.

Coordinates structural validation, privacy validation,
schema comparison and policy enforcement.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

try:
    from .config_loader import ConfigLoader
    from .validation_contract import (
        create_finding,
        create_validation_result,
    )
    from .structural_validation.file_detector import detect_file_type
    from .structural_validation.file_integrity import validate_file_integrity
    from .structural_validation.header_validator import validate_file_headers
    from .structural_validation.schema_profiler import SchemaProfiler
    from .structural_validation.schema_comparator import compare_schemas
    from .structural_validation.structural_policy_engine import (
        StructuralPolicyEngine,
    )
    from .privacy_validation.sensitive_data_detector import (
        SensitiveDataDetector,
    )
    from .privacy_validation.privacy_policy_engine import PrivacyPolicyEngine
    from .privacy_validation.data_masking import DataMasker

except ImportError:
    from config_loader import ConfigLoader
    from validation_contract import (
        create_finding,
        create_validation_result,
    )
    from structural_validation.file_detector import detect_file_type
    from structural_validation.file_integrity import validate_file_integrity
    from structural_validation.header_validator import validate_file_headers
    from structural_validation.schema_profiler import SchemaProfiler
    from structural_validation.schema_comparator import compare_schemas
    from structural_validation.structural_policy_engine import (
        StructuralPolicyEngine,
    )
    from privacy_validation.sensitive_data_detector import (
        SensitiveDataDetector,
    )
    from privacy_validation.privacy_policy_engine import PrivacyPolicyEngine
    from privacy_validation.data_masking import DataMasker


TABULAR_EXTENSIONS = {".csv", ".xls", ".xlsx"}

HEADER_VALIDATION_EXTENSIONS = {".csv", ".xlsx"}


class OrchestrationError(Exception):
    """Raised when orchestration configuration or inputs are invalid."""


class ValidationOrchestrator:
    """Execute structural and privacy validation for incoming files."""

    def __init__(self, config_loader=None, configs=None):

        self.config_loader = config_loader or ConfigLoader()

        self.configs = (
            configs
            if configs is not None
            else self.config_loader.load_all_configs()
        )

        if not isinstance(self.configs, dict):
            raise OrchestrationError(
                "configs must be a dictionary."
            )

        required_configs = (
            "structural_rules",
            "schema_registry",
            "privacy_rules",
            "classification_rules",
        )

        for required in required_configs:
            if required not in self.configs:
                raise OrchestrationError(
                    f"Missing configuration: {required}."
                )

        self.structural_config = self.configs["structural_rules"]
        self.registry_config = self.configs["schema_registry"]
        self.privacy_config = self.configs["privacy_rules"]
        self.classification_config = self.configs["classification_rules"]

        self.privacy_detector = SensitiveDataDetector(
            self.privacy_config,
            self.classification_config,
        )

        self.privacy_policy_engine = PrivacyPolicyEngine(
            self.privacy_config,
            self.classification_config,
        )

        self.data_masker = DataMasker(self.privacy_config)

        self.policy_engine = StructuralPolicyEngine(
            config=self.structural_config
        )

    @staticmethod
    def _section(config, root, name):

        section = config.get(root, {}).get(name, {})

        return section if isinstance(section, dict) else {}

    @staticmethod
    def _failure_finding(
        code,
        finding_type,
        message,
        metadata=None,
    ):

        return create_finding(
            code=code,
            finding_type=finding_type,
            message=message,
            metadata=metadata or {},
            severity="ERROR",
        )

    @staticmethod
    def _dataset_key(path, dataset_id=None):

        key = dataset_id or path.stem

        if not isinstance(key, str) or not key.strip():
            raise OrchestrationError(
                "dataset_id must be a non-empty string."
            )

        return key.strip()

    def _approved_schema(self, dataset_key):

        registry_root = self.registry_config.get(
            "schema_registry", {}
        )

        datasets = registry_root.get("datasets", {})

        if not isinstance(datasets, dict):
            raise OrchestrationError(
                "schema_registry.datasets must be a mapping."
            )

        entry = datasets.get(dataset_key)

        if not isinstance(entry, dict):
            return None

        status = str(
            entry.get("status", "")
        ).strip().upper()

        if status != "APPROVED":
            return None

        schema = entry.get(
            "schema",
            entry.get("approved_schema"),
        )

        return schema if isinstance(schema, dict) else None

    def _finalize(
        self,
        path,
        stage_results,
        findings,
        extra=None,
    ):

        policy_result = self.policy_engine.evaluate_findings(
            findings=findings,
            file_name=path.name,
        )

        combined_findings = list(
            policy_result["findings"]
        )

        privacy_result = stage_results.get(
            "privacy_validation"
        )

        privacy_action = "ALLOW"

        if (
            isinstance(privacy_result, dict)
            and privacy_result.get("status") not in {
                "SKIPPED",
                None,
            }
        ):

            privacy_policy = self.privacy_policy_engine.evaluate(
                privacy_result.get("findings", [])
            )

            privacy_result["findings"] = privacy_policy["findings"]

            privacy_result["policy_summary"] = (
                privacy_policy["summary"]
            )

            privacy_action = privacy_policy["overall_action"]

            combined_findings.extend(
                privacy_policy["findings"]
            )

        precedence = {
            "ALLOW": 0,
            "REVIEW": 1,
            "QUARANTINE": 2,
            "BLOCK": 3,
            "REJECT": 4,
        }

        overall_action = max(
            (
                policy_result["overall_action"],
                privacy_action,
            ),
            key=lambda action: precedence.get(action, 0),
        )

        status = (
            "PASSED"
            if overall_action == "ALLOW"
            else "REVIEW"
        )

        if overall_action in {
            "BLOCK",
            "QUARANTINE",
            "REJECT",
        }:
            status = "FAILED"

        final = create_validation_result(
            findings=combined_findings,
            overall_action=overall_action,
            status=status,
            file_name=path.name,
            validation_type="STRUCTURAL_AND_PRIVACY",
        )

        final["stages"] = stage_results

        final["privacy_summary"] = (
            privacy_result or {}
        ).get("policy_summary", {})

        final["policy_summary"] = (
            policy_result.get("policy_summary", {})
        )

        if extra:
            final.update(extra)

        # Sanitize the complete response before returning it.
        return self.data_masker.sanitize_report(final)

    def _run_privacy(
        self,
        path,
        stage_results,
        header_row_number=None,
    ):

        privacy_root = self.privacy_config.get(
            "privacy_validation", {}
        )

        if not privacy_root.get("enabled", True):

            stage_results["privacy_validation"] = {
                "status": "SKIPPED",
                "findings": [],
                "reason": "Privacy validation is disabled.",
            }

            return

        try:

            stage_results["privacy_validation"] = (
                self.privacy_detector.scan_file(
                    path,
                    header_row_number=header_row_number,
                )
            )

        except Exception as exc:

            failure = self._failure_finding(
                "PRIVACY_ENGINE_FAILURE",
                "privacy_scan_failed",
                (
                    "Privacy validation failed; "
                    "processing is blocked by failure policy."
                ),
                {
                    "error_type": type(exc).__name__,
                },
            )

            failure["action"] = "BLOCK"

            stage_results["privacy_validation"] = {
                "status": "FAILED",
                "findings": [failure],
                "raw_values_stored": False,
            }

    def validate_file(
        self,
        file_path,
        dataset_id=None,
        header_row_number=None,
    ):
        """Execute structural and privacy validation for one file."""

        path = Path(file_path).expanduser()

        stage_results = {}
        findings = []

        # --------------------------------------------------
        # 1. File existence
        # --------------------------------------------------

        if not path.exists() or not path.is_file():

            findings.append(
                self._failure_finding(
                    "INTEGRITY_FILE_NOT_FOUND",
                    "file_not_found",
                    (
                        "Input file does not exist "
                        "or is not a regular file."
                    ),
                )
            )

            return self._finalize(
                path,
                stage_results,
                findings,
            )

        # --------------------------------------------------
        # 2. Structural validation configuration
        # --------------------------------------------------

        root = self.structural_config.get(
            "structural_validation",
            {},
        )

        if not root.get("enabled", True):

            return self._finalize(
                path,
                stage_results,
                findings,
                {
                    "execution": "SKIPPED",
                    "reason": (
                        "Structural validation is disabled."
                    ),
                },
            )

        # --------------------------------------------------
        # 3. File detection
        # --------------------------------------------------

        detection_config = self._section(
            self.structural_config,
            "structural_validation",
            "file_detection",
        )

        detection = detect_file_type(
            path,
            config=detection_config,
        )

        stage_results["file_detection"] = detection

        findings.extend(
            detection.get("findings", [])
        )

        if detection.get("status") != "PASSED":

            return self._finalize(
                path,
                stage_results,
                findings,
            )

        # --------------------------------------------------
        # 4. File integrity
        # --------------------------------------------------

        integrity_config = self._section(
            self.structural_config,
            "structural_validation",
            "file_integrity",
        )

        integrity = validate_file_integrity(
            path,
            detected_type=detection.get("file_type"),
            config=integrity_config,
        )

        stage_results["file_integrity"] = integrity

        findings.extend(
            integrity.get("findings", [])
        )

        if integrity.get("status") != "PASSED":

            return self._finalize(
                path,
                stage_results,
                findings,
            )

        # --------------------------------------------------
        # 5. Privacy validation
        # --------------------------------------------------

        self._run_privacy(
            path,
            stage_results,
            header_row_number,
        )

        extension = path.suffix.lower()

        # --------------------------------------------------
        # 6. Non-tabular files
        # --------------------------------------------------

        if extension not in TABULAR_EXTENSIONS:

            return self._finalize(
                path,
                stage_results,
                findings,
                {
                    "execution": "COMPLETED",
                    "profiling": "NOT_APPLICABLE",
                },
            )

        # --------------------------------------------------
        # 7. Header validation
        # --------------------------------------------------

        if extension in HEADER_VALIDATION_EXTENSIONS:

            header_config = self._section(
                self.structural_config,
                "structural_validation",
                "header_validation",
            )

            if (
                header_config.get("enabled", True)
                and header_config.get("detect_headers", True)
            ):

                headers = validate_file_headers(
                    path,
                    header_row_number=header_row_number,
                    config=self.structural_config,
                )

                stage_results["header_validation"] = headers

                findings.extend(
                    headers.get("findings", [])
                )

                behavior = self._section(
                    self.structural_config,
                    "structural_validation",
                    "validation_behavior",
                )

                if (
                    not headers.get("valid", False)
                    and behavior.get(
                        "stop_on_invalid_headers",
                        True,
                    )
                ):

                    return self._finalize(
                        path,
                        stage_results,
                        findings,
                    )

        # --------------------------------------------------
        # 8. Schema profiling
        # --------------------------------------------------

        column_config = self._section(
            self.structural_config,
            "structural_validation",
            "column_detection",
        )

        if (
            column_config.get("enabled", True)
            and column_config.get(
                "automatic_schema_profiling",
                True,
            )
        ):

            header_config = self._section(
                self.structural_config,
                "structural_validation",
                "header_validation",
            )

            profiler = SchemaProfiler(
                header_scan_limit=header_config.get(
                    "header_scan_limit",
                    20,
                ),
                header_row_number=header_row_number,
            )

            profile = profiler.profile_file(path)

            stage_results["schema_profiling"] = profile

            if profile.get("status") != "PASSED":

                findings.append(
                    self._failure_finding(
                        "SCHEMA_PROFILING_FAILED",
                        "schema_profiling_failed",
                        (
                            "Schema profiling "
                            "could not be completed."
                        ),
                        {
                            "error_type": "profiling_failure",
                        },
                    )
                )

                return self._finalize(
                    path,
                    stage_results,
                    findings,
                )

            # --------------------------------------------------
            # 9. Schema registry comparison
            # --------------------------------------------------

            schema_validation = self._section(
                self.structural_config,
                "structural_validation",
                "schema_validation",
            )

            if schema_validation.get("enabled", True):

                key = self._dataset_key(
                    path,
                    dataset_id,
                )

                approved_schema = self._approved_schema(key)

                registry_required = schema_validation.get(
                    "schema_registry_required",
                    True,
                )

                if approved_schema is None:

                    if registry_required:

                        findings.append(
                            self._failure_finding(
                                "SCHEMA_REGISTRY_ENTRY_MISSING",
                                "schema_registry_missing",
                                (
                                    "No approved schema is "
                                    "registered for this dataset."
                                ),
                                {
                                    "dataset_id": key,
                                    "registry_status": (
                                        "MISSING_OR_NOT_APPROVED"
                                    ),
                                },
                            )
                        )

                        return self._finalize(
                            path,
                            stage_results,
                            findings,
                            {
                                "schema_registry": (
                                    "MISSING_OR_NOT_APPROVED"
                                ),
                                "dataset_id": key,
                            },
                        )

                    stage_results["schema_comparison"] = {
                        "comparison_status": "SKIPPED",
                        "reason": (
                            "Schema registry is optional "
                            "and no approved entry exists."
                        ),
                        "findings": [],
                    }

                else:

                    registry_root = self.registry_config.get(
                        "schema_registry",
                        {},
                    )

                    comparison_config = registry_root.get(
                        "schema_comparison",
                        {},
                    )

                    comparison = compare_schemas(
                        approved_schema,
                        profile,
                        config=comparison_config,
                    )

                    stage_results["schema_comparison"] = comparison

                    findings.extend(
                        comparison.get("findings", [])
                    )

        # --------------------------------------------------
        # 10. Final validation result
        # --------------------------------------------------

        return self._finalize(
            path,
            stage_results,
            findings,
            {
                "execution": "COMPLETED",
                "dataset_id": self._dataset_key(
                    path,
                    dataset_id,
                ),
            },
        )


def validate_file(
    file_path,
    dataset_id=None,
    config_loader=None,
    configs=None,
    header_row_number=None,
):
    """Convenience API for validating one file."""

    orchestrator = ValidationOrchestrator(
        config_loader=config_loader,
        configs=configs,
    )

    return orchestrator.validate_file(
        file_path,
        dataset_id=dataset_id,
        header_row_number=header_row_number,
    )


# ==========================================================
# COMMAND-LINE EXECUTION
# ==========================================================

if __name__ == "__main__":

    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(
        description=(
            "Run RACE structural and privacy validation."
        )
    )

    parser.add_argument(
        "file_path",
        help="Path of the input file.",
    )

    parser.add_argument(
        "--dataset-id",
        help="Optional dataset identifier.",
    )

    parser.add_argument(
        "--header-row",
        type=int,
        help="Optional explicit header row number.",
    )

    args = parser.parse_args()

    try:

        result = validate_file(
            args.file_path,
            dataset_id=args.dataset_id,
            header_row_number=args.header_row,
        )

        print(
            json.dumps(
                result,
                indent=2,
                default=str,
            )
        )

        overall_action = str(
            result.get(
                "overall_action",
                "REJECT",
            )
        ).upper()

        print("\n" + "=" * 55)
        print(f"RACE FINAL DECISION: {overall_action}")
        print("=" * 55)

        # ALLOW: validation passed.
        if overall_action == "ALLOW":

            print("CI RESULT: PASSED")
            sys.exit(0)

        # REVIEW: manual review is required.
        # Workflow remains successful for now.
        elif overall_action == "REVIEW":

            print("CI RESULT: REVIEW REQUIRED")
            sys.exit(0)

        # BLOCK, QUARANTINE and REJECT:
        # These decisions must fail the CI execution.
        elif overall_action in {
            "BLOCK",
            "QUARANTINE",
            "REJECT",
        }:

            print("CI RESULT: FAILED")
            sys.exit(1)

        # Unknown decisions must never silently pass.
        else:

            print(
                "CI RESULT: FAILED - "
                "UNKNOWN VALIDATION DECISION"
            )

            sys.exit(2)

    except Exception as exc:

        print(
            "Validation orchestration failed: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )

        sys.exit(2)
