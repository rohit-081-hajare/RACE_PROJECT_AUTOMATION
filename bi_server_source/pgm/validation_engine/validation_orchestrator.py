"""RACE structural validation orchestrator (RACEBI-1301).

Coordinates the existing structural modules without duplicating their logic.
The orchestrator never reads or returns raw tabular cell values.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

try:
    from .config_loader import ConfigLoader
    from .validation_contract import create_finding, create_validation_result
    from .structural_validation.file_detector import detect_file_type
    from .structural_validation.file_integrity import validate_file_integrity
    from .structural_validation.header_validator import validate_file_headers
    from .structural_validation.schema_profiler import SchemaProfiler
    from .structural_validation.schema_comparator import compare_schemas
    from .structural_validation.structural_policy_engine import StructuralPolicyEngine
except ImportError:  # Direct script/package execution compatibility
    from config_loader import ConfigLoader
    from validation_contract import create_finding, create_validation_result
    from structural_validation.file_detector import detect_file_type
    from structural_validation.file_integrity import validate_file_integrity
    from structural_validation.header_validator import validate_file_headers
    from structural_validation.schema_profiler import SchemaProfiler
    from structural_validation.schema_comparator import compare_schemas
    from structural_validation.structural_policy_engine import StructuralPolicyEngine


TABULAR_EXTENSIONS = {".csv", ".xls", ".xlsx"}
HEADER_VALIDATION_EXTENSIONS = {".csv", ".xlsx"}


class OrchestrationError(Exception):
    """Raised when orchestration configuration or inputs are invalid."""


class ValidationOrchestrator:
    """Run file-level structural validation in the configured sequence."""

    def __init__(self, config_loader=None, configs=None):
        self.config_loader = config_loader or ConfigLoader()
        self.configs = configs or self.config_loader.load_all_configs()
        if not isinstance(self.configs, dict):
            raise OrchestrationError("configs must be a dictionary.")
        for required in ("structural_rules", "schema_registry"):
            if required not in self.configs:
                raise OrchestrationError(f"Missing configuration: {required}.")
        self.structural_config = self.configs["structural_rules"]
        self.registry_config = self.configs["schema_registry"]
        self.policy_engine = StructuralPolicyEngine(
            config=self.structural_config
        )

    @staticmethod
    def _section(config, root, name):
        section = config.get(root, {}).get(name, {})
        return section if isinstance(section, dict) else {}

    @staticmethod
    def _failure_finding(code, finding_type, message, metadata=None):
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
            raise OrchestrationError("dataset_id must be a non-empty string.")
        return key.strip()

    def _approved_schema(self, dataset_key):
        registry_root = self.registry_config.get("schema_registry", {})
        datasets = registry_root.get("datasets", {})
        if not isinstance(datasets, dict):
            raise OrchestrationError("schema_registry.datasets must be a mapping.")
        entry = datasets.get(dataset_key)
        if not isinstance(entry, dict):
            return None
        status = str(entry.get("status", "")).strip().upper()
        if status != "APPROVED":
            return None
        schema = entry.get("schema", entry.get("approved_schema"))
        return schema if isinstance(schema, dict) else None

    def _finalize(self, path, stage_results, findings, extra=None):
        policy_result = self.policy_engine.evaluate_findings(
            findings=findings,
            file_name=path.name,
        )
        final = create_validation_result(
            findings=policy_result["findings"],
            overall_action=policy_result["overall_action"],
            status=policy_result["status"],
            file_name=path.name,
            validation_type="STRUCTURAL",
        )
        final["stages"] = stage_results
        final["policy_summary"] = policy_result.get("policy_summary", {})
        if extra:
            final.update(extra)
        return final

    def validate_file(self, file_path, dataset_id=None, header_row_number=None):
        """Execute structural validation for one incoming file."""
        path = Path(file_path).expanduser()
        stage_results = {}
        findings = []

        if not path.exists() or not path.is_file():
            findings.append(self._failure_finding(
                "INTEGRITY_FILE_NOT_FOUND", "file_not_found",
                "Input file does not exist or is not a regular file."
            ))
            return self._finalize(path, stage_results, findings)

        root = self.structural_config.get("structural_validation", {})
        if not root.get("enabled", True):
            return self._finalize(
                path, stage_results, findings,
                {"execution": "SKIPPED", "reason": "Structural validation is disabled."},
            )

        detection_config = self._section(
            self.structural_config, "structural_validation", "file_detection"
        )
        detection = detect_file_type(path, config=detection_config)
        stage_results["file_detection"] = detection
        findings.extend(detection.get("findings", []))
        if detection.get("status") != "PASSED":
            return self._finalize(path, stage_results, findings)

        integrity_config = self._section(
            self.structural_config, "structural_validation", "file_integrity"
        )
        integrity = validate_file_integrity(
            path,
            detected_type=detection.get("file_type"),
            config=integrity_config,
        )
        stage_results["file_integrity"] = integrity
        findings.extend(integrity.get("findings", []))
        if integrity.get("status") != "PASSED":
            return self._finalize(path, stage_results, findings)

        extension = path.suffix.lower()
        if extension not in TABULAR_EXTENSIONS:
            return self._finalize(
                path, stage_results, findings,
                {"execution": "COMPLETED", "profiling": "NOT_APPLICABLE"},
            )

        if extension in HEADER_VALIDATION_EXTENSIONS:
            header_config = self._section(
                self.structural_config, "structural_validation", "header_validation"
            )
            if header_config.get("enabled", True) and header_config.get("detect_headers", True):
                headers = validate_file_headers(
                    path,
                    header_row_number=header_row_number,
                    config=self.structural_config,
                )
                stage_results["header_validation"] = headers
                findings.extend(headers.get("findings", []))
                behavior = self._section(
                    self.structural_config, "structural_validation", "validation_behavior"
                )
                if not headers.get("valid", False) and behavior.get("stop_on_invalid_headers", True):
                    return self._finalize(path, stage_results, findings)

        column_config = self._section(
            self.structural_config, "structural_validation", "column_detection"
        )
        if column_config.get("enabled", True) and column_config.get("automatic_schema_profiling", True):
            header_config = self._section(
                self.structural_config, "structural_validation", "header_validation"
            )
            profiler = SchemaProfiler(
                header_scan_limit=header_config.get("header_scan_limit", 20),
                header_row_number=header_row_number,
            )
            profile = profiler.profile_file(path)
            stage_results["schema_profiling"] = profile
            if profile.get("status") != "PASSED":
                findings.append(self._failure_finding(
                    "SCHEMA_PROFILING_FAILED", "schema_profiling_failed",
                    "Schema profiling could not be completed.",
                    {"error_type": "profiling_failure"},
                ))
                return self._finalize(path, stage_results, findings)

            schema_validation = self._section(
                self.structural_config, "structural_validation", "schema_validation"
            )
            if schema_validation.get("enabled", True):
                key = self._dataset_key(path, dataset_id)
                approved_schema = self._approved_schema(key)
                registry_required = schema_validation.get("schema_registry_required", True)
                if approved_schema is None:
                    if registry_required:
                        findings.append(self._failure_finding(
                            "SCHEMA_REGISTRY_ENTRY_MISSING",
                            "schema_registry_missing",
                            "No approved schema is registered for this dataset.",
                            {"dataset_id": key, "registry_status": "MISSING_OR_NOT_APPROVED"},
                        ))
                        return self._finalize(
                            path, stage_results, findings,
                            {"schema_registry": "MISSING_OR_NOT_APPROVED", "dataset_id": key},
                        )
                    stage_results["schema_comparison"] = {
                        "comparison_status": "SKIPPED",
                        "reason": "Schema registry is optional and no approved entry exists.",
                        "findings": [],
                    }
                else:
                    registry_root = self.registry_config.get("schema_registry", {})
                    comparison_config = registry_root.get("schema_comparison", {})
                    comparison = compare_schemas(
                        approved_schema,
                        profile,
                        config=comparison_config,
                    )
                    stage_results["schema_comparison"] = comparison
                    findings.extend(comparison.get("findings", []))

        return self._finalize(
            path, stage_results, findings,
            {"execution": "COMPLETED", "dataset_id": self._dataset_key(path, dataset_id)},
        )


def validate_file(file_path, dataset_id=None, config_loader=None, configs=None,
                  header_row_number=None):
    """Convenience API for one-file validation."""
    return ValidationOrchestrator(
        config_loader=config_loader,
        configs=configs,
    ).validate_file(
        file_path,
        dataset_id=dataset_id,
        header_row_number=header_row_number,
    )


if __name__ == "__main__":
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(description="Run RACE structural validation.")
    parser.add_argument("file_path")
    parser.add_argument("--dataset-id")
    parser.add_argument("--header-row", type=int)
    args = parser.parse_args()
    try:
        result = validate_file(
            args.file_path,
            dataset_id=args.dataset_id,
            header_row_number=args.header_row,
        )
        print(json.dumps(result, indent=2, default=str))
        sys.exit(1 if result["overall_action"] == "REJECT" else 0)
    except Exception as exc:
        print(f"Validation orchestration failed: {type(exc).__name__}: {exc}")
        sys.exit(2)
