"""
RACE Dynamic Batch Validation Entry Point.

Supports:
- Single-file validation
- Directory validation
- Recursive file discovery
- Multiple file processing
- Duplicate detection
- Independent file validation
- Consolidated batch reporting
- CI exit-code management
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .ingestion.batch_processor import BatchProcessor
from .validation_orchestrator import ValidationOrchestrator


def determine_batch_action(summary: dict) -> str:
    """
    Determine the overall batch decision.

    Priority:
    REJECT > BLOCK > QUARANTINE > REVIEW > ALLOW
    """

    if summary.get("REJECT", 0):
        return "REJECT"

    if summary.get("BLOCK", 0):
        return "BLOCK"

    if summary.get("QUARANTINE", 0):
        return "QUARANTINE"

    if summary.get("REVIEW", 0):
        return "REVIEW"

    if summary.get("ERROR", 0):
        return "BLOCK"

    if summary.get("SKIPPED_DUPLICATE", 0):
        return "REVIEW"

    return "ALLOW"


def execute_batch(
    input_path: str,
    recursive: bool = True,
    max_files: int | None = None,
    dataset_id: str | None = None,
) -> dict:

    orchestrator = ValidationOrchestrator()

    processor = BatchProcessor(orchestrator)

    batch_result = processor.process(
        input_path=input_path,
        recursive=recursive,
        max_files=max_files,
        dataset_id=dataset_id,
    )

    summary = batch_result.get("summary", {})

    overall_action = determine_batch_action(summary)

    batch_result.update({
        "contract_version": "1.0",
        "overall_action": overall_action,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "execution": "COMPLETED",
    })

    return batch_result


def main(argv=None):

    parser = argparse.ArgumentParser(
        description="RACE Dynamic Batch Validation"
    )

    parser.add_argument(
        "input_path",
        help="Input file or directory",
    )

    parser.add_argument(
        "--non-recursive",
        action="store_true",
        help="Disable recursive directory scanning",
    )

    parser.add_argument(
        "--max-files",
        type=int,
        help="Maximum number of files to process",
    )

    parser.add_argument(
        "--dataset-id",
        help="Explicit dataset identifier",
    )

    parser.add_argument(
        "--output",
        default="race-batch-report.json",
        help="JSON report output path",
    )

    args = parser.parse_args(argv)

    try:

        report = execute_batch(
            input_path=args.input_path,
            recursive=not args.non_recursive,
            max_files=args.max_files,
            dataset_id=args.dataset_id,
        )

        output_path = Path(args.output)

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path.write_text(
            json.dumps(
                report,
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )

        print(json.dumps(report, indent=2, default=str))

        print("\n========================================")
        print(f"RACE BATCH DECISION: {report['overall_action']}")
        print("========================================")

        if report["overall_action"] in {
            "BLOCK",
            "REJECT",
            "QUARANTINE",
        }:
            return 1

        return 0

    except Exception as exc:

        print(
            f"RACE BATCH EXECUTION FAILED: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )

        return 2


if __name__ == "__main__":
    raise SystemExit(main())
