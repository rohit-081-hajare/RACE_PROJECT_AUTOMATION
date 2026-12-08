"""Batch validation with deterministic ordering, duplicate detection and isolation."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict, Optional

from .file_ingestion import discover_files


class BatchProcessor:
    def __init__(self, orchestrator, chunk_size: int = 1024 * 1024):
        if orchestrator is None or not callable(getattr(orchestrator, "validate_file", None)):
            raise ValueError("orchestrator must expose a callable validate_file method.")
        if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size < 4096:
            raise ValueError("chunk_size must be an integer of at least 4096 bytes.")
        self.orchestrator = orchestrator
        self.chunk_size = chunk_size

    def _sha256(self, path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(self.chunk_size), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def process(self, input_path, extensions=None, recursive=True,
                max_files: Optional[int] = None, dataset_id: Optional[str] = None) -> Dict:
        files = discover_files(input_path, extensions, recursive, max_files)
        results = []
        seen = {}
        for path in files:
            try:
                digest = self._sha256(path)
                if digest in seen:
                    results.append({
                        "file_name": path.name,
                        "file_path": str(path),
                        "status": "SKIPPED_DUPLICATE",
                        "overall_action": "REVIEW",
                        "duplicate_of": seen[digest],
                        "sha256": digest,
                    })
                    continue
                seen[digest] = str(path)
                result = self.orchestrator.validate_file(path, dataset_id=dataset_id)
                # Keep batch metadata separate from the orchestrator's sanitized result.
                result = dict(result)
                result["batch"] = {"sha256": digest}
                results.append(result)
            except Exception as exc:
                # A single unreadable file must not abort the remaining batch.
                results.append({
                    "file_name": path.name,
                    "file_path": str(path),
                    "status": "ERROR",
                    "overall_action": "BLOCK",
                    "error_type": type(exc).__name__,
                    "message": "File could not be processed; batch continued.",
                })

        counts = {key: 0 for key in ("ALLOW", "REVIEW", "QUARANTINE", "BLOCK", "REJECT", "ERROR", "SKIPPED_DUPLICATE")}
        for item in results:
            item_status = item.get("status")
            if item_status == "ERROR":
                counts["ERROR"] += 1
            elif item_status == "SKIPPED_DUPLICATE":
                counts["SKIPPED_DUPLICATE"] += 1
            else:
                action = item.get("overall_action", "ERROR")
                counts[action if action in counts else "ERROR"] += 1
        return {
            "status": "COMPLETED",
            "input_path": str(Path(input_path).expanduser()),
            "files_discovered": len(files),
            "files_processed": sum(1 for item in results if item.get("status") != "SKIPPED_DUPLICATE"),
            "summary": counts,
            "results": results,
        }


def main(argv=None):
    import argparse
    import json
    import sys

    from ..validation_orchestrator import ValidationOrchestrator

    parser = argparse.ArgumentParser(description="Run RACE validation on a file or directory.")
    parser.add_argument("input_path")
    parser.add_argument("--non-recursive", action="store_true")
    parser.add_argument("--max-files", type=int)
    args = parser.parse_args(argv)
    try:
        orchestrator = ValidationOrchestrator()
        configured = orchestrator.structural_config.get("structural_validation", {}).get("file_detection", {}).get("supported_formats", [])
        extensions = configured or None
        report = BatchProcessor(orchestrator).process(
            args.input_path, extensions=extensions,
            recursive=not args.non_recursive, max_files=args.max_files,
        )
        print(json.dumps(report, indent=2, default=str))
        return 1 if report["summary"].get("REJECT", 0) or report["summary"].get("BLOCK", 0) else 0
    except Exception as exc:
        print(f"Batch validation failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
