"""Deterministic, read-only discovery of candidate files for validation."""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Set


DEFAULT_SUPPORTED_EXTENSIONS = {
    ".csv", ".xls", ".xlsx", ".avro", ".py", ".sas", ".sql", ".sh", ".txt"
}


class IngestionError(ValueError):
    """Raised when an ingestion request is invalid."""


def normalize_extensions(extensions: Optional[Iterable[str]] = None) -> Set[str]:
    values = DEFAULT_SUPPORTED_EXTENSIONS if extensions is None else extensions
    normalized = set()
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise IngestionError("Every supported extension must be a non-empty string.")
        extension = value.strip().lower()
        normalized.add(extension if extension.startswith(".") else f".{extension}")
    return normalized


def discover_files(input_path, extensions: Optional[Iterable[str]] = None,
                   recursive: bool = True, max_files: Optional[int] = None) -> List[Path]:
    """Discover regular supported files; never follows symlinks or modifies inputs."""
    root = Path(input_path).expanduser()
    if not root.exists():
        raise IngestionError("Input path does not exist.")
    if root.is_symlink():
        raise IngestionError("Symbolic-link input paths are not permitted.")
    allowed = normalize_extensions(extensions)
    if max_files is not None and (not isinstance(max_files, int) or isinstance(max_files, bool) or max_files < 1):
        raise IngestionError("max_files must be a positive integer when provided.")

    if root.is_file():
        candidates = [root] if root.suffix.lower() in allowed else []
    elif root.is_dir():
        iterator = root.rglob("*") if recursive else root.iterdir()
        candidates = [p for p in iterator if not p.is_symlink() and p.is_file()
                      and not any(part.startswith(".") for part in p.relative_to(root).parts)
                      and p.suffix.lower() in allowed]
    else:
        raise IngestionError("Input path must be a regular file or directory.")

    candidates = sorted(candidates, key=lambda item: item.as_posix().casefold())
    if max_files is not None:
        candidates = candidates[:max_files]
    return candidates
