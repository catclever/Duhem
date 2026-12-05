"""
Layout-agnostic cohort & instance directory loader for Layer 1 Forensics.

Supports:
  1. Standard batch layout: `<cohort>/instances/<iid>/summary.json` (plus optional `batch_summary.json`).
  2. Legacy flat cohort layout: `<cohort>/<iid>/summary.json` or `<cohort>/<iid>/canary_summary.json`.
  3. Single-task canary layout: `<canary_dir>/canary_summary.json` or `<canary_dir>/summary.json`.
  4. Artifact-only fallback: instance folders missing `summary.json` that contain
     `model.patch`, `enginedge_stdout.log`, `enginedge_stderr.log`, or `eval_output.log`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from duhem.forensics.schemas import InstanceTrace
from duhem.forensics.trace_parser import parse_instance_dir

INSTANCE_ARTIFACT_FILES: frozenset[str] = frozenset(
    {
        "summary.json",
        "canary_summary.json",
        "model.patch",
        "enginedge_stdout.log",
        "enginedge_stderr.log",
        "eval_output.log",
    }
)

NON_INSTANCE_SUMMARY_FILES: frozenset[str] = frozenset(
    {
        "batch_summary.json",
        "forensics_summary.json",
        "comparison_summary.json",
    }
)

IGNORED_DIR_NAMES: frozenset[str] = frozenset(
    {
        "__pycache__",
        ".git",
        ".venv",
    }
)


def _has_instance_artifacts(directory: Path) -> bool:
    if not directory.is_dir():
        return False
    for filename in INSTANCE_ARTIFACT_FILES:
        if (directory / filename).is_file():
            return True
    return False


def _load_batch_metadata(cohort_dir: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Load optional `batch_summary.json` top-level metadata and per-instance rows."""
    batch_summary_path = cohort_dir / "batch_summary.json"
    if not batch_summary_path.is_file():
        return {}, {}
    try:
        payload = json.loads(batch_summary_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return {}, {}
    if not isinstance(payload, dict):
        return {}, {}

    cohort_meta = {
        "batch_name": payload.get("batch_name"),
        "profile": payload.get("profile") or "",
        "model": payload.get("model") or "",
    }
    by_id: dict[str, dict[str, Any]] = {}
    raw_instances = payload.get("instances")
    if isinstance(raw_instances, list):
        for row in raw_instances:
            if isinstance(row, dict) and row.get("instance_id"):
                merged = dict(row)
                if cohort_meta["profile"] and not merged.get("profile"):
                    merged["profile"] = cohort_meta["profile"]
                if cohort_meta["model"] and not merged.get("model"):
                    merged["model"] = cohort_meta["model"]
                by_id[str(row["instance_id"])] = merged
    return cohort_meta, by_id


def discover_instance_dirs(cohort_dir: Path) -> list[Path]:
    """
    Discover instance artifact directories under `cohort_dir` deterministically.

    Excludes non-instance cohort summary files (`batch_summary.json`,
    `forensics_summary.json`) and ignores hidden / cache directories.
    """
    root = Path(cohort_dir).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Cohort or instance directory not found: {cohort_dir}")
    if not root.is_dir():
        raise NotADirectoryError(f"Expected directory path, got file: {cohort_dir}")

    # 1. Standard batch layout: <cohort>/instances/<iid>/...
    instances_subdir = root / "instances"
    if instances_subdir.is_dir():
        discovered = [
            child
            for child in instances_subdir.iterdir()
            if child.is_dir()
            and not child.name.startswith(".")
            and child.name not in IGNORED_DIR_NAMES
            and _has_instance_artifacts(child)
        ]
        return sorted(discovered, key=lambda p: p.name)

    # 2. Single canary directory: <canary_dir>/canary_summary.json or <canary_dir>/summary.json
    if (root / "canary_summary.json").is_file() or (root / "summary.json").is_file():
        return [root]

    # 3. Legacy flat cohort directory: <cohort>/<iid>/...
    child_dirs = [
        child
        for child in root.iterdir()
        if child.is_dir()
        and not child.name.startswith(".")
        and child.name not in IGNORED_DIR_NAMES
        and _has_instance_artifacts(child)
    ]
    if child_dirs:
        return sorted(child_dirs, key=lambda p: p.name)

    # 4. Single artifact-only canary folder without summary.json
    if _has_instance_artifacts(root):
        return [root]

    return []


def load_instance_trace(
    instance_dir: Path,
    *,
    fallback_meta: dict[str, Any] | None = None,
) -> InstanceTrace:
    """Load and parse a single instance directory into an `InstanceTrace`."""
    return parse_instance_dir(Path(instance_dir), fallback_meta=fallback_meta)


def load_cohort_traces(cohort_dir: Path) -> list[InstanceTrace]:
    """
    Discover and parse all instances in `cohort_dir`, sorted by `instance_id`.
    """
    root = Path(cohort_dir).expanduser().resolve()
    cohort_meta, per_instance_meta = _load_batch_metadata(root)
    inst_dirs = discover_instance_dirs(root)

    traces: list[InstanceTrace] = []
    for inst_dir in inst_dirs:
        iid_guess = inst_dir.name
        fallback = dict(cohort_meta)
        if iid_guess in per_instance_meta:
            fallback.update(per_instance_meta[iid_guess])
        trace = parse_instance_dir(inst_dir, fallback_meta=fallback)
        traces.append(trace)

    traces.sort(key=lambda t: t.instance_id)
    return traces
