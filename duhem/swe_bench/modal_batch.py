#!/usr/bin/env python3
"""
Duhem Multi-Repository SWE-bench Modal Batch Runner.

Features:
  - Supports all 12 SWE-bench_Verified Python repositories via `eval_specs`.
  - Loads `.parquet` (lazy `pyarrow`) as well as offline `.json` / `.jsonl` fixtures.
  - Deterministic `--stratified` + `--seed` round-robin sampling across repositories.
  - Hard-clamped `--concurrency` (default 2, clamped 1..3) with staggered dispatch,
    checkpoint `--resume` / `--retry-errors`, and zero-LLM `--re-eval`.
  - Modal Billing Circuit Breaker (`--max-budget-usd`, zero-billed-cost enforcement).
  - Incremental `predictions.jsonl`, `batch_summary.json`, and `REPORT.md` generation.

Usage (PVE only):
  /root/Projects/Duhem/.venv/bin/python -m duhem.swe_bench.modal_batch \
    --batch-name swe_verified_12repos_probe_s42 --stratified --seed 42 --limit 12
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import inspect
import json
import os
import random
import re
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

try:
    from duhem.probes import get_probe_category_map, get_probe_instance_ids
    from duhem.swe_bench import eval_specs
    from duhem.swe_bench.modal_canary import (
        DEFAULT_ENGINEDGE_BIN,
        DEFAULT_MODAL_BIN,
        DEFAULT_PARQUET_PATH,
        DEFAULT_WS_URL,
        PARQUET_URL,
        audit_logs,
        candidate_images_for,
        evaluate_patch,
        execute_instance,
        normalize_instance_row,
        run_billing_summary,
    )
except ImportError:
    import eval_specs  # type: ignore[no-redef]
    from modal_canary import (  # type: ignore[no-redef]
        DEFAULT_ENGINEDGE_BIN,
        DEFAULT_MODAL_BIN,
        DEFAULT_PARQUET_PATH,
        DEFAULT_WS_URL,
        PARQUET_URL,
        audit_logs,
        candidate_images_for,
        evaluate_patch,
        execute_instance,
        normalize_instance_row,
        run_billing_summary,
    )

DEFAULT_RUNS_DIR = Path(_REPO_ROOT) / "runs"


def default_runs_dir() -> Path:
    """Return the default repository-root `runs/` directory (`<repo_root>/runs`)."""
    return Path(__file__).resolve().parents[2] / "runs"


def default_batch_dir(batch_name: str) -> Path:
    """Return the default batch output directory (`<repo_root>/runs/batches/<batch_name>`)."""
    return default_runs_dir() / "batches" / batch_name

MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 3
DEFAULT_CONCURRENCY = 2
DEFAULT_DISPATCH_STAGGER_SEC = 1.5

_CURRENCY_NUMBER_PATTERN = r"([+-]?\s*\$?\s*[+-]?\d[\d,]*(?:\.\d+)?)"
_METERED_COST_RE = re.compile(
    rf"Metered\s+Cost\s*[:│|]?\s*{_CURRENCY_NUMBER_PATTERN}", re.IGNORECASE
)
_CREDITS_RE = re.compile(rf"Credits\s*[:│|]?\s*{_CURRENCY_NUMBER_PATTERN}", re.IGNORECASE)
_BILLED_COST_RE = re.compile(
    rf"Billed\s+Cost\s*[:│|]?\s*{_CURRENCY_NUMBER_PATTERN}", re.IGNORECASE
)


def _import_modal() -> Any:
    import modal  # type: ignore[import-not-found]

    return modal


def _executor_accepts_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    """Return True if `fn` accepts `kwarg_name` explicitly or via `**kwargs`."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == kwarg_name:
            return True
    return False


def clamp_concurrency(val: int) -> int:
    """Hard-clamp batch concurrency to `1..3` with stderr warning if adjusted."""
    if val < MIN_CONCURRENCY:
        print(
            f"[WARN] Requested concurrency={val} is below {MIN_CONCURRENCY}; "
            f"clamping to {MIN_CONCURRENCY}.",
            file=sys.stderr,
        )
        return MIN_CONCURRENCY
    if val > MAX_CONCURRENCY:
        print(
            f"[WARN] Requested concurrency={val} exceeds safety cap {MAX_CONCURRENCY}; "
            f"clamping to {MAX_CONCURRENCY}.",
            file=sys.stderr,
        )
        return MAX_CONCURRENCY
    return val


def _parse_currency_token(raw_token: str) -> float:
    negative = "-" in raw_token
    cleaned = re.sub(r"[^0-9.]", "", raw_token)
    val = float(cleaned)
    result = -val if negative else val
    return 0.0 if result == 0.0 else result


def parse_billing_summary(text: str) -> dict[str, Any]:
    """
    Parse `modal billing summary` CLI output into structured numeric fields:
      `{"metered_cost": float, "credits": float | None, "billed_cost": float}`.
    """
    clean = eval_specs.strip_ansi(text or "")
    billed_match = _BILLED_COST_RE.search(clean)
    if not billed_match:
        raise ValueError(f"Unable to parse 'Billed Cost' from billing summary:\n{clean}")

    metered_match = _METERED_COST_RE.search(clean)
    credits_match = _CREDITS_RE.search(clean)

    metered_cost = _parse_currency_token(metered_match.group(1)) if metered_match else 0.0
    credits = _parse_currency_token(credits_match.group(1)) if credits_match else None
    billed_cost = _parse_currency_token(billed_match.group(1))

    return {
        "metered_cost": metered_cost,
        "credits": credits,
        "billed_cost": billed_cost,
    }


class BillingCircuitBreaker:
    """
    Thread-safe Modal billing guardrail that trips immediately when:
      1. `billed_cost > 0.0` (zero out-of-pocket bill violation), OR
      2. `(current_metered - initial_metered) >= max_budget_usd`.
    """

    def __init__(
        self,
        *,
        max_budget_usd: float = 5.0,
        billing_fetcher: Callable[[], str],
    ) -> None:
        self.max_budget_usd = float(max_budget_usd)
        self._billing_fetcher = billing_fetcher
        self._lock = threading.Lock()
        self.tripped: bool = False
        self.reason: str | None = None
        self.initial_billing: dict[str, Any] | None = None
        self.latest_billing: dict[str, Any] | None = None
        self.metered_delta_usd: float = 0.0

    def check(self, phase: str = "check") -> dict[str, Any]:
        with self._lock:
            try:
                raw_text = self._billing_fetcher()
                parsed = parse_billing_summary(raw_text)
            except Exception as exc:
                self.tripped = True
                if self.reason is None:
                    self.reason = f"[{phase}] Billing check error: {exc}"
                return self.to_dict()

            if self.initial_billing is None:
                self.initial_billing = parsed
            self.latest_billing = parsed
            self.metered_delta_usd = round(
                parsed["metered_cost"] - self.initial_billing["metered_cost"], 6
            )

            if parsed["billed_cost"] > 0.0:
                self.tripped = True
                if self.reason is None:
                    self.reason = (
                        f"[{phase}] Guardrail tripped: Billed Cost is "
                        f"${parsed['billed_cost']:.2f} (> $0.00)"
                    )
            elif self.metered_delta_usd >= self.max_budget_usd:
                self.tripped = True
                if self.reason is None:
                    self.reason = (
                        f"[{phase}] Guardrail tripped: Metered spend delta "
                        f"${self.metered_delta_usd:.2f} >= max budget ${self.max_budget_usd:.2f}"
                    )

            return self.to_dict()

    def to_dict(self) -> dict[str, Any]:
        return {
            "tripped": self.tripped,
            "reason": self.reason,
            "max_budget_usd": self.max_budget_usd,
            "initial_billing": self.initial_billing,
            "latest_billing": self.latest_billing,
            "metered_delta_usd": self.metered_delta_usd,
        }


def load_swebench_dataset(parquet_path: Path) -> list[dict[str, Any]]:
    """
    Load SWE-bench dataset rows from `.parquet` (lazy `pyarrow.parquet`) or local
    `.json` / `.jsonl` fixtures (stdlib `json`).
    """
    suffix = parquet_path.suffix.lower()
    if suffix in (".json", ".jsonl"):
        if not parquet_path.is_file():
            raise FileNotFoundError(f"Dataset fixture not found: {parquet_path}")
        content = parquet_path.read_text(encoding="utf-8")
        if suffix == ".jsonl":
            raw_rows = [json.loads(line) for line in content.splitlines() if line.strip()]
        else:
            parsed = json.loads(content)
            if isinstance(parsed, dict) and "rows" in parsed:
                raw_rows = parsed["rows"]
            elif isinstance(parsed, list):
                raw_rows = parsed
            else:
                raw_rows = [parsed]
        return [normalize_instance_row(r) for r in raw_rows]

    import pyarrow.parquet as pq  # type: ignore[import-not-found]

    if not parquet_path.is_file():
        print(f"[Dataset] Downloading SWE-bench_Verified parquet to {parquet_path}...")
        parquet_path.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(PARQUET_URL, str(parquet_path))

    table = pq.read_table(str(parquet_path))
    return [normalize_instance_row(r) for r in table.to_pylist()]


def parse_instance_spec(instances_arg: str | list[str] | None) -> list[str]:
    if not instances_arg:
        return []
    if isinstance(instances_arg, list):
        raw_tokens = instances_arg
    elif instances_arg.startswith("@"):
        file_path = Path(instances_arg[1:])
        raw_tokens = []
        for line in file_path.read_text(encoding="utf-8").splitlines():
            clean_line = line.split("#", 1)[0].strip()
            if clean_line:
                raw_tokens.extend(re.split(r"[,\s]+", clean_line))
    else:
        raw_tokens = instances_arg.split(",")

    deduped: list[str] = []
    for tok in raw_tokens:
        item = tok.strip()
        if item and item not in deduped:
            deduped.append(item)
    return deduped


def parse_repo_spec(repo_arg: str | list[str] | None) -> list[str]:
    if not repo_arg:
        return []
    raw_items = repo_arg if isinstance(repo_arg, list) else repo_arg.split(",")
    deduped: list[str] = []
    for tok in raw_items:
        item = tok.strip()
        if item and item not in deduped:
            deduped.append(item)
    return deduped


_DEFAULT_LIMIT_SENTINEL: Any = object()


def select_instances(
    dataset: list[dict[str, Any]],
    *,
    instances: str | list[str] | None = None,
    repos: str | list[str] | None = None,
    probe_suite: str | None = None,
    probe_category: str | list[str] | None = None,
    stratified: bool = False,
    seed: int = 42,
    limit: int | None = _DEFAULT_LIMIT_SENTINEL,
) -> list[dict[str, Any]]:
    """
    Filter and deterministically sample SWE-bench instances.

    When `probe_suite` is given, filters to the suite's ordered instance IDs
    (optionally filtered by `probe_category` and/or intersected with `instances`),
    and defaults `limit` to `None` (selecting all suite instances) unless explicitly set.
    When `stratified=True`, each distinct repo's sorted instances are shuffled using
    `random.Random(seed)` and selected round-robin across sorted repo names up to `limit`.
    """
    instance_ids = parse_instance_spec(instances)
    repo_filters = set(parse_repo_spec(repos))

    candidates = [normalize_instance_row(r) for r in dataset]

    if probe_suite:
        probe_ids = get_probe_instance_ids(probe_suite, categories=probe_category)
        by_id = {str(r["instance_id"]): r for r in candidates}
        if instance_ids:
            explicit_set = set(instance_ids)
            target_ids = [iid for iid in probe_ids if iid in explicit_set]
        else:
            target_ids = probe_ids
        candidates = [by_id[iid] for iid in target_ids if iid in by_id]
    elif probe_category:
        raise ValueError("--probe-category requires --probe-suite to be specified")
    elif instance_ids:
        by_id = {str(r["instance_id"]): r for r in candidates}
        candidates = [by_id[iid] for iid in instance_ids if iid in by_id]

    if repo_filters:
        candidates = [r for r in candidates if eval_specs.infer_repo(r) in repo_filters]

    resolved_limit: int | None
    if limit is _DEFAULT_LIMIT_SENTINEL:
        resolved_limit = None if probe_suite else 10
    else:
        resolved_limit = limit

    effective_limit = (
        resolved_limit if (resolved_limit is not None and resolved_limit > 0) else len(candidates)
    )
    if effective_limit == 0 or not candidates:
        return []

    if not stratified:
        return candidates[:effective_limit]

    rng = random.Random(seed)
    by_repo: dict[str, list[dict[str, Any]]] = {}
    for row in candidates:
        repo_slug = eval_specs.infer_repo(row)
        by_repo.setdefault(repo_slug, []).append(row)

    repo_buckets: list[list[dict[str, Any]]] = []
    for repo_slug in sorted(by_repo.keys()):
        bucket = sorted(by_repo[repo_slug], key=lambda item: str(item["instance_id"]))
        rng.shuffle(bucket)
        repo_buckets.append(bucket)

    selected: list[dict[str, Any]] = []
    round_idx = 0
    while len(selected) < effective_limit:
        added_in_round = False
        for bucket in repo_buckets:
            if round_idx < len(bucket):
                selected.append(bucket[round_idx])
                added_in_round = True
                if len(selected) >= effective_limit:
                    break
        if not added_in_round:
            break
        round_idx += 1

    return selected


def _load_cached_summary(summary_path: Path) -> dict[str, Any] | None:
    if not summary_path.is_file():
        return None
    try:
        cached = json.loads(summary_path.read_text(encoding="utf-8"))
        return cached if isinstance(cached, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def should_skip_instance(
    summary_path: Path,
    *,
    resume: bool = True,
    retry_errors: bool = False,
) -> tuple[bool, dict[str, Any] | None]:
    """
    Determine whether an instance checkpoint at `summary_path` should be skipped on resume.

    Returns `(skip, cached_summary)`.
    """
    if not resume:
        return False, None
    cached = _load_cached_summary(summary_path)
    if cached is None:
        return False, None

    is_resolved = bool(cached.get("resolved") or (cached.get("eval_summary") or {}).get("resolved"))
    has_error = bool(cached.get("error")) or (cached.get("solver_rc", -1) != 0 and not is_resolved)
    if retry_errors and has_error:
        return False, cached
    return True, cached


def _resolve_resume_status_label(
    summary_path: Path,
    *,
    resume: bool,
    retry_errors: bool,
) -> str:
    if not resume or not summary_path.is_file():
        return "RUN"
    skip, cached = should_skip_instance(
        summary_path, resume=resume, retry_errors=retry_errors
    )
    if skip:
        return "SKIP (cached)"
    if cached is not None:
        return "RETRY (error)"
    return "RUN"


def render_dry_run_table(
    selected: list[dict[str, Any]],
    *,
    batch_dir: Path,
    resume: bool = True,
    retry_errors: bool = False,
    probe_suite: str | None = None,
    probe_category: str | list[str] | None = None,
) -> str:
    """Format a preview table of selected instances for `--dry-run` without touching Modal."""
    probe_cat_map: dict[str, str] = {}
    if probe_suite:
        try:
            probe_cat_map = get_probe_category_map(probe_suite)
        except (FileNotFoundError, ValueError):
            probe_cat_map = {}

    if probe_suite:
        headers: tuple[str, ...] = (
            "instance_id",
            "repo",
            "probe_category",
            "primary_image",
            "eval_cmd",
            "resume_status",
        )
    else:
        headers = ("instance_id", "repo", "primary_image", "eval_cmd", "resume_status")
    rows: list[tuple[str, ...]] = []

    for inst in selected:
        iid = str(inst["instance_id"])
        repo = eval_specs.infer_repo(inst)
        primary_image = candidate_images_for(iid)[0]
        eval_cmd = eval_specs.build_eval_command(
            repo,
            str(inst.get("test_patch") or ""),
            fail_to_pass=inst.get("FAIL_TO_PASS"),
            pass_to_pass=inst.get("PASS_TO_PASS"),
            version=inst.get("version"),
        )
        summary_path = batch_dir / "instances" / iid / "summary.json"
        status_label = _resolve_resume_status_label(
            summary_path, resume=resume, retry_errors=retry_errors
        )
        if probe_suite:
            rows.append(
                (iid, repo, probe_cat_map.get(iid, "-"), primary_image, eval_cmd, status_label)
            )
        else:
            rows.append((iid, repo, primary_image, eval_cmd, status_label))

    widths = [len(h) for h in headers]
    for r in rows:
        for idx, cell in enumerate(r):
            widths[idx] = max(widths[idx], len(cell))

    def fmt_row(cols: tuple[str, ...]) -> str:
        return " | ".join(col.ljust(widths[i]) for i, col in enumerate(cols))

    sep = "-+-".join("-" * w for w in widths)
    suite_suffix = ""
    if probe_suite:
        suite_suffix = f", probe_suite={probe_suite}"
        if probe_category:
            suite_suffix += f", probe_category={probe_category}"
    lines = [
        f"Dry-Run Batch Preview ({len(rows)} instances{suite_suffix}) -> {batch_dir}",
        fmt_row(headers),
        sep,
    ]
    for r in rows:
        lines.append(fmt_row(r))
    return "\n".join(lines)


def _build_batch_summary_dict(
    *,
    batch_name: str,
    profile: str,
    model: str,
    selected_instances: list[dict[str, Any]],
    completed_by_id: dict[str, dict[str, Any]],
    resumed_ids: set[str],
    elapsed_sec: float,
    billing_state: dict[str, Any],
    probe_suite: str | None = None,
    probe_category: str | list[str] | None = None,
) -> dict[str, Any]:
    ordered_completed: list[dict[str, Any]] = []
    for inst in selected_instances:
        iid = str(inst["instance_id"])
        if iid in completed_by_id:
            ordered_completed.append(completed_by_id[iid])

    completed_count = len(ordered_completed)
    resumed_count = sum(1 for s in ordered_completed if s.get("instance_id") in resumed_ids)
    executed_count = completed_count - resumed_count
    resolved_count = sum(
        1
        for s in ordered_completed
        if bool(s.get("resolved") or (s.get("eval_summary") or {}).get("resolved"))
    )
    evaluated_count = sum(
        1 for s in ordered_completed if bool((s.get("eval_summary") or {}).get("evaluated"))
    )
    error_count = sum(
        1
        for s in ordered_completed
        if bool(s.get("error"))
        or (
            s.get("solver_rc", 0) != 0
            and not bool(s.get("resolved") or (s.get("eval_summary") or {}).get("resolved"))
        )
    )

    per_repo: dict[str, dict[str, Any]] = {}
    phase_counts = {"locate": 0, "reproduce": 0, "patch_and_verify": 0, "full_3_phase_count": 0}
    cloud_osint_violations = 0

    for summary in ordered_completed:
        repo = str(summary.get("repo") or eval_specs.infer_repo(summary))
        bucket = per_repo.setdefault(
            repo, {"total": 0, "evaluated": 0, "resolved": 0, "errors": 0, "pass_at_1": 0.0}
        )
        bucket["total"] += 1
        eval_sum = summary.get("eval_summary") or {}
        is_eval = bool(eval_sum.get("evaluated"))
        is_res = bool(summary.get("resolved") or eval_sum.get("resolved"))
        is_err = bool(summary.get("error")) or (summary.get("solver_rc", 0) != 0 and not is_res)
        if is_eval:
            bucket["evaluated"] += 1
        if is_res:
            bucket["resolved"] += 1
        if is_err:
            bucket["errors"] += 1

        audit = summary.get("audit") or audit_logs("", "")
        phases = set(audit.get("phases_seen") or [])
        for p_name in ("locate", "reproduce", "patch_and_verify"):
            if p_name in phases:
                phase_counts[p_name] += 1
        if {"locate", "reproduce", "patch_and_verify"}.issubset(phases):
            phase_counts["full_3_phase_count"] += 1
        cloud_osint_violations += int(audit.get("cloud_osint_count") or 0)

    for repo, bucket in per_repo.items():
        bucket["pass_at_1"] = (
            round(bucket["resolved"] / bucket["total"], 4) if bucket["total"] else 0.0
        )

    pass_at_1 = round(resolved_count / completed_count, 4) if completed_count else 0.0
    selected_total = len(selected_instances)
    pass_at_1_selected = round(resolved_count / selected_total, 4) if selected_total else 0.0

    instance_rows = []
    for summary in ordered_completed:
        iid = str(summary["instance_id"])
        eval_sum = summary.get("eval_summary") or {}
        audit = summary.get("audit") or {}
        instance_rows.append(
            {
                "instance_id": iid,
                "repo": summary.get("repo") or eval_specs.infer_repo(iid),
                "resumed": iid in resumed_ids,
                "solver_rc": summary.get("solver_rc"),
                "patch_bytes": summary.get("patch_bytes", 0),
                "evaluated": bool(eval_sum.get("evaluated")),
                "resolved": bool(summary.get("resolved") or eval_sum.get("resolved")),
                "phases_seen": audit.get("phases_seen", []),
                "cloud_osint_count": audit.get("cloud_osint_count", 0),
                "solver_elapsed_sec": summary.get("solver_elapsed_sec", 0.0),
                "error": summary.get("error"),
            }
        )

    summary_payload: dict[str, Any] = {
        "batch_name": batch_name,
        "profile": profile,
        "model": model,
        "selected_count": selected_total,
        "completed_count": completed_count,
        "resumed_count": resumed_count,
        "executed_count": executed_count,
        "halted_count": max(0, selected_total - completed_count),
        "evaluated_count": evaluated_count,
        "resolved_count": resolved_count,
        "error_count": error_count,
        "pass_at_1": pass_at_1,
        "pass_at_1_selected": pass_at_1_selected,
        "per_repo": dict(sorted(per_repo.items())),
        "phase_stats": phase_counts,
        "cloud_osint_violations": cloud_osint_violations,
        "elapsed_sec": round(elapsed_sec, 2),
        "billing": billing_state,
        "instances": instance_rows,
    }
    if probe_suite:
        summary_payload["probe_suite"] = probe_suite
    if probe_category:
        summary_payload["probe_category"] = probe_category
    return summary_payload


def render_markdown_report(batch_summary: dict[str, Any]) -> str:
    """Render clean GitHub-flavored Markdown report (`REPORT.md`) from `batch_summary`."""
    billing = batch_summary.get("billing") or {}
    init_bill = billing.get("initial_billing") or {}
    last_bill = billing.get("latest_billing") or {}
    breaker_status = "TRIPPED" if billing.get("tripped") else "OK"
    breaker_reason = billing.get("reason") or "None"

    def fmt_usd(val: Any) -> str:
        return f"${float(val):.2f}" if isinstance(val, (int, float)) else "N/A"

    lines = [
        f"# SWE-bench Batch Report: `{batch_summary['batch_name']}`",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Profile / Model | `{batch_summary['profile']}` / `{batch_summary['model']}` |",
    ]
    if batch_summary.get("probe_suite"):
        suite_str = f"`{batch_summary['probe_suite']}`"
        if batch_summary.get("probe_category"):
            suite_str += f" (`{batch_summary['probe_category']}`)"
        lines.append(f"| Probe Suite | {suite_str} |")
    lines.extend(
        [
            f"| Selected / Completed | {batch_summary['selected_count']} / {batch_summary['completed_count']} (resumed: {batch_summary['resumed_count']}, halted: {batch_summary['halted_count']}) |",
            f"| Evaluated | {batch_summary['evaluated_count']} |",
            f"| Resolved | **{batch_summary['resolved_count']}** |",
            f"| Pass@1 (Completed) | **{batch_summary['pass_at_1'] * 100:.1f}%** ({batch_summary['resolved_count']}/{batch_summary['completed_count']}) |",
            f"| Errors | {batch_summary['error_count']} |",
            f"| Cloud OSINT Violations | {batch_summary['cloud_osint_violations']} |",
            f"| Batch Elapsed (s) | {batch_summary['elapsed_sec']:.2f}s |",
            "",
        "## Billing Guardrail Status",
        "",
        "| Guardrail Field | Value |",
        "| :--- | :--- |",
        f"| Circuit Breaker | **{breaker_status}** |",
        f"| Trip Reason | {breaker_reason} |",
        f"| Max Budget (USD) | {fmt_usd(billing.get('max_budget_usd'))} |",
        f"| Initial Metered Cost | {fmt_usd(init_bill.get('metered_cost'))} |",
        f"| Latest Metered Cost | {fmt_usd(last_bill.get('metered_cost'))} |",
        f"| Metered Delta (USD) | {fmt_usd(billing.get('metered_delta_usd'))} |",
        f"| Latest Billed Cost | {fmt_usd(last_bill.get('billed_cost'))} |",
        "",
        "## Per-Repository Pass@1",
        "",
        "| Repository | Completed | Evaluated | Resolved | Errors | Pass@1 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    per_repo = batch_summary.get("per_repo") or {}
    if per_repo:
        for repo, stats in per_repo.items():
            lines.append(
                f"| `{repo}` | {stats['total']} | {stats['evaluated']} | "
                f"{stats['resolved']} | {stats['errors']} | {stats['pass_at_1'] * 100:.1f}% |"
            )
    else:
        lines.append("| _None_ | 0 | 0 | 0 | 0 | 0.0% |")

    lines.extend(
        [
            "",
            "## Per-Instance Results",
            "",
            "| Instance ID | Repository | Source | Resolved | Patch Bytes | Phases | Elapsed (s) | Error |",
            "| :--- | :--- | :--- | :---: | ---: | :--- | ---: | :--- |",
        ]
    )

    instances = batch_summary.get("instances") or []
    if instances:
        for row in instances:
            src = "resumed" if row.get("resumed") else "executed"
            res_mark = "YES" if row.get("resolved") else "NO"
            phases_str = " -> ".join(row.get("phases_seen") or []) or "-"
            err_str = str(row.get("error") or "-").replace("|", "\\|").replace("\n", " ")[:80]
            lines.append(
                f"| `{row['instance_id']}` | `{row['repo']}` | {src} | {res_mark} | "
                f"{row.get('patch_bytes', 0)} | {phases_str} | "
                f"{float(row.get('solver_elapsed_sec') or 0.0):.2f} | {err_str} |"
            )
    else:
        lines.append("| _None_ | - | - | - | 0 | - | 0.00 | - |")

    lines.append("")
    return "\n".join(lines)


def _write_batch_artifacts(
    *,
    batch_dir: Path,
    batch_name: str,
    profile: str,
    model: str,
    selected_instances: list[dict[str, Any]],
    completed_by_id: dict[str, dict[str, Any]],
    resumed_ids: set[str],
    elapsed_sec: float,
    billing_state: dict[str, Any],
    probe_suite: str | None = None,
    probe_category: str | list[str] | None = None,
) -> dict[str, Any]:
    batch_dir.mkdir(parents=True, exist_ok=True)

    pred_lines: list[str] = []
    for inst in selected_instances:
        iid = str(inst["instance_id"])
        if iid not in completed_by_id:
            continue
        summary = completed_by_id[iid]
        model_patch = summary.get("model_patch")
        if model_patch is None:
            patch_file = batch_dir / "instances" / iid / "model.patch"
            model_patch = (
                patch_file.read_text(encoding="utf-8") if patch_file.is_file() else ""
            )
        pred_record = {
            "instance_id": iid,
            "model_name_or_path": summary.get("model_name_or_path")
            or f"dalembert-swe_bench-{model}",
            "model_patch": model_patch,
        }
        pred_lines.append(json.dumps(pred_record, ensure_ascii=False))

    (batch_dir / "predictions.jsonl").write_text(
        ("\n".join(pred_lines) + "\n") if pred_lines else "",
        encoding="utf-8",
    )

    batch_summary = _build_batch_summary_dict(
        batch_name=batch_name,
        profile=profile,
        model=model,
        selected_instances=selected_instances,
        completed_by_id=completed_by_id,
        resumed_ids=resumed_ids,
        elapsed_sec=elapsed_sec,
        billing_state=billing_state,
        probe_suite=probe_suite,
        probe_category=probe_category,
    )
    (batch_dir / "batch_summary.json").write_text(
        json.dumps(batch_summary, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (batch_dir / "REPORT.md").write_text(
        render_markdown_report(batch_summary),
        encoding="utf-8",
    )
    return batch_summary


def _partition_re_eval_instances(
    selected_instances: list[dict[str, Any]],
    *,
    instances_root: Path,
    re_eval_target_ids: set[str],
) -> tuple[dict[str, dict[str, Any]], set[str], list[dict[str, Any]]]:
    """
    Partition `selected_instances` for zero-LLM `--re-eval` mode.

    When `re_eval_target_ids` is specified, only matching IDs are queued for active
    re-evaluation while remaining instances with cached `summary.json` are preserved
    as `resumed` siblings so batch artifacts retain the full batch inventory.
    """
    completed_by_id: dict[str, dict[str, Any]] = {}
    resumed_ids: set[str] = set()
    pending_instances: list[dict[str, Any]] = []

    for inst in selected_instances:
        iid = str(inst["instance_id"])
        inst_dir = instances_root / iid
        summary_path = inst_dir / "summary.json"
        patch_path = inst_dir / "model.patch"
        cached = _load_cached_summary(summary_path)
        has_artifacts = cached is not None or patch_path.is_file()

        if re_eval_target_ids:
            if iid in re_eval_target_ids:
                if has_artifacts:
                    pending_instances.append(inst)
                else:
                    print(
                        f"[Re-Eval] Skipping target {iid}: neither summary.json nor model.patch found in {inst_dir}",
                        file=sys.stderr,
                    )
            elif cached is not None:
                completed_by_id[iid] = cached
                resumed_ids.add(iid)
                print(f"[Re-Eval] Preserving cached sibling instance: {iid}")
        else:
            if has_artifacts:
                pending_instances.append(inst)
            else:
                print(
                    f"[Re-Eval] Skipping {iid}: neither summary.json nor model.patch found in {inst_dir}",
                    file=sys.stderr,
                )

    return completed_by_id, resumed_ids, pending_instances


def run_batch(
    selected_instances: list[dict[str, Any]],
    *,
    batch_dir: Path,
    batch_name: str,
    profile: str = "default",
    model: str = "hy4",
    max_turns: int = 120,
    agent_timeout: int = 720,
    sandbox_timeout: int = 900,
    concurrency: int = DEFAULT_CONCURRENCY,
    resume: bool = True,
    retry_errors: bool = False,
    max_budget_usd: float = 5.0,
    ws_url: str = DEFAULT_WS_URL,
    auth_token: str = "",
    enginedge_bin: str = DEFAULT_ENGINEDGE_BIN,
    modal_bin: str = DEFAULT_MODAL_BIN,
    app: Any = None,
    executor: Callable[..., dict[str, Any]] | None = None,
    eval_executor: Callable[..., dict[str, Any]] | None = None,
    re_eval: bool = False,
    re_eval_instances: str | list[str] | None = None,
    allow_eval_network: bool = False,
    allow_network_repos: str | list[str] | None = None,
    strict_offline_eval: bool = False,
    billing_fetcher: Callable[[], str] | None = None,
    dispatch_stagger_sec: float | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    probe_suite: str | None = None,
    probe_category: str | list[str] | None = None,
) -> dict[str, Any]:
    """
    Run a batch of SWE-bench instances with checkpoint resume, bounded concurrency,
    staggered dispatch, Modal billing circuit breaker, zero-LLM `--re-eval`, and
    incremental artifact generation.
    """
    effective_concurrency = clamp_concurrency(concurrency)
    inst_executor = executor or execute_instance
    inst_eval_executor = eval_executor or evaluate_patch
    bill_fn = billing_fetcher or (lambda: run_billing_summary(modal_bin))
    breaker = BillingCircuitBreaker(max_budget_usd=max_budget_usd, billing_fetcher=bill_fn)

    # Resolve Clean Evaluation Sandbox network whitelist policy:
    #   1. Problem: `psf/requests` suites (e.g. `TestTimeout` blackhole IP tests in
    #      `psf__requests-5414`) hit immediate `ENETUNREACH` under `block_network=True`.
    #      Clean Evaluation executes strictly AFTER Solver exits (zero data-leakage risk).
    #   2. Resolution: Default `allow_network_repos=None` to
    #      `eval_specs.DEFAULT_EVAL_NETWORK_REPOS` (`psf/requests`). Explicit
    #      `--allow-network-repos ""` (or `[]`) clears the default whitelist, and
    #      `--strict-offline-eval` overrides all defaults and allow flags to force
    #      `block_network=True` for every repository.
    #   3. Caveats: All other 11 repositories remain strictly `block_network=True` by default.
    if allow_network_repos is None:
        allow_network_repo_set = {
            eval_specs.infer_repo_from_instance_id(r)
            for r in eval_specs.DEFAULT_EVAL_NETWORK_REPOS
        }
    else:
        allow_network_repo_set = {
            eval_specs.infer_repo_from_instance_id(r)
            for r in parse_repo_spec(allow_network_repos)
        }

    if dispatch_stagger_sec is None:
        is_mocked = (eval_executor is not None) if re_eval else (executor is not None)
        effective_stagger_sec = 0.0 if is_mocked else DEFAULT_DISPATCH_STAGGER_SEC
    else:
        effective_stagger_sec = max(0.0, float(dispatch_stagger_sec))

    t_start = time.time()
    batch_dir.mkdir(parents=True, exist_ok=True)
    instances_root = batch_dir / "instances"
    instances_root.mkdir(parents=True, exist_ok=True)

    if re_eval:
        re_eval_target_ids = set(parse_instance_spec(re_eval_instances))
        completed_by_id, resumed_ids, pending_instances = _partition_re_eval_instances(
            selected_instances,
            instances_root=instances_root,
            re_eval_target_ids=re_eval_target_ids,
        )
    else:
        completed_by_id = {}
        resumed_ids = set()
        pending_instances = []
        for inst in selected_instances:
            iid = str(inst["instance_id"])
            summary_path = instances_root / iid / "summary.json"
            skip, cached = should_skip_instance(
                summary_path, resume=resume, retry_errors=retry_errors
            )
            if skip and cached is not None:
                completed_by_id[iid] = cached
                resumed_ids.add(iid)
                print(f"[Resume] Skipping cached instance: {iid}")
            else:
                pending_instances.append(inst)

    print("=== [Batch] Pre-Batch Modal Billing Check ===")
    breaker.check("pre-batch")

    if breaker.tripped:
        print(f"[CircuitBreaker] HALTED before batch start: {breaker.reason}", file=sys.stderr)
        return _write_batch_artifacts(
            batch_dir=batch_dir,
            batch_name=batch_name,
            profile=profile,
            model=model,
            selected_instances=selected_instances,
            completed_by_id=completed_by_id,
            resumed_ids=resumed_ids,
            elapsed_sec=time.time() - t_start,
            billing_state=breaker.to_dict(),
            probe_suite=probe_suite,
            probe_category=probe_category,
        )

    if pending_instances and app is None:
        if re_eval:
            if eval_executor is None and inst_eval_executor is evaluate_patch:
                modal = _import_modal()
                app = modal.App.lookup("dalembert-swe-bench-batch", create_if_missing=True)
        elif executor is None and inst_executor is execute_instance:
            modal = _import_modal()
            app = modal.App.lookup("dalembert-swe-bench-batch", create_if_missing=True)

    checkpoint_lock = threading.Lock()
    dispatch_gate_lock = threading.Lock()
    pending_iter = iter(pending_instances)
    dispatched_count = 0
    last_dispatch_mono: float | None = None

    # Write initial checkpoint state (reflecting any resumed instances)
    _write_batch_artifacts(
        batch_dir=batch_dir,
        batch_name=batch_name,
        profile=profile,
        model=model,
        selected_instances=selected_instances,
        completed_by_id=completed_by_id,
        resumed_ids=resumed_ids,
        elapsed_sec=time.time() - t_start,
        billing_state=breaker.to_dict(),
        probe_suite=probe_suite,
        probe_category=probe_category,
    )

    def _run_re_eval_instance(inst: dict[str, Any], inst_dir: Path, iid: str, repo: str, inst_eval_block_network: bool) -> dict[str, Any]:
        t_inst = time.time()
        existing = _load_cached_summary(inst_dir / "summary.json") or {}
        patch_path = inst_dir / "model.patch"
        if patch_path.is_file():
            model_patch = patch_path.read_text(encoding="utf-8")
        else:
            model_patch = str(existing.get("model_patch") or "")

        existing_audit = existing.get("audit")
        if isinstance(existing_audit, dict) and "phases_seen" in existing_audit:
            preserved_audit = existing_audit
        else:
            stdout_path = inst_dir / "enginedge_stdout.log"
            stderr_path = inst_dir / "enginedge_stderr.log"
            stdout_text = stdout_path.read_text(encoding="utf-8") if stdout_path.is_file() else ""
            stderr_text = stderr_path.read_text(encoding="utf-8") if stderr_path.is_file() else ""
            preserved_audit = audit_logs(stdout_text, stderr_text)

        preserved_error = existing.get("error")
        try:
            eval_result = inst_eval_executor(
                inst,
                model_patch=model_patch,
                app=app,
                eval_block_network=inst_eval_block_network,
                run_dir=inst_dir,
            )
            error_val = preserved_error
        except Exception as exc:
            print(f"[Error:{iid}] Re-evaluation failed: {exc}", file=sys.stderr)
            eval_result = {
                "image": existing.get("image") or "",
                "eval_cmd": existing.get("eval_cmd")
                or eval_specs.build_eval_command(
                    repo,
                    str(inst.get("test_patch") or ""),
                    fail_to_pass=inst.get("FAIL_TO_PASS"),
                    pass_to_pass=inst.get("PASS_TO_PASS"),
                    version=inst.get("version"),
                ),
                "eval_elapsed_sec": round(time.time() - t_inst, 2),
                "eval_summary": {
                    "evaluated": False,
                    "exit_code": None,
                    "runner_exit_zero": False,
                    "test_directives": [],
                    "fail_to_pass": None,
                    "pass_to_pass": None,
                    "resolved": False,
                    "eval_error": str(exc),
                },
                "resolved": False,
                "eval_block_network": inst_eval_block_network,
            }
            error_val = str(exc)

        merged = dict(existing)
        merged["instance_id"] = iid
        merged["repo"] = existing.get("repo") or repo
        merged.setdefault("profile", profile)
        merged.setdefault("model", model)
        merged.setdefault("model_name_or_path", f"dalembert-swe_bench-{merged['model']}")
        merged.setdefault("max_turns", max_turns)
        merged.setdefault("solver_rc", 0 if model_patch else -1)
        merged.setdefault("solver_elapsed_sec", 0.0)
        merged["audit"] = preserved_audit
        merged["error"] = error_val

        if eval_result.get("image"):
            merged["image"] = eval_result["image"]
        elif "image" not in merged:
            merged["image"] = ""
        merged["eval_cmd"] = eval_result.get("eval_cmd", existing.get("eval_cmd", ""))
        merged["eval_elapsed_sec"] = eval_result.get("eval_elapsed_sec", 0.0)
        merged["eval_summary"] = eval_result.get("eval_summary")
        merged["resolved"] = bool(eval_result.get("resolved", False))
        merged["eval_block_network"] = eval_result.get(
            "eval_block_network", inst_eval_block_network
        )
        merged["model_patch"] = model_patch
        merged["patch_bytes"] = len(model_patch)
        return merged

    def _execute_and_checkpoint(inst: dict[str, Any]) -> None:
        iid = str(inst["instance_id"])
        repo = eval_specs.infer_repo(inst)
        inst_dir = instances_root / iid
        inst_dir.mkdir(parents=True, exist_ok=True)
        if strict_offline_eval:
            inst_eval_block_network = True
        elif allow_eval_network:
            inst_eval_block_network = False
        else:
            inst_eval_block_network = repo not in allow_network_repo_set
        t_inst = time.time()

        if re_eval:
            summary_to_save = _run_re_eval_instance(
                inst, inst_dir, iid, repo, inst_eval_block_network
            )
        else:
            try:
                exec_kwargs: dict[str, Any] = {
                    "app": app,
                    "enginedge_bin": enginedge_bin,
                    "ws_url": ws_url,
                    "auth_token": auth_token,
                    "profile": profile,
                    "model": model,
                    "max_turns": max_turns,
                    "agent_timeout": agent_timeout,
                    "sandbox_timeout": sandbox_timeout,
                    "run_dir": inst_dir,
                }
                if (
                    inst_executor is execute_instance
                    or not inst_eval_block_network
                    or strict_offline_eval
                    or _executor_accepts_kwarg(inst_executor, "eval_block_network")
                ):
                    exec_kwargs["eval_block_network"] = inst_eval_block_network
                result = inst_executor(inst, **exec_kwargs)
            except Exception as exc:
                elapsed_inst = round(time.time() - t_inst, 2)
                print(f"[Error:{iid}] Instance execution failed: {exc}", file=sys.stderr)
                result = {
                    "instance_id": iid,
                    "repo": repo,
                    "image": "",
                    "profile": profile,
                    "model": model,
                    "model_name_or_path": f"dalembert-swe_bench-{model}",
                    "model_patch": "",
                    "max_turns": max_turns,
                    "solver_rc": -1,
                    "solver_elapsed_sec": elapsed_inst,
                    "eval_elapsed_sec": 0.0,
                    "audit": audit_logs("", ""),
                    "patch_bytes": 0,
                    "eval_cmd": eval_specs.build_eval_command(
                        repo,
                        str(inst.get("test_patch") or ""),
                        fail_to_pass=inst.get("FAIL_TO_PASS"),
                        pass_to_pass=inst.get("PASS_TO_PASS"),
                    ),
                    "eval_summary": {
                        "evaluated": False,
                        "exit_code": None,
                        "runner_exit_zero": False,
                        "test_directives": [],
                        "fail_to_pass": None,
                        "pass_to_pass": None,
                        "resolved": False,
                    },
                    "resolved": False,
                    "error": str(exc),
                }

            patch_text = str(result.get("model_patch") or "")
            patch_path = inst_dir / "model.patch"
            if not patch_path.is_file():
                patch_path.write_text(patch_text, encoding="utf-8")
            for log_name in ("enginedge_stdout.log", "enginedge_stderr.log"):
                log_file = inst_dir / log_name
                if not log_file.is_file():
                    log_file.write_text("", encoding="utf-8")

            summary_to_save = dict(result)
            summary_to_save.setdefault("instance_id", iid)
            summary_to_save.setdefault("repo", repo)
            summary_to_save.setdefault("patch_bytes", len(patch_text))

        with checkpoint_lock:
            (inst_dir / "summary.json").write_text(
                json.dumps(summary_to_save, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            completed_by_id[iid] = summary_to_save
            _write_batch_artifacts(
                batch_dir=batch_dir,
                batch_name=batch_name,
                profile=profile,
                model=model,
                selected_instances=selected_instances,
                completed_by_id=completed_by_id,
                resumed_ids=resumed_ids,
                elapsed_sec=time.time() - t_start,
                billing_state=breaker.to_dict(),
                probe_suite=probe_suite,
                probe_category=probe_category,
            )

    def _worker_loop() -> None:
        nonlocal dispatched_count, last_dispatch_mono
        while True:
            with dispatch_gate_lock:
                if breaker.tripped:
                    return
                try:
                    inst = next(pending_iter)
                except StopIteration:
                    return

                iid = str(inst["instance_id"])
                if (
                    dispatched_count > 0
                    and effective_concurrency > 1
                    and effective_stagger_sec > 0.0
                ):
                    if sleep_fn is time.sleep and last_dispatch_mono is not None:
                        wait_rem = effective_stagger_sec - (time.monotonic() - last_dispatch_mono)
                        if wait_rem > 0.0:
                            sleep_fn(wait_rem)
                    else:
                        sleep_fn(effective_stagger_sec)

                if breaker.tripped:
                    return
                breaker.check(f"pre-dispatch:{iid}")
                if breaker.tripped:
                    print(
                        f"[CircuitBreaker] HALTING before dispatch of {iid}: {breaker.reason}",
                        file=sys.stderr,
                    )
                    return

                dispatched_count += 1
                last_dispatch_mono = time.monotonic()

            _execute_and_checkpoint(inst)

    if pending_instances:
        if effective_concurrency == 1:
            _worker_loop()
        else:
            worker_count = min(effective_concurrency, len(pending_instances))
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=worker_count
            ) as pool:
                futures = [pool.submit(_worker_loop) for _ in range(worker_count)]
                for fut in concurrent.futures.as_completed(futures):
                    fut.result()

    print("=== [Batch] Post-Batch Modal Billing Check ===")
    breaker.check("post-batch")

    return _write_batch_artifacts(
        batch_dir=batch_dir,
        batch_name=batch_name,
        profile=profile,
        model=model,
        selected_instances=selected_instances,
        completed_by_id=completed_by_id,
        resumed_ids=resumed_ids,
        elapsed_sec=time.time() - t_start,
        billing_state=breaker.to_dict(),
        probe_suite=probe_suite,
        probe_category=probe_category,
    )


class _TrackLimitAction(argparse.Action):
    """Store `--limit` value while recording whether `--limit` was explicitly supplied."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        setattr(namespace, self.dest, values)
        setattr(namespace, "_limit_explicit", True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Duhem (Dalembert x EnginEdge) Multi-Repository Modal SWE-bench Batch Runner"
    )
    parser.add_argument(
        "--batch-name",
        default=None,
        help="Batch directory name under <repo_root>/runs/batches/<batch_name>",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Explicit output directory override (defaults to <repo_root>/runs/batches/<batch_name>)",
    )
    parser.add_argument(
        "--instances",
        default=None,
        help="Comma-separated instance IDs or @path/to/instances.txt",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Comma-separated repository filter (e.g. django/django,pytest-dev/pytest)",
    )
    parser.add_argument(
        "--probe-suite",
        default=None,
        help="Layer 2 curated probe suite manifest name (e.g. v1_stress_12)",
    )
    parser.add_argument(
        "--probe-category",
        default=None,
        help="Optional comma-separated category filter for --probe-suite",
    )
    parser.add_argument(
        "--stratified",
        action="store_true",
        help="Round-robin deterministic stratified sampling across repositories",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for --stratified sampling (default: 42)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        action=_TrackLimitAction,
        help="Maximum number of instances to select (default: 10, or unlimited when --probe-suite is used without explicit --limit)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help="Concurrent Modal Sandboxes, hard-clamped to 1..3 (default: 2)",
    )
    parser.add_argument(
        "--resume",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Skip already-completed instances in batch_dir (default: --resume)",
    )
    parser.add_argument(
        "--retry-errors",
        action="store_true",
        default=False,
        help="When --resume is active, re-run instances with error or unresolved solver_rc != 0",
    )
    parser.add_argument(
        "--re-eval",
        action="store_true",
        default=False,
        help="Zero-LLM re-evaluation mode over saved patches in batch_dir without Solver Sandboxes",
    )
    parser.add_argument(
        "--re-eval-instances",
        default=None,
        help="Optional comma-separated or @file subset of instance IDs to re-evaluate while preserving siblings",
    )
    parser.add_argument(
        "--allow-eval-network",
        action="store_true",
        default=False,
        help=(
            "Allow outbound network access in evaluation sandboxes for all instances "
            "(default: enabled only for eval_specs.DEFAULT_EVAL_NETWORK_REPOS ['psf/requests']; "
            "other 11 repos stay offline)"
        ),
    )
    parser.add_argument(
        "--allow-network-repos",
        default=None,
        help=(
            "Comma-separated repositories allowed outbound network access during evaluation "
            "(default: psf/requests; pass \"\" to disable the default whitelist and keep all 12 repos offline)"
        ),
    )
    parser.add_argument(
        "--strict-offline-eval",
        action="store_true",
        default=False,
        help=(
            "Force offline evaluation (block_network=True) for ALL repositories, overriding "
            "the default network whitelist (e.g. psf/requests), --allow-network-repos, and --allow-eval-network"
        ),
    )
    parser.add_argument(
        "--max-budget-usd",
        type=float,
        default=5.0,
        help="Maximum metered spend delta in USD before tripping circuit breaker (default: 5.0)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Preview selected instances, images, eval commands, and resume status without Modal",
    )
    parser.add_argument("--profile", default="default")
    parser.add_argument("--model", default="hy4")
    parser.add_argument("--max-turns", type=int, default=120)
    parser.add_argument("--agent-timeout", type=int, default=720)
    parser.add_argument("--sandbox-timeout", type=int, default=900)
    parser.add_argument("--ws-url", default=os.environ.get("DALEMBERT_WS_URL", DEFAULT_WS_URL))
    parser.add_argument("--enginedge-bin", default=DEFAULT_ENGINEDGE_BIN)
    parser.add_argument("--modal-bin", default=DEFAULT_MODAL_BIN)
    parser.add_argument(
        "--parquet-path",
        "--dataset",
        dest="parquet_path",
        default=DEFAULT_PARQUET_PATH,
        help="Path to SWE-bench .parquet or local .json/.jsonl fixture",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    batch_name = args.batch_name or dt.datetime.now().strftime("batch_%Y%m%d_%H%M%S")
    if args.output_dir:
        batch_dir = Path(args.output_dir)
    else:
        batch_dir = default_batch_dir(batch_name)

    effective_limit = (
        args.limit
        if (args.probe_suite is None or getattr(args, "_limit_explicit", False))
        else None
    )

    dataset = load_swebench_dataset(Path(args.parquet_path))
    selected = select_instances(
        dataset,
        instances=args.instances,
        repos=args.repo,
        probe_suite=args.probe_suite,
        probe_category=args.probe_category,
        stratified=args.stratified,
        seed=args.seed,
        limit=effective_limit,
    )

    if args.dry_run:
        clamp_concurrency(args.concurrency)
        preview = render_dry_run_table(
            selected,
            batch_dir=batch_dir,
            resume=args.resume,
            retry_errors=args.retry_errors,
            probe_suite=args.probe_suite,
            probe_category=args.probe_category,
        )
        print(preview)
        return 0

    if not args.re_eval and not Path(args.enginedge_bin).is_file():
        print(f"ERROR: EnginEdge binary not found at {args.enginedge_bin}", file=sys.stderr)
        return 1

    auth_token = os.environ.get("HUB_AUTH_TOKEN", "")
    summary = run_batch(
        selected,
        batch_dir=batch_dir,
        batch_name=batch_name,
        profile=args.profile,
        model=args.model,
        max_turns=args.max_turns,
        agent_timeout=args.agent_timeout,
        sandbox_timeout=args.sandbox_timeout,
        concurrency=args.concurrency,
        resume=args.resume,
        retry_errors=args.retry_errors,
        max_budget_usd=args.max_budget_usd,
        ws_url=args.ws_url,
        auth_token=auth_token,
        enginedge_bin=args.enginedge_bin,
        modal_bin=args.modal_bin,
        re_eval=args.re_eval,
        re_eval_instances=args.re_eval_instances,
        allow_eval_network=args.allow_eval_network,
        allow_network_repos=args.allow_network_repos,
        strict_offline_eval=args.strict_offline_eval,
        probe_suite=args.probe_suite,
        probe_category=args.probe_category,
    )

    print("\n=== BATCH SUMMARY ===")
    print(
        f"Batch: {summary['batch_name']} | Completed: {summary['completed_count']}/{summary['selected_count']} "
        f"| Resolved: {summary['resolved_count']} (Pass@1={summary['pass_at_1'] * 100:.1f}%) "
        f"| CircuitBreaker: {'TRIPPED' if summary['billing']['tripped'] else 'OK'}"
    )
    print(f"Report written to: {batch_dir / 'REPORT.md'}")

    if summary["billing"]["tripped"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
