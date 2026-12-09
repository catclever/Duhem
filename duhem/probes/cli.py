"""
Offline CLI entrypoint (`duhem-probes`) for Layer 2 Curated Behavioral Stress-Probe Suites.

Subcommands:
  - list [--suite v1_stress_12] [--category CAT1,CAT2] [--json]
  - run-cmd [--suite v1_stress_12] [--category ...] [--batch-name ...] [--model deepseek-v4.1-flash] [--profile default] [--concurrency 2] [--max-budget-usd 3.0]
  - compare <cohort_dir...> [--suite v1_stress_12] [--out PATH] [--out-json PATH]
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from collections import Counter
from pathlib import Path

from duhem.forensics.reporter import compare_cohorts, render_comparison_markdown
from duhem.probes.registry import filter_probes_by_category, load_probe_suite


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="duhem-probes",
        description="Duhem Layer 2 Curated Behavioral Stress-Probe Suite CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # list
    p_list = subparsers.add_parser(
        "list",
        help="List probe instances in a curated stress-probe suite",
    )
    p_list.add_argument(
        "--suite",
        default="v1_stress_12",
        help="Probe suite manifest name (default: v1_stress_12)",
    )
    p_list.add_argument(
        "--category",
        default=None,
        help="Optional comma-separated probe category filter",
    )
    p_list.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Output machine-readable JSON instead of Markdown",
    )

    # run-cmd
    p_run_cmd = subparsers.add_parser(
        "run-cmd",
        help="Print the ready-to-run modal_batch command for a probe suite",
    )
    p_run_cmd.add_argument(
        "--suite",
        default="v1_stress_12",
        help="Probe suite manifest name (default: v1_stress_12)",
    )
    p_run_cmd.add_argument(
        "--category",
        default=None,
        help="Optional comma-separated probe category filter",
    )
    p_run_cmd.add_argument(
        "--batch-name",
        default=None,
        help="Optional batch directory name override",
    )
    p_run_cmd.add_argument(
        "--model",
        default="deepseek-v4.1-flash",
        help="Target Dalembert model name (default: deepseek-v4.1-flash)",
    )
    p_run_cmd.add_argument(
        "--profile",
        default="default",
        help="EnginEdge/Dalembert profile name (default: default)",
    )
    p_run_cmd.add_argument(
        "--concurrency",
        type=int,
        default=2,
        help="Modal sandbox concurrency (default: 2)",
    )
    p_run_cmd.add_argument(
        "--max-budget-usd",
        type=float,
        default=3.0,
        help="Modal billing circuit breaker cap in USD (default: 3.0)",
    )

    # compare
    p_compare = subparsers.add_parser(
        "compare",
        help="Compare cohorts grouped by a curated probe suite's categories",
    )
    p_compare.add_argument(
        "cohort_dirs",
        nargs="+",
        help="Two or more cohort directories in comparison order (baseline ... target)",
    )
    p_compare.add_argument(
        "--suite",
        default="v1_stress_12",
        help="Probe suite manifest name for category breakdown (default: v1_stress_12)",
    )
    p_compare.add_argument(
        "--out",
        default=None,
        help="Optional output Markdown file path",
    )
    p_compare.add_argument(
        "--out-json",
        default=None,
        help="Optional output JSON file path",
    )

    return parser


def _cmd_list(args: argparse.Namespace) -> int:
    try:
        suite = load_probe_suite(args.suite)
        probes = filter_probes_by_category(suite, args.category)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        payload = {
            "name": suite.name,
            "version": suite.version,
            "description": suite.description,
            "count": len(probes),
            "categories": dict(suite.categories),
            "probes": [p.to_dict() for p in probes],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    cat_counts = Counter(p.category for p in probes)
    lines = [
        f"# Duhem Probe Suite: `{suite.name}` (v{suite.version})",
        "",
        f"- **Description**: {suite.description}",
        f"- **Selected Probes**: {len(probes)}/{len(suite.probes)}",
        "- **Category Counts**: "
        + (", ".join(f"`{cat}`={cnt}" for cat, cnt in cat_counts.items()) or "none"),
        "",
        "| # | Instance ID | Repository | Category | Baseline Signal | Expected Gate |",
        "| ---: | :--- | :--- | :--- | :--- | :--- |",
    ]
    for idx, probe in enumerate(probes, start=1):
        lines.append(
            f"| {idx} | `{probe.instance_id}` | `{probe.repo}` | `{probe.category}` | "
            f"{probe.baseline_signal} | {probe.expected_gate} |"
        )
    print("\n".join(lines))
    return 0


def _cmd_run_cmd(args: argparse.Namespace) -> int:
    try:
        suite = load_probe_suite(args.suite)
        filter_probes_by_category(suite, args.category)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    model_slug = re.sub(r"[^a-zA-Z0-9_]+", "_", args.model).strip("_") or "model"
    batch_name = args.batch_name or f"probe_{suite.name}_{model_slug}"

    cmd_parts = [
        ".venv/bin/python",
        "-m",
        "duhem.swe_bench.modal_batch",
        "--probe-suite",
        suite.name,
    ]
    if args.category:
        cmd_parts.extend(["--probe-category", args.category])
    cmd_parts.extend(
        [
            "--batch-name",
            batch_name,
            "--profile",
            args.profile,
            "--model",
            args.model,
            "--concurrency",
            str(args.concurrency),
            "--max-budget-usd",
            f"{args.max_budget_usd}",
        ]
    )
    print(shlex.join(cmd_parts))
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    try:
        suite = load_probe_suite(args.suite)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    cohort_paths = [Path(p).expanduser().resolve() for p in args.cohort_dirs]
    for p in cohort_paths:
        if not p.is_dir():
            print(f"ERROR: Cohort directory not found: {p}", file=sys.stderr)
            return 1

    comparison = compare_cohorts(cohort_paths, probe_suite=suite.name)
    md_text = render_comparison_markdown(comparison)

    if args.out:
        out_md = Path(args.out).expanduser().resolve()
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text, encoding="utf-8")
    if args.out_json:
        out_json = Path(args.out_json).expanduser().resolve()
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps(comparison, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    print(md_text)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "list":
        return _cmd_list(args)
    if args.command == "run-cmd":
        return _cmd_run_cmd(args)
    if args.command == "compare":
        return _cmd_compare(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
