"""
Offline CLI entrypoint (`duhem-forensics`) for Layer 1 Trajectory Forensics.

Subcommands:
  - analyze <cohort_dir> [--out-md PATH] [--out-json PATH] [--name NAME]
  - compare <cohort_dir...> [--out PATH] [--out-json PATH]
  - inspect <cohort_dir> --instance-id <iid> [--json]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from duhem.forensics.classifiers import classify_instance
from duhem.forensics.loader import load_cohort_traces
from duhem.forensics.reporter import (
    analyze_cohort,
    compare_cohorts,
    render_cohort_markdown,
    render_comparison_markdown,
    render_instance_inspection,
)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="duhem-forensics",
        description="Duhem Layer 1 Offline Trajectory Forensics & Behavioral Pathology Analyzer",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # analyze
    p_analyze = subparsers.add_parser(
        "analyze",
        help="Analyze a cohort or single-canary directory and emit FORENSICS_REPORT.md + forensics_summary.json",
    )
    p_analyze.add_argument("cohort_dir", help="Path to cohort, batch, or canary directory")
    p_analyze.add_argument(
        "--out-md",
        "--out",
        dest="out_md",
        default=None,
        help="Output Markdown path (default: <cohort_dir>/FORENSICS_REPORT.md)",
    )
    p_analyze.add_argument(
        "--out-json",
        default=None,
        help="Output JSON summary path (default: <cohort_dir>/forensics_summary.json)",
    )
    p_analyze.add_argument(
        "--name",
        default=None,
        help="Optional explicit cohort display name",
    )
    p_analyze.add_argument(
        "--probe-suite",
        default=None,
        help="Optional Layer 2 probe suite name (e.g. v1_stress_12) for category breakdown",
    )

    # compare
    p_compare = subparsers.add_parser(
        "compare",
        help="Compare Duhem attribution verdicts and P1-P6 shifts across multiple cohorts",
    )
    p_compare.add_argument(
        "cohort_dirs",
        nargs="+",
        help="Two or more cohort directories in comparison order (baseline ... target)",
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
    p_compare.add_argument(
        "--probe-suite",
        default=None,
        help="Optional Layer 2 probe suite name (e.g. v1_stress_12) for category breakdown",
    )

    # inspect
    p_inspect = subparsers.add_parser(
        "inspect",
        help="Inspect a single instance autopsy and forensic evidence within a cohort directory",
    )
    p_inspect.add_argument("cohort_dir", help="Path to cohort, batch, or canary directory")
    p_inspect.add_argument(
        "--instance-id",
        required=True,
        help="Target instance_id to inspect",
    )
    p_inspect.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Print machine-readable JSON autopsy instead of Markdown",
    )

    return parser


def _cmd_analyze(args: argparse.Namespace) -> int:
    cohort_dir = Path(args.cohort_dir).expanduser().resolve()
    if not cohort_dir.is_dir():
        print(f"ERROR: Cohort directory not found: {cohort_dir}", file=sys.stderr)
        return 1

    report = analyze_cohort(
        cohort_dir,
        cohort_name=args.name,
        probe_suite=args.probe_suite,
    )
    md_text = render_cohort_markdown(report)
    json_text = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"

    out_md = Path(args.out_md).expanduser().resolve() if args.out_md else (cohort_dir / "FORENSICS_REPORT.md")
    if args.out_json:
        out_json = Path(args.out_json).expanduser().resolve()
    elif args.out_md:
        out_json = out_md.with_suffix(".json")
    else:
        out_json = cohort_dir / "forensics_summary.json"

    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(md_text, encoding="utf-8")
    out_json.write_text(json_text, encoding="utf-8")

    vc = report.verdict_counts
    print(
        f"[Forensics] Analyzed '{report.cohort_name}' ({report.total_instances} instances): "
        f"RESOLVED={vc['RESOLVED']}, INFRA_FAULT={vc['INFRA_FAULT']}, "
        f"AUXILIARY_PATHOLOGY={vc['AUXILIARY_PATHOLOGY']}, "
        f"CORE_REASONING_MISS={vc['CORE_REASONING_MISS']}"
    )
    print(f"[Forensics] Wrote Markdown report: {out_md}")
    print(f"[Forensics] Wrote JSON summary:    {out_json}")
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    cohort_paths = [Path(p).expanduser().resolve() for p in args.cohort_dirs]
    for p in cohort_paths:
        if not p.is_dir():
            print(f"ERROR: Cohort directory not found: {p}", file=sys.stderr)
            return 1

    comparison = compare_cohorts(cohort_paths, probe_suite=args.probe_suite)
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


def _cmd_inspect(args: argparse.Namespace) -> int:
    cohort_dir = Path(args.cohort_dir).expanduser().resolve()
    if not cohort_dir.is_dir():
        print(f"ERROR: Cohort directory not found: {cohort_dir}", file=sys.stderr)
        return 1

    traces = load_cohort_traces(cohort_dir)
    target_trace = next((t for t in traces if t.instance_id == args.instance_id), None)
    if target_trace is None:
        print(
            f"ERROR: Instance '{args.instance_id}' not found in {cohort_dir}",
            file=sys.stderr,
        )
        return 1

    autopsy = classify_instance(target_trace)
    if args.json:
        payload = {
            "autopsy": autopsy.to_dict(),
            "trace": target_trace.to_dict(include_raw_logs=False),
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(render_instance_inspection(autopsy, target_trace))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        return _cmd_analyze(args)
    if args.command == "compare":
        return _cmd_compare(args)
    if args.command == "inspect":
        return _cmd_inspect(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
