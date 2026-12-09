"""
Cohort aggregation, cross-cohort comparison, and Markdown/JSON report rendering
for Layer 1 Offline Trajectory Forensics.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from duhem.forensics.classifiers import classify_instance
from duhem.forensics.loader import load_cohort_traces
from duhem.forensics.schemas import (
    CAUSAL_PRECEDENCE_ORDER,
    PATHOLOGY_SPECS,
    AttributionVerdict,
    CohortReport,
    InstanceAutopsy,
    InstanceTrace,
    ResolvedSubtag,
)


def _infer_cohort_name(cohort_dir: Path, explicit_name: str | None) -> str:
    if explicit_name:
        return explicit_name
    batch_summary = cohort_dir / "batch_summary.json"
    if batch_summary.is_file():
        try:
            payload = json.loads(batch_summary.read_text(encoding="utf-8", errors="replace"))
            if isinstance(payload, dict) and payload.get("batch_name"):
                return str(payload["batch_name"])
        except (OSError, json.JSONDecodeError):
            pass
    return cohort_dir.name


def analyze_cohort(
    cohort_dir: Path,
    cohort_name: str | None = None,
    probe_suite: str | None = None,
) -> CohortReport:
    """Load all traces in `cohort_dir`, classify each, and build an aggregated `CohortReport`."""
    resolved_dir = Path(cohort_dir).expanduser().resolve()
    traces = load_cohort_traces(resolved_dir)
    autopsies = [classify_instance(trace) for trace in traces]
    name = _infer_cohort_name(resolved_dir, cohort_name)

    verdict_counts: dict[str, int] = {
        AttributionVerdict.RESOLVED.value: 0,
        AttributionVerdict.INFRA_FAULT.value: 0,
        AttributionVerdict.AUXILIARY_PATHOLOGY.value: 0,
        AttributionVerdict.CORE_REASONING_MISS.value: 0,
    }
    resolved_subtags: dict[str, int] = {
        ResolvedSubtag.clean_pass.value: 0,
        ResolvedSubtag.timeout_salvaged_pass.value: 0,
    }

    primary_counts: dict[str, int] = {code: 0 for code in CAUSAL_PRECEDENCE_ORDER}
    total_counts: dict[str, int] = {code: 0 for code in CAUSAL_PRECEDENCE_ORDER}
    exemplars: dict[str, list[str]] = {code: [] for code in CAUSAL_PRECEDENCE_ORDER}

    per_repo_raw: dict[str, dict[str, Any]] = {}
    f2p_100_ids: list[str] = []
    timeout_patch_ids: list[str] = []
    salvage_ids: list[str] = []

    for autopsy in autopsies:
        verdict_counts[autopsy.verdict] = verdict_counts.get(autopsy.verdict, 0) + 1
        if autopsy.verdict == AttributionVerdict.RESOLVED.value:
            resolved_subtags[autopsy.subtag] = resolved_subtags.get(autopsy.subtag, 0) + 1

        if autopsy.primary_pathology and autopsy.primary_pathology in primary_counts:
            primary_counts[autopsy.primary_pathology] += 1
            if len(exemplars[autopsy.primary_pathology]) < 5:
                exemplars[autopsy.primary_pathology].append(autopsy.instance_id)

        for hit in autopsy.pathologies:
            if hit.code in total_counts:
                total_counts[hit.code] += 1
                if (
                    len(exemplars[hit.code]) < 5
                    and autopsy.instance_id not in exemplars[hit.code]
                ):
                    exemplars[hit.code].append(autopsy.instance_id)

        repo_bucket = per_repo_raw.setdefault(
            autopsy.repo,
            {
                "total": 0,
                "resolved": 0,
                "infra_fault": 0,
                "auxiliary_pathology": 0,
                "core_reasoning_miss": 0,
                "pass_at_1": 0.0,
                "clean_pass_at_1": 0.0,
            },
        )
        repo_bucket["total"] += 1
        if autopsy.verdict == AttributionVerdict.RESOLVED.value:
            repo_bucket["resolved"] += 1
        elif autopsy.verdict == AttributionVerdict.INFRA_FAULT.value:
            repo_bucket["infra_fault"] += 1
        elif autopsy.verdict == AttributionVerdict.AUXILIARY_PATHOLOGY.value:
            repo_bucket["auxiliary_pathology"] += 1
        elif autopsy.verdict == AttributionVerdict.CORE_REASONING_MISS.value:
            repo_bucket["core_reasoning_miss"] += 1

        if autopsy.counterfactuals.get("f2p_100pct_fixed"):
            f2p_100_ids.append(autopsy.instance_id)
        if autopsy.counterfactuals.get("timeout_with_nonempty_patch"):
            timeout_patch_ids.append(autopsy.instance_id)
        if autopsy.counterfactuals.get("salvage_candidate"):
            salvage_ids.append(autopsy.instance_id)

    total_n = len(autopsies)
    non_infra_n = total_n - verdict_counts[AttributionVerdict.INFRA_FAULT.value]

    for bucket in per_repo_raw.values():
        t = bucket["total"]
        ni = t - bucket["infra_fault"]
        bucket["pass_at_1"] = round(bucket["resolved"] / t, 4) if t > 0 else 0.0
        bucket["clean_pass_at_1"] = round(bucket["resolved"] / ni, 4) if ni > 0 else 0.0

    per_repo = dict(sorted(per_repo_raw.items()))

    pathology_pareto: list[dict[str, Any]] = []
    for code in CAUSAL_PRECEDENCE_ORDER:
        spec = PATHOLOGY_SPECS[code]
        p_cnt = primary_counts[code]
        t_cnt = total_counts[code]
        pathology_pareto.append(
            {
                "code": spec.code,
                "slug": spec.slug,
                "name": spec.name,
                "causal_rank": spec.causal_rank,
                "primary_count": p_cnt,
                "total_count": t_cnt,
                "primary_rate": round(p_cnt / total_n, 4) if total_n > 0 else 0.0,
                "total_rate": round(t_cnt / total_n, 4) if total_n > 0 else 0.0,
                "exemplar_ids": exemplars[code],
            }
        )
    pathology_pareto.sort(
        key=lambda row: (-row["primary_count"], -row["total_count"], row["causal_rank"])
    )

    resolved_n = verdict_counts[AttributionVerdict.RESOLVED.value]
    counterfactuals: dict[str, Any] = {
        "non_infra_total": non_infra_n,
        "pass_at_1": round(resolved_n / total_n, 4) if total_n > 0 else 0.0,
        "clean_pass_at_1": round(resolved_n / non_infra_n, 4) if non_infra_n > 0 else 0.0,
        "f2p_100pct_fixed_count": len(f2p_100_ids),
        "f2p_100pct_fixed_ids": f2p_100_ids,
        "timeout_with_nonempty_patch_count": len(timeout_patch_ids),
        "timeout_with_nonempty_patch_ids": timeout_patch_ids,
        "salvage_candidate_count": len(salvage_ids),
        "salvage_candidate_ids": salvage_ids,
    }

    probe_suite_name: str | None = None
    probe_categories: dict[str, Any] = {}
    if probe_suite:
        from duhem.probes.registry import load_probe_suite

        suite_obj = load_probe_suite(probe_suite)
        probe_suite_name = suite_obj.name
        autopsy_by_id = {a.instance_id: a for a in autopsies}
        cat_order = list(suite_obj.categories.keys())
        for probe in suite_obj.probes:
            if probe.category not in cat_order:
                cat_order.append(probe.category)
        for cat in cat_order:
            cat_probes = [p for p in suite_obj.probes if p.category == cat]
            matched = [
                autopsy_by_id[p.instance_id]
                for p in cat_probes
                if p.instance_id in autopsy_by_id
            ]
            resolved_c = sum(
                1 for a in matched if a.verdict == AttributionVerdict.RESOLVED.value
            )
            infra_c = sum(
                1 for a in matched if a.verdict == AttributionVerdict.INFRA_FAULT.value
            )
            aux_c = sum(
                1
                for a in matched
                if a.verdict == AttributionVerdict.AUXILIARY_PATHOLOGY.value
            )
            core_c = sum(
                1
                for a in matched
                if a.verdict == AttributionVerdict.CORE_REASONING_MISS.value
            )
            present_n = len(matched)
            non_infra_c = present_n - infra_c
            probe_categories[cat] = {
                "total": len(cat_probes),
                "present": present_n,
                "resolved": resolved_c,
                "infra_fault": infra_c,
                "auxiliary_pathology": aux_c,
                "core_reasoning_miss": core_c,
                "pass_at_1": round(resolved_c / present_n, 4) if present_n > 0 else 0.0,
                "clean_pass_at_1": (
                    round(resolved_c / non_infra_c, 4) if non_infra_c > 0 else 0.0
                ),
                "instance_ids": [a.instance_id for a in matched],
            }

    token_traces = [
        t
        for t in traces
        if t.total_tokens is not None
        or t.prompt_tokens is not None
        or t.completion_tokens is not None
    ]
    token_usage: dict[str, Any] | None = None
    if token_traces:
        inst_with_tokens = len(token_traces)
        prompt_sum = sum(t.prompt_tokens or 0 for t in token_traces)
        completion_sum = sum(t.completion_tokens or 0 for t in token_traces)
        total_sum = sum(
            t.total_tokens
            if t.total_tokens is not None
            else ((t.prompt_tokens or 0) + (t.completion_tokens or 0))
            for t in token_traces
        )
        token_usage = {
            "instances_with_tokens": inst_with_tokens,
            "prompt_tokens": prompt_sum,
            "completion_tokens": completion_sum,
            "total_tokens": total_sum,
            "avg_total_tokens": round(total_sum / inst_with_tokens, 1),
        }

    return CohortReport(
        cohort_name=name,
        cohort_dir=str(resolved_dir),
        total_instances=total_n,
        verdict_counts=verdict_counts,
        resolved_subtags=resolved_subtags,
        pathology_pareto=pathology_pareto,
        per_repo=per_repo,
        counterfactuals=counterfactuals,
        autopsies=autopsies,
        probe_suite=probe_suite_name,
        probe_categories=probe_categories,
        token_usage=token_usage,
    )


def _fmt_pct(num: int, denom: int) -> str:
    if denom <= 0:
        return "0.0%"
    return f"{(num / denom) * 100:.1f}%"


def render_cohort_markdown(report: CohortReport) -> str:
    """Render a clean GitHub-flavored Markdown forensics report for a single cohort."""
    total = report.total_instances
    non_infra = int(report.counterfactuals.get("non_infra_total", total))
    vc = report.verdict_counts

    lines = [
        f"# Duhem Layer 1 Forensics Report: `{report.cohort_name}`",
        "",
        f"- **Cohort Directory**: `{report.cohort_dir}`",
        f"- **Total Instances**: {total} (Non-Infra: {non_infra})",
        (
            f"- **Resolved Pass@1**: **{ _fmt_pct(vc['RESOLVED'], total) }** "
            f"({vc['RESOLVED']}/{total}) | "
            f"**Clean Pass@1 (excl. Infra)**: **{ _fmt_pct(vc['RESOLVED'], non_infra) }** "
            f"({vc['RESOLVED']}/{non_infra})"
        ),
    ]
    if report.token_usage is not None:
        tu = report.token_usage
        lines.append(
            f"- **Token Usage**: `{tu['total_tokens']:,}` total "
            f"(`prompt={tu['prompt_tokens']:,}`, `completion={tu['completion_tokens']:,}`, "
            f"avg=`{tu['avg_total_tokens']:,.1f}` across `{tu['instances_with_tokens']}/{total}` instances)"
        )
    lines.extend(
        [
            "",
            "## 1. Duhem 4-Bucket Attribution",
        "",
        "| Verdict | Count | Share of Total | Share of Non-Infra | Subtags / Breakdown |",
        "| :--- | ---: | ---: | ---: | :--- |",
        (
            f"| `RESOLVED` | {vc['RESOLVED']} | {_fmt_pct(vc['RESOLVED'], total)} | "
            f"{_fmt_pct(vc['RESOLVED'], non_infra)} | "
            f"`clean_pass={report.resolved_subtags.get('clean_pass', 0)}`, "
            f"`timeout_salvaged_pass={report.resolved_subtags.get('timeout_salvaged_pass', 0)}` |"
        ),
        (
            f"| `INFRA_FAULT` | {vc['INFRA_FAULT']} | {_fmt_pct(vc['INFRA_FAULT'], total)} | "
            f"- | Non-behavioral transport, binary, or eval sandbox faults |"
        ),
        (
            f"| `AUXILIARY_PATHOLOGY` | {vc['AUXILIARY_PATHOLOGY']} | "
            f"{_fmt_pct(vc['AUXILIARY_PATHOLOGY'], total)} | "
            f"{_fmt_pct(vc['AUXILIARY_PATHOLOGY'], non_infra)} | "
            f"Attributed to P1–P6 behavioral/harness pathologies |"
        ),
        (
            f"| `CORE_REASONING_MISS` | {vc['CORE_REASONING_MISS']} | "
            f"{_fmt_pct(vc['CORE_REASONING_MISS'], total)} | "
            f"{_fmt_pct(vc['CORE_REASONING_MISS'], non_infra)} | "
            f"Clean 3-phase run + verified patch, F2P still failed |"
        ),
        "",
        "## 2. 6-Pathology Pareto Table (Causal Precedence Ranked)",
        "",
        "| Code | Slug | Causal Rank | Primary Hits | Total Hits | Exemplar IDs |",
        "| :--- | :--- | ---: | ---: | ---: | :--- |",
        ]
    )

    for row in report.pathology_pareto:
        ex_str = ", ".join(f"`{iid}`" for iid in row["exemplar_ids"]) or "-"
        lines.append(
            f"| `{row['code']}` | `{row['slug']}` | {row['causal_rank']} | "
            f"{row['primary_count']} ({_fmt_pct(row['primary_count'], total)}) | "
            f"{row['total_count']} ({_fmt_pct(row['total_count'], total)}) | {ex_str} |"
        )

    cf = report.counterfactuals
    f2p_ids_str = ", ".join(f"`{i}`" for i in cf.get("f2p_100pct_fixed_ids", [])) or "-"
    to_ids_str = ", ".join(f"`{i}`" for i in cf.get("timeout_with_nonempty_patch_ids", [])) or "-"
    salv_ids_str = ", ".join(f"`{i}`" for i in cf.get("salvage_candidate_ids", [])) or "-"

    lines.extend(
        [
            "",
            "## 3. Counterfactual Low-Hanging Fruit",
            "",
            "| Counterfactual Signal | Count | Instance IDs |",
            "| :--- | ---: | :--- |",
            f"| `f2p_100pct_fixed` (bug fixed, P2P regressed / unresolved) | {cf.get('f2p_100pct_fixed_count', 0)} | {f2p_ids_str} |",
            f"| `timeout_with_nonempty_patch` (`solver_timed_out` / `solver_rc=124` & `patch_bytes>0`) | {cf.get('timeout_with_nonempty_patch_count', 0)} | {to_ids_str} |",
            f"| `salvage_candidate` (union of above) | {cf.get('salvage_candidate_count', 0)} | {salv_ids_str} |",
            "",
            "## 4. Per-Repository Breakdown",
            "",
            "| Repository | Total | Resolved | Infra Fault | Auxiliary Pathology | Core Reasoning Miss | Pass@1 | Clean Pass@1 |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    if report.per_repo:
        for repo, st in report.per_repo.items():
            lines.append(
                f"| `{repo}` | {st['total']} | {st['resolved']} | {st['infra_fault']} | "
                f"{st['auxiliary_pathology']} | {st['core_reasoning_miss']} | "
                f"{st['pass_at_1'] * 100:.1f}% | {st['clean_pass_at_1'] * 100:.1f}% |"
            )
    else:
        lines.append("| _None_ | 0 | 0 | 0 | 0 | 0 | 0.0% | 0.0% |")

    if report.probe_categories:
        suite_label = report.probe_suite or "probe_suite"
        lines.extend(
            [
                "",
                f"## Probe Suite Breakdown ({suite_label})",
                "",
                "| Category | Present / Total | Resolved | Infra Fault | Auxiliary Pathology | Core Reasoning Miss | Pass@1 | Clean Pass@1 |",
                "| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for cat, st in report.probe_categories.items():
            lines.append(
                f"| `{cat}` | {st['present']}/{st['total']} | {st['resolved']} | {st['infra_fault']} | "
                f"{st['auxiliary_pathology']} | {st['core_reasoning_miss']} | "
                f"{st['pass_at_1'] * 100:.1f}% | {st['clean_pass_at_1'] * 100:.1f}% |"
            )

    has_tokens = report.token_usage is not None
    if has_tokens:
        lines.extend(
            [
                "",
                "## 5. Per-Instance Autopsy Table",
                "",
                "| Instance ID | Repository | Verdict | Subtag | Primary | All Pathologies | Patch Bytes | F2P | P2P | Total Tokens | Phases |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | ---: | :---: | :---: | ---: | :--- |",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "## 5. Per-Instance Autopsy Table",
                "",
                "| Instance ID | Repository | Verdict | Subtag | Primary | All Pathologies | Patch Bytes | F2P | P2P | Phases |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | ---: | :---: | :---: | :--- |",
            ]
        )

    if report.autopsies:
        for a in report.autopsies:
            all_p = ", ".join(h.code for h in a.pathologies) or "-"
            primary = a.primary_pathology or "-"
            m = a.metrics
            f2p_str = f"{m.get('f2p_passed', 0)}/{m.get('f2p_total', 0)}"
            p2p_str = f"{m.get('p2p_passed', 0)}/{m.get('p2p_total', 0)}"
            phases_str = " -> ".join(m.get("phases_seen") or []) or "-"
            if has_tokens:
                tok_val = m.get("total_tokens")
                tok_str = f"{tok_val:,}" if tok_val is not None else "-"
                lines.append(
                    f"| `{a.instance_id}` | `{a.repo}` | `{a.verdict}` | `{a.subtag}` | "
                    f"`{primary}` | {all_p} | {m.get('patch_bytes', 0)} | "
                    f"{f2p_str} | {p2p_str} | {tok_str} | {phases_str} |"
                )
            else:
                lines.append(
                    f"| `{a.instance_id}` | `{a.repo}` | `{a.verdict}` | `{a.subtag}` | "
                    f"`{primary}` | {all_p} | {m.get('patch_bytes', 0)} | "
                    f"{f2p_str} | {p2p_str} | {phases_str} |"
                )
    else:
        if has_tokens:
            lines.append("| _None_ | - | - | - | - | - | 0 | 0/0 | 0/0 | - | - |")
        else:
            lines.append("| _None_ | - | - | - | - | - | 0 | 0/0 | 0/0 | - |")

    lines.append("")
    return "\n".join(lines)


def compare_cohorts(
    cohort_dirs: list[Path],
    probe_suite: str | None = None,
) -> dict[str, Any]:
    """Compare attribution verdicts and P1..P6 pathology rates across multiple cohorts."""
    reports = [analyze_cohort(Path(d), probe_suite=probe_suite) for d in cohort_dirs]
    cohort_rows: list[dict[str, Any]] = []

    for rep in reports:
        primary_map = {code: 0 for code in CAUSAL_PRECEDENCE_ORDER}
        total_map = {code: 0 for code in CAUSAL_PRECEDENCE_ORDER}
        for row in rep.pathology_pareto:
            primary_map[row["code"]] = row["primary_count"]
            total_map[row["code"]] = row["total_count"]

        cohort_rows.append(
            {
                "cohort_name": rep.cohort_name,
                "cohort_dir": rep.cohort_dir,
                "total_instances": rep.total_instances,
                "non_infra_total": rep.counterfactuals.get("non_infra_total", rep.total_instances),
                "pass_at_1": rep.counterfactuals.get("pass_at_1", 0.0),
                "clean_pass_at_1": rep.counterfactuals.get("clean_pass_at_1", 0.0),
                "verdict_counts": dict(rep.verdict_counts),
                "resolved_subtags": dict(rep.resolved_subtags),
                "pathology_primary_counts": primary_map,
                "pathology_total_counts": total_map,
                "counterfactuals": dict(rep.counterfactuals),
                "probe_categories": dict(rep.probe_categories),
                "token_usage": dict(rep.token_usage) if rep.token_usage is not None else None,
            }
        )

    deltas: dict[str, Any] = {}
    if len(cohort_rows) >= 2:
        first = cohort_rows[0]
        last = cohort_rows[-1]
        deltas = {
            "baseline_cohort": first["cohort_name"],
            "target_cohort": last["cohort_name"],
            "pass_at_1_delta": round(last["pass_at_1"] - first["pass_at_1"], 4),
            "clean_pass_at_1_delta": round(
                last["clean_pass_at_1"] - first["clean_pass_at_1"], 4
            ),
            "verdict_deltas": {
                k: last["verdict_counts"][k] - first["verdict_counts"][k]
                for k in first["verdict_counts"]
            },
            "pathology_primary_deltas": {
                code: last["pathology_primary_counts"][code]
                - first["pathology_primary_counts"][code]
                for code in CAUSAL_PRECEDENCE_ORDER
            },
            "pathology_total_deltas": {
                code: last["pathology_total_counts"][code]
                - first["pathology_total_counts"][code]
                for code in CAUSAL_PRECEDENCE_ORDER
            },
        }
        if first.get("probe_categories") and last.get("probe_categories"):
            deltas["probe_category_deltas"] = {
                cat: {
                    "present_delta": last["probe_categories"][cat]["present"]
                    - first["probe_categories"][cat]["present"],
                    "resolved_delta": last["probe_categories"][cat]["resolved"]
                    - first["probe_categories"][cat]["resolved"],
                    "pass_at_1_delta": round(
                        last["probe_categories"][cat]["pass_at_1"]
                        - first["probe_categories"][cat]["pass_at_1"],
                        4,
                    ),
                }
                for cat in first["probe_categories"]
                if cat in last["probe_categories"]
            }

    resolved_suite = reports[0].probe_suite if reports else probe_suite
    return {
        "probe_suite": resolved_suite,
        "cohorts": cohort_rows,
        "deltas": deltas,
    }


def render_comparison_markdown(comparison: dict[str, Any]) -> str:
    """Render a cross-cohort Duhem attribution & pathology shift Markdown table."""
    cohorts = comparison.get("cohorts") or []
    deltas = comparison.get("deltas") or {}
    names = [c["cohort_name"] for c in cohorts]

    lines = [
        "# Duhem Cross-Cohort Forensics Comparison",
        "",
        "## 1. Attribution Matrix",
        "",
        "| Cohort | Total | Non-Infra | RESOLVED | INFRA_FAULT | AUXILIARY_PATHOLOGY | CORE_REASONING_MISS | Pass@1 | Clean Pass@1 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for c in cohorts:
        vc = c["verdict_counts"]
        lines.append(
            f"| `{c['cohort_name']}` | {c['total_instances']} | {c['non_infra_total']} | "
            f"{vc['RESOLVED']} | {vc['INFRA_FAULT']} | {vc['AUXILIARY_PATHOLOGY']} | "
            f"{vc['CORE_REASONING_MISS']} | {c['pass_at_1'] * 100:.1f}% | "
            f"{c['clean_pass_at_1'] * 100:.1f}% |"
        )

    if deltas:
        vd = deltas["verdict_deltas"]
        lines.append(
            f"| **Delta ({deltas['baseline_cohort']} -> {deltas['target_cohort']})** | - | - | "
            f"{vd['RESOLVED']:+d} | {vd['INFRA_FAULT']:+d} | {vd['AUXILIARY_PATHOLOGY']:+d} | "
            f"{vd['CORE_REASONING_MISS']:+d} | {deltas['pass_at_1_delta'] * 100:+.1f}pp | "
            f"{deltas['clean_pass_at_1_delta'] * 100:+.1f}pp |"
        )

    header_cols = " | ".join(f"`{n}` (Pri / Tot)" for n in names)
    sep_cols = " | ".join("---:" for _ in names)
    delta_hdr = " | Delta (Pri / Tot)" if deltas else ""
    delta_sep = " | ---: " if deltas else ""

    lines.extend(
        [
            "",
            "## 2. Behavioral Pathology Shift (`P1`–`P6`)",
            "",
            f"| Code | Slug | {header_cols}{delta_hdr} |",
            f"| :--- | :--- | {sep_cols}{delta_sep}|",
        ]
    )

    for code in CAUSAL_PRECEDENCE_ORDER:
        spec = PATHOLOGY_SPECS[code]
        cells = [
            f"{c['pathology_primary_counts'][code]} / {c['pathology_total_counts'][code]}"
            for c in cohorts
        ]
        row_str = f"| `{code}` | `{spec.slug}` | " + " | ".join(cells)
        if deltas:
            dp = deltas["pathology_primary_deltas"][code]
            dt = deltas["pathology_total_deltas"][code]
            row_str += f" | {dp:+d} / {dt:+d}"
        row_str += " |"
        lines.append(row_str)

    lines.extend(
        [
            "",
            "## 3. Counterfactual Low-Hanging Fruit Comparison",
            "",
            "| Cohort | `f2p_100pct_fixed` | `timeout_with_nonempty_patch` | `salvage_candidate` |",
            "| :--- | ---: | ---: | ---: |",
        ]
    )
    for c in cohorts:
        cf = c["counterfactuals"]
        lines.append(
            f"| `{c['cohort_name']}` | {cf.get('f2p_100pct_fixed_count', 0)} | "
            f"{cf.get('timeout_with_nonempty_patch_count', 0)} | "
            f"{cf.get('salvage_candidate_count', 0)} |"
        )

    probe_cats_sample = next(
        (c.get("probe_categories") for c in cohorts if c.get("probe_categories")),
        None,
    )
    if probe_cats_sample:
        suite_label = comparison.get("probe_suite") or "probe_suite"
        cat_hdr = " | ".join(f"`{n}` (Res/Pres)" for n in names)
        cat_sep = " | ".join(":---:" for _ in names)
        cat_delta_hdr = " | Delta (Res / Pass@1)" if deltas else ""
        cat_delta_sep = " | :---:" if deltas else ""
        lines.extend(
            [
                "",
                f"## Probe Suite Breakdown ({suite_label})",
                "",
                f"| Category | Suite Tasks | {cat_hdr}{cat_delta_hdr} |",
                f"| :--- | ---: | {cat_sep}{cat_delta_sep} |",
            ]
        )
        cat_deltas = deltas.get("probe_category_deltas") or {}
        for cat, first_st in probe_cats_sample.items():
            cells = []
            for c in cohorts:
                st = (c.get("probe_categories") or {}).get(cat) or {}
                res_n = st.get("resolved", 0)
                pres_n = st.get("present", 0)
                p1_pct = st.get("pass_at_1", 0.0) * 100
                cells.append(f"{res_n}/{pres_n} ({p1_pct:.1f}%)")
            row_str = f"| `{cat}` | {first_st.get('total', 0)} | " + " | ".join(cells)
            if deltas:
                cd = cat_deltas.get(cat)
                if cd is not None:
                    row_str += f" | {cd['resolved_delta']:+d} / {cd['pass_at_1_delta'] * 100:+.1f}pp"
                else:
                    row_str += " | -"
            row_str += " |"
            lines.append(row_str)

    if any(c.get("token_usage") is not None for c in cohorts):
        lines.extend(
            [
                "",
                "## Token Usage Comparison",
                "",
                "| Cohort | Instances w/ Tokens | Prompt Tokens | Completion Tokens | Total Tokens | Avg Total Tokens |",
                "| :--- | :---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for c in cohorts:
            tu = c.get("token_usage")
            if tu is None:
                lines.append(f"| `{c['cohort_name']}` | 0/{c['total_instances']} | - | - | - | - |")
            else:
                lines.append(
                    f"| `{c['cohort_name']}` | {tu['instances_with_tokens']}/{c['total_instances']} | "
                    f"{tu['prompt_tokens']:,} | {tu['completion_tokens']:,} | "
                    f"{tu['total_tokens']:,} | {tu['avg_total_tokens']:,.1f} |"
                )

    lines.append("")
    return "\n".join(lines)


def render_instance_inspection(autopsy: InstanceAutopsy, trace: InstanceTrace) -> str:
    """Render a detailed single-instance forensic inspection view."""
    lines = [
        f"# Duhem Instance Inspection: `{autopsy.instance_id}`",
        "",
        f"- **Repository**: `{autopsy.repo}`",
        f"- **Trace Directory**: `{autopsy.trace_dir}`",
        f"- **Model / Profile**: `{trace.model or '-'}` / `{trace.profile or '-'}`",
        f"- **Verdict**: **`{autopsy.verdict}`** (`{autopsy.subtag}`)",
        f"- **Primary Pathology**: `{autopsy.primary_pathology or '-'}` (`{autopsy.primary_slug or '-'}`)",
        f"- **Solver RC / Timed Out / Elapsed**: `{trace.solver_rc}` / `{autopsy.metrics.get('solver_timed_out', trace.solver_timed_out)}` / `{trace.solver_elapsed_sec:.2f}s`",
        f"- **Patch Bytes / Touched Files**: `{trace.patch_bytes}` / `{len(trace.touched_files)}`",
        f"- **Phases Seen**: `{' -> '.join(trace.phases_seen) if trace.phases_seen else 'none'}`",
        (
            f"- **Turns Observed / Max**: `{trace.turn_count_observed}` / `{trace.max_turns}` | "
            f"**Tool Events**: `{len(trace.tool_events)}` "
            f"(rejected: `{autopsy.metrics.get('rejected_tool_count', 0)}`, "
            f"minor_policy: `{autopsy.metrics.get('minor_policy_rejections', 0)}`, "
            f"git_archaeology: `{autopsy.metrics.get('git_archaeology_count', 0)}`, "
            f"cloud OSINT: `{trace.cloud_osint_count}`)"
        ),
        (
            f"- **Eval Grading**: `evaluated={trace.eval_evaluated}`, `resolved={trace.resolved}`, "
            f"`F2P={trace.f2p_passed}/{trace.f2p_total}`, `P2P={trace.p2p_passed}/{trace.p2p_total}`"
        ),
    ]
    if (
        trace.total_tokens is not None
        or trace.prompt_tokens is not None
        or trace.completion_tokens is not None
    ):
        lines.append(
            f"- **Token Usage**: `total={trace.total_tokens}`, "
            f"`prompt={trace.prompt_tokens}`, `completion={trace.completion_tokens}`"
        )
    lines.append("")

    if autopsy.infra_reasons:
        lines.append("## Infrastructure Fault Reasons")
        lines.append("")
        for reason in autopsy.infra_reasons:
            lines.append(f"- {reason}")
        lines.append("")

    if autopsy.pathologies:
        lines.append("## Matched Behavioral Pathologies")
        lines.append("")
        for hit in autopsy.pathologies:
            lines.append(
                f"### {hit.code} (`{hit.slug}`) — rank={hit.causal_rank}, confidence={hit.confidence}"
            )
            lines.append(f"- **Summary**: {hit.summary}")
            if hit.evidence:
                lines.append("- **Evidence**:")
                for ev in hit.evidence:
                    loc = f"{ev.source}:{ev.line_no}" if ev.line_no is not None else ev.source
                    lines.append(f"  - `{loc}`: `{ev.excerpt}`")
            lines.append("")

    lines.extend(
        [
            "## Counterfactuals",
            "",
            f"- `f2p_100pct_fixed`: `{autopsy.counterfactuals.get('f2p_100pct_fixed', False)}`",
            f"- `timeout_with_nonempty_patch`: `{autopsy.counterfactuals.get('timeout_with_nonempty_patch', False)}`",
            f"- `salvage_candidate`: `{autopsy.counterfactuals.get('salvage_candidate', False)}`",
            "",
        ]
    )

    if trace.touched_files:
        lines.append("## Touched Files")
        lines.append("")
        for path in trace.touched_files:
            lines.append(f"- `{path}`")
        lines.append("")

    return "\n".join(lines)
