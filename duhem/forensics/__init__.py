"""
Layer 1: Offline Trajectory Forensics & Behavioral Pathology Classifiers.

Stdlib-only execution trace parsers, Duhem 4-bucket attribution funnel,
and 6 behavioral pathology classifiers (`P1`–`P6`) separating auxiliary
harness or behavioral failure modes from core reasoning limits.
"""

from __future__ import annotations

from duhem.forensics.classifiers import classify_instance, detect_infra_fault
from duhem.forensics.loader import (
    discover_instance_dirs,
    load_cohort_traces,
    load_instance_trace,
)
from duhem.forensics.reporter import (
    analyze_cohort,
    compare_cohorts,
    render_cohort_markdown,
    render_comparison_markdown,
    render_instance_inspection,
)
from duhem.forensics.schemas import (
    CAUSAL_PRECEDENCE_ORDER,
    PATHOLOGY_SPECS,
    AttributionVerdict,
    CohortReport,
    EvidenceItem,
    InstanceAutopsy,
    InstanceTrace,
    PathologyHit,
    PathologySpec,
    ResolvedSubtag,
    ToolEvent,
)
from duhem.forensics.trace_parser import parse_instance_dir, parse_token_usage

__all__: list[str] = [
    "AttributionVerdict",
    "CAUSAL_PRECEDENCE_ORDER",
    "CohortReport",
    "EvidenceItem",
    "InstanceAutopsy",
    "InstanceTrace",
    "PATHOLOGY_SPECS",
    "PathologyHit",
    "PathologySpec",
    "ResolvedSubtag",
    "ToolEvent",
    "analyze_cohort",
    "classify_instance",
    "compare_cohorts",
    "detect_infra_fault",
    "discover_instance_dirs",
    "load_cohort_traces",
    "load_instance_trace",
    "parse_instance_dir",
    "parse_token_usage",
    "render_cohort_markdown",
    "render_comparison_markdown",
    "render_instance_inspection",
]
