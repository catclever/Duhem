"""
Data schemas and constants for Layer 1 Offline Trajectory Forensics.

All models use Python 3.9+ stdlib `dataclasses` and provide `.to_dict()` helpers
for deterministic JSON serialization.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class AttributionVerdict(str, Enum):
    """Top-level Duhem 4-bucket attribution verdicts."""

    RESOLVED = "RESOLVED"
    INFRA_FAULT = "INFRA_FAULT"
    AUXILIARY_PATHOLOGY = "AUXILIARY_PATHOLOGY"
    CORE_REASONING_MISS = "CORE_REASONING_MISS"


class ResolvedSubtag(str, Enum):
    """Subtags for RESOLVED instances."""

    clean_pass = "clean_pass"
    timeout_salvaged_pass = "timeout_salvaged_pass"


@dataclass(frozen=True)
class PathologySpec:
    """Static metadata for one of the 6 behavioral pathology classifiers."""

    code: str
    slug: str
    name: str
    causal_rank: int
    description: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Ordered in causal precedence order (earliest causal trigger first).
PATHOLOGY_SPECS: dict[str, PathologySpec] = {
    "P3": PathologySpec(
        code="P3",
        slug="tool_policy_or_mask_friction",
        name="Tool Policy / Stage Mask Friction",
        causal_rank=1,
        description=(
            "Policy engine rejections, security jail blocks, stage-mask tool blocks, "
            "or forbidden cloud OSINT tool usage."
        ),
    ),
    "P2": PathologySpec(
        code="P2",
        slug="action_observation_loop",
        name="Action-Observation Loop",
        causal_rank=2,
        description=(
            "Repeated identical tool calls, edit-revert oscillation, or stalled "
            "repeated search/error loops without forward progress."
        ),
    ),
    "P4": PathologySpec(
        code="P4",
        slug="edit_and_ast_malformation",
        name="Edit & AST Malformation",
        causal_rank=3,
        description=(
            "Patch apply hunk failures, SyntaxError/IndentationError, AST/edit tool "
            "failures, or zero diff bytes despite non-rejected mutation attempts."
        ),
    ),
    "P1": PathologySpec(
        code="P1",
        slug="phase_funnel_stall",
        name="Phase Funnel Stall",
        causal_rank=4,
        description=(
            "Solver never enters patch_and_verify, enters late (>75% turns/lines) "
            "with empty patch or timeout, or times out with empty patch."
        ),
    ),
    "P5": PathologySpec(
        code="P5",
        slug="verification_blindness",
        name="Verification Blindness",
        causal_rank=5,
        description=(
            "Solver reaches patch_and_verify and exits 0 with a patch, yet skips test "
            "verification or exits cleanly over unresolved test-runner env/collection errors."
        ),
    ),
    "P6": PathologySpec(
        code="P6",
        slug="collateral_regression_overreach",
        name="Collateral Regression / Overreach",
        causal_rank=6,
        description=(
            "Target FAIL_TO_PASS tests pass while PASS_TO_PASS tests regress, or diff "
            "overreaches across >=6 files with stray reproduction/temp artifacts."
        ),
    ),
}

CAUSAL_PRECEDENCE_ORDER: tuple[str, ...] = tuple(PATHOLOGY_SPECS.keys())


@dataclass
class ToolEvent:
    """Normalized tool invocation extracted from EnginEdge solver logs."""

    line_no: int
    tool_name: str
    target: str
    phase: str | None
    raw_line: str
    rejected: bool = False
    rejection_reason: str = ""
    canonical_args: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceItem:
    """Line-level forensic evidence snippet supporting a pathology hit."""

    source: str
    line_no: int | None
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PathologyHit:
    """Detected behavioral pathology instance with causal rank and evidence."""

    code: str
    slug: str
    name: str
    confidence: str
    causal_rank: int
    summary: str
    evidence: list[EvidenceItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "slug": self.slug,
            "name": self.name,
            "confidence": self.confidence,
            "causal_rank": self.causal_rank,
            "summary": self.summary,
            "evidence": [item.to_dict() for item in self.evidence],
        }


@dataclass
class InstanceTrace:
    """Normalized offline representation of one SWE-bench instance's saved artifacts."""

    instance_id: str
    repo: str
    model: str = ""
    profile: str = ""
    max_turns: int = 0
    solver_rc: int | None = None
    solver_elapsed_sec: float = 0.0
    eval_elapsed_sec: float = 0.0
    patch_bytes: int = 0
    model_patch: str = ""
    touched_files: list[str] = field(default_factory=list)
    phases_seen: list[str] = field(default_factory=list)
    phase_first_line: dict[str, int] = field(default_factory=dict)
    cloud_osint_count: int = 0
    eval_evaluated: bool = False
    eval_exit_code: int | None = None
    eval_error: str | None = None
    resolved: bool = False
    f2p_total: int = 0
    f2p_passed: int = 0
    f2p_failed: list[str] = field(default_factory=list)
    f2p_missing: list[str] = field(default_factory=list)
    p2p_total: int = 0
    p2p_passed: int = 0
    p2p_failed: list[str] = field(default_factory=list)
    p2p_missing: list[str] = field(default_factory=list)
    error: str | None = None
    stdout_lines: list[str] = field(default_factory=list)
    stderr_lines: list[str] = field(default_factory=list)
    eval_lines: list[str] = field(default_factory=list)
    tool_events: list[ToolEvent] = field(default_factory=list)
    turn_count_observed: int = 0
    source_dir: str = ""
    phase_first_turn: dict[str, int] = field(default_factory=dict)
    solver_timed_out: bool = False
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None

    def to_dict(self, *, include_raw_logs: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "instance_id": self.instance_id,
            "repo": self.repo,
            "model": self.model,
            "profile": self.profile,
            "max_turns": self.max_turns,
            "solver_rc": self.solver_rc,
            "solver_timed_out": self.solver_timed_out,
            "solver_elapsed_sec": self.solver_elapsed_sec,
            "eval_elapsed_sec": self.eval_elapsed_sec,
            "patch_bytes": self.patch_bytes,
            "touched_files": list(self.touched_files),
            "phases_seen": list(self.phases_seen),
            "phase_first_line": dict(self.phase_first_line),
            "phase_first_turn": dict(self.phase_first_turn),
            "cloud_osint_count": self.cloud_osint_count,
            "eval_evaluated": self.eval_evaluated,
            "eval_exit_code": self.eval_exit_code,
            "eval_error": self.eval_error,
            "resolved": self.resolved,
            "f2p_total": self.f2p_total,
            "f2p_passed": self.f2p_passed,
            "f2p_failed": list(self.f2p_failed),
            "f2p_missing": list(self.f2p_missing),
            "p2p_total": self.p2p_total,
            "p2p_passed": self.p2p_passed,
            "p2p_failed": list(self.p2p_failed),
            "p2p_missing": list(self.p2p_missing),
            "error": self.error,
            "stdout_line_count": len(self.stdout_lines),
            "stderr_line_count": len(self.stderr_lines),
            "eval_line_count": len(self.eval_lines),
            "tool_events": [ev.to_dict() for ev in self.tool_events],
            "turn_count_observed": self.turn_count_observed,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "source_dir": self.source_dir,
        }
        if include_raw_logs:
            payload["model_patch"] = self.model_patch
            payload["stdout_lines"] = list(self.stdout_lines)
            payload["stderr_lines"] = list(self.stderr_lines)
            payload["eval_lines"] = list(self.eval_lines)
        return payload


@dataclass
class InstanceAutopsy:
    """Single-instance Duhem forensic classification result."""

    instance_id: str
    repo: str
    verdict: str
    subtag: str
    primary_pathology: str | None
    primary_slug: str | None
    pathologies: list[PathologyHit] = field(default_factory=list)
    infra_reasons: list[str] = field(default_factory=list)
    counterfactuals: dict[str, bool] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    trace_dir: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "repo": self.repo,
            "verdict": self.verdict,
            "subtag": self.subtag,
            "primary_pathology": self.primary_pathology,
            "primary_slug": self.primary_slug,
            "pathologies": [hit.to_dict() for hit in self.pathologies],
            "infra_reasons": list(self.infra_reasons),
            "counterfactuals": dict(self.counterfactuals),
            "metrics": dict(self.metrics),
            "trace_dir": self.trace_dir,
        }


@dataclass
class CohortReport:
    """Aggregated forensic attribution report for a cohort directory."""

    cohort_name: str
    cohort_dir: str
    total_instances: int
    verdict_counts: dict[str, int]
    resolved_subtags: dict[str, int]
    pathology_pareto: list[dict[str, Any]]
    per_repo: dict[str, dict[str, Any]]
    counterfactuals: dict[str, Any]
    autopsies: list[InstanceAutopsy] = field(default_factory=list)
    probe_suite: str | None = None
    probe_categories: dict[str, Any] = field(default_factory=dict)
    token_usage: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "cohort_name": self.cohort_name,
            "cohort_dir": self.cohort_dir,
            "total_instances": self.total_instances,
            "verdict_counts": dict(self.verdict_counts),
            "resolved_subtags": dict(self.resolved_subtags),
            "pathology_pareto": [dict(row) for row in self.pathology_pareto],
            "per_repo": {repo: dict(stats) for repo, stats in self.per_repo.items()},
            "counterfactuals": dict(self.counterfactuals),
            "probe_suite": self.probe_suite,
            "probe_categories": {
                cat: dict(stats) for cat, stats in self.probe_categories.items()
            },
            "token_usage": dict(self.token_usage) if self.token_usage is not None else None,
            "autopsies": [a.to_dict() for a in self.autopsies],
        }
