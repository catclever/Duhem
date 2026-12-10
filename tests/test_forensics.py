"""
Comprehensive stdlib `unittest` suite for Duhem Layer 1 Offline Trajectory Forensics.

Runs strictly on Python 3.9+ stdlib without installing `modal` or `pyarrow`.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from duhem.forensics import (
    PATHOLOGY_SPECS,
    AttributionVerdict,
    InstanceTrace,
    ResolvedSubtag,
    analyze_cohort,
    classify_instance,
    compare_cohorts,
    discover_instance_dirs,
    load_cohort_traces,
    render_cohort_markdown,
    render_comparison_markdown,
)
from duhem.forensics import cli as forensics_cli


def _write_instance_fixture(
    inst_dir: Path,
    *,
    instance_id: str,
    repo: str = "django/django",
    model: str = "hy4",
    profile: str = "default",
    max_turns: int = 120,
    solver_rc: int | None = 0,
    solver_elapsed_sec: float = 42.0,
    eval_elapsed_sec: float = 12.0,
    model_patch: str = "",
    stdout: str = "",
    stderr: str = "",
    eval_output: str = "",
    resolved: bool = False,
    eval_evaluated: bool = True,
    eval_exit_code: int | None = 0,
    eval_error: str | None = None,
    f2p_total: int = 1,
    f2p_passed: int = 0,
    f2p_failed: list[str] | None = None,
    f2p_missing: list[str] | None = None,
    p2p_total: int = 2,
    p2p_passed: int = 2,
    p2p_failed: list[str] | None = None,
    p2p_missing: list[str] | None = None,
    phases_seen: list[str] | None = None,
    cloud_osint_count: int = 0,
    error: str | None = None,
    summary_filename: str | None = "summary.json",
) -> Path:
    inst_dir.mkdir(parents=True, exist_ok=True)
    if stdout:
        (inst_dir / "enginedge_stdout.log").write_text(stdout, encoding="utf-8")
    if stderr:
        (inst_dir / "enginedge_stderr.log").write_text(stderr, encoding="utf-8")
    if eval_output:
        (inst_dir / "eval_output.log").write_text(eval_output, encoding="utf-8")
    if model_patch:
        (inst_dir / "model.patch").write_text(model_patch, encoding="utf-8")

    if summary_filename is not None:
        summary: dict[str, Any] = {
            "instance_id": instance_id,
            "repo": repo,
            "model": model,
            "profile": profile,
            "max_turns": max_turns,
            "solver_rc": solver_rc,
            "solver_elapsed_sec": solver_elapsed_sec,
            "eval_elapsed_sec": eval_elapsed_sec,
            "patch_bytes": len(model_patch),
            "audit": {
                "phases_seen": phases_seen if phases_seen is not None else [],
                "cloud_osint_hits": [],
                "cloud_osint_count": cloud_osint_count,
            },
            "eval_summary": {
                "evaluated": eval_evaluated,
                "exit_code": eval_exit_code,
                "runner_exit_zero": eval_exit_code == 0,
                "fail_to_pass": {
                    "total": f2p_total,
                    "passed": f2p_passed,
                    "failed": f2p_failed if f2p_failed is not None else ([] if resolved else ["test_target"]),
                    "missing": f2p_missing if f2p_missing is not None else [],
                },
                "pass_to_pass": {
                    "total": p2p_total,
                    "passed": p2p_passed,
                    "failed": p2p_failed if p2p_failed is not None else [],
                    "missing": p2p_missing if p2p_missing is not None else [],
                },
                "resolved": resolved,
            },
            "resolved": resolved,
            "error": error,
        }
        if eval_error is not None:
            summary["eval_summary"]["eval_error"] = eval_error
        (inst_dir / summary_filename).write_text(
            json.dumps(summary, indent=2), encoding="utf-8"
        )
    return inst_dir


_VALID_PATCH = (
    "diff --git a/django/db/models/query.py b/django/db/models/query.py\n"
    "--- a/django/db/models/query.py\n"
    "+++ b/django/db/models/query.py\n"
    "@@ -10,1 +10,2 @@\n"
    "-    return None\n"
    "+    return True\n"
)


class LoaderLayoutTests(unittest.TestCase):
    def test_discovers_all_three_layouts_and_fallback_without_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Standard batch layout: <cohort>/instances/<iid>/summary.json
            batch_dir = root / "batch_a"
            batch_dir.mkdir()
            (batch_dir / "batch_summary.json").write_text(
                json.dumps({"batch_name": "batch_a", "model": "hy4", "profile": "default"}),
                encoding="utf-8",
            )
            (batch_dir / "forensics_summary.json").write_text("{}", encoding="utf-8")
            _write_instance_fixture(
                batch_dir / "instances" / "sympy__sympy-12481",
                instance_id="sympy__sympy-12481",
                repo="sympy/sympy",
                resolved=True,
                f2p_passed=1,
                f2p_failed=[],
                model_patch=_VALID_PATCH,
            )
            _write_instance_fixture(
                batch_dir / "instances" / "django__django-11099",
                instance_id="django__django-11099",
                repo="django/django",
                resolved=False,
                model_patch=_VALID_PATCH,
            )
            # Artifact-only fallback without summary.json
            _write_instance_fixture(
                batch_dir / "instances" / "scikit-learn__scikit-learn-13496",
                instance_id="scikit-learn__scikit-learn-13496",
                model_patch=_VALID_PATCH,
                stdout="Phase 1/3 [:locate]\nPhase 3/3 [:patch_and_verify]\n",
                summary_filename=None,
            )

            dirs = discover_instance_dirs(batch_dir)
            self.assertEqual(
                [d.name for d in dirs],
                [
                    "django__django-11099",
                    "scikit-learn__scikit-learn-13496",
                    "sympy__sympy-12481",
                ],
            )
            traces = load_cohort_traces(batch_dir)
            self.assertEqual(
                [t.instance_id for t in traces],
                [
                    "django__django-11099",
                    "scikit-learn__scikit-learn-13496",
                    "sympy__sympy-12481",
                ],
            )
            self.assertEqual(traces[1].repo, "scikit-learn/scikit-learn")
            self.assertEqual(traces[1].model, "hy4")

            # 2. Legacy flat cohort layout: <cohort>/<iid>/summary.json or canary_summary.json
            legacy_dir = root / "ds-24"
            _write_instance_fixture(
                legacy_dir / "psf__requests-2148",
                instance_id="psf__requests-2148",
                repo="psf/requests",
                summary_filename="canary_summary.json",
            )
            _write_instance_fixture(
                legacy_dir / "astropy__astropy-8872",
                instance_id="astropy__astropy-8872",
                repo="astropy/astropy",
                summary_filename="summary.json",
            )
            legacy_traces = load_cohort_traces(legacy_dir)
            self.assertEqual(
                [t.instance_id for t in legacy_traces],
                ["astropy__astropy-8872", "psf__requests-2148"],
            )

            # 3. Single-canary directory: <canary_dir>/canary_summary.json
            canary_dir = root / "single_canary"
            _write_instance_fixture(
                canary_dir,
                instance_id="pallets__flask-5014",
                repo="pallets/flask",
                resolved=True,
                f2p_passed=1,
                f2p_failed=[],
                model_patch=_VALID_PATCH,
                summary_filename="canary_summary.json",
            )
            canary_traces = load_cohort_traces(canary_dir)
            self.assertEqual(len(canary_traces), 1)
            self.assertEqual(canary_traces[0].instance_id, "pallets__flask-5014")


class ResolvedAndInfraGateTests(unittest.TestCase):
    def test_resolved_clean_pass_and_timeout_salvaged_pass(self) -> None:
        clean = InstanceTrace(
            instance_id="django__django-1",
            repo="django/django",
            resolved=True,
            solver_rc=0,
            patch_bytes=120,
        )
        autopsy_clean = classify_instance(clean)
        self.assertEqual(autopsy_clean.verdict, AttributionVerdict.RESOLVED.value)
        self.assertEqual(autopsy_clean.subtag, ResolvedSubtag.clean_pass.value)
        self.assertIsNone(autopsy_clean.primary_pathology)
        self.assertFalse(autopsy_clean.counterfactuals["timeout_with_nonempty_patch"])

        salvaged = InstanceTrace(
            instance_id="pydata__xarray-4629",
            repo="pydata/xarray",
            resolved=True,
            solver_rc=124,
            patch_bytes=184,
        )
        autopsy_salvaged = classify_instance(salvaged)
        self.assertEqual(autopsy_salvaged.verdict, AttributionVerdict.RESOLVED.value)
        self.assertEqual(
            autopsy_salvaged.subtag, ResolvedSubtag.timeout_salvaged_pass.value
        )

    def test_infra_fault_ws_binary_eval_and_patch_apply_not_misclassified(self) -> None:
        # 1. WebSocket / HTTP 502 transport drop
        ws_trace = InstanceTrace(
            instance_id="sympy__sympy-1",
            repo="sympy/sympy",
            solver_rc=1,
            stderr_lines=[
                "Connecting to DALEMBERT_WS_URL...",
                "tokio-tungstenite error: HTTP 502 Bad Gateway during handshake",
            ],
        )
        ws_autopsy = classify_instance(ws_trace)
        self.assertEqual(ws_autopsy.verdict, AttributionVerdict.INFRA_FAULT.value)
        self.assertEqual(ws_autopsy.subtag, "infra_ws_or_transport")

        # 2. BinaryCompatibilityError
        bin_trace = InstanceTrace(
            instance_id="django__django-2",
            repo="django/django",
            error="BinaryCompatibilityError: enginedge --version failed inside image (rc=1)",
        )
        bin_autopsy = classify_instance(bin_trace)
        self.assertEqual(bin_autopsy.verdict, AttributionVerdict.INFRA_FAULT.value)
        self.assertEqual(bin_autopsy.subtag, "infra_binary_or_sandbox")

        # 3. Clean eval sandbox timeout
        eval_to_trace = InstanceTrace(
            instance_id="psf__requests-1921",
            repo="psf/requests",
            patch_bytes=50,
            eval_evaluated=True,
            eval_exit_code=124,
            eval_error="TimeoutError()",
        )
        eval_to_autopsy = classify_instance(eval_to_trace)
        self.assertEqual(eval_to_autopsy.verdict, AttributionVerdict.INFRA_FAULT.value)
        self.assertEqual(eval_to_autopsy.subtag, "infra_eval_error")

        # 4. Negative guard: git apply failure in eval_output.log MUST be P4, NOT INFRA_FAULT
        bad_patch_trace = InstanceTrace(
            instance_id="django__django-3",
            repo="django/django",
            solver_rc=0,
            patch_bytes=80,
            phases_seen=["locate", "reproduce", "patch_and_verify"],
            eval_evaluated=False,
            eval_exit_code=1,
            eval_lines=[
                "Checking patch django/db/models/query.py...",
                "error: patch failed: django/db/models/query.py:10",
                "Hunk #1 FAILED at 10.",
                "error: django/db/models/query.py: patch does not apply",
            ],
            stdout_lines=[
                "Phase 1/3 [:locate]",
                "Phase 2/3 [:reproduce]",
                "Phase 3/3 [:patch_and_verify]",
                '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest tests/test_q.py"}}',
            ],
        )
        bad_patch_autopsy = classify_instance(bad_patch_trace)
        self.assertEqual(
            bad_patch_autopsy.verdict, AttributionVerdict.AUXILIARY_PATHOLOGY.value
        )
        self.assertEqual(bad_patch_autopsy.primary_pathology, "P4")

        # 5. Negative guard: HTTP 500 inside psf/requests unit test eval_output.log is NOT infra
        req_test_trace = InstanceTrace(
            instance_id="psf__requests-5414",
            repo="psf/requests",
            solver_rc=0,
            patch_bytes=len(_VALID_PATCH),
            model_patch=_VALID_PATCH,
            phases_seen=["locate", "reproduce", "patch_and_verify"],
            eval_evaluated=True,
            eval_exit_code=1,
            f2p_total=1,
            f2p_passed=0,
            f2p_failed=["tests/test_requests.py::test_http_500"],
            eval_lines=["FAILED tests/test_requests.py::test_http_500 - HTTP 500 expected"],
            stdout_lines=[
                "Phase 1/3 [:locate]",
                "Phase 2/3 [:reproduce]",
                "Phase 3/3 [:patch_and_verify]",
                '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest tests/test_requests.py"}}',
            ],
        )
        req_autopsy = classify_instance(req_test_trace)
        self.assertEqual(req_autopsy.verdict, AttributionVerdict.CORE_REASONING_MISS.value)


    def test_upstream_429_llm_api_failure_is_classified_as_infra_fault(self) -> None:
        trace = InstanceTrace(
            instance_id="astropy__astropy-14309",
            repo="astropy/astropy",
            resolved=False,
            solver_rc=1,
            phases_seen=["locate"],
            stderr_lines=[
                "Error: LLM API Failure - API request failed with status 429",
                "Error: Agent execution failed: Error: LLM API Failure - API request failed with status 429",
            ],
        )
        autopsy = classify_instance(trace)
        self.assertEqual(autopsy.verdict, AttributionVerdict.INFRA_FAULT.value)
        self.assertEqual(autopsy.subtag, "infra_ws_or_transport")
        self.assertEqual(autopsy.pathologies, [])


class PathologyClassifiersAndPrecedenceTests(unittest.TestCase):
    def test_p1_phase_funnel_stall_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Never enters patch_and_verify
            d1 = _write_instance_fixture(
                Path(tmp) / "p1_never",
                instance_id="django__django-101",
                stdout="Phase 1/3 [:locate]\nPhase 2/3 [:reproduce]\n",
                phases_seen=["locate", "reproduce"],
                solver_rc=124,
                model_patch="",
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertEqual(a1.primary_pathology, "P1")
            self.assertTrue(a1.verdict == AttributionVerdict.AUXILIARY_PATHOLOGY.value)

            # Enters patch_and_verify late (>75% max_turns) and times out with patch -> counterfactual
            d2 = _write_instance_fixture(
                Path(tmp) / "p1_late_turn",
                instance_id="django__django-102",
                max_turns=100,
                solver_rc=124,
                model_patch=_VALID_PATCH,
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                stdout=(
                    "[Turn 5/100] Phase 1/3 [:locate]\n"
                    "[Turn 40/100] Phase 2/3 [:reproduce]\n"
                    "[Turn 85/100] Phase 3/3 [:patch_and_verify]\n"
                    '{"type": "tool_call", "tool": "bash", "args": {"command": "python ./tests/runtests.py"}}\n'
                ),
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertEqual(a2.primary_pathology, "P1")
            self.assertTrue(a2.counterfactuals["timeout_with_nonempty_patch"])
            self.assertTrue(a2.counterfactuals["salvage_candidate"])

    def test_p2_action_observation_loop_consecutive_window_and_oscillation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. >=3 consecutive identical tool calls
            d1 = _write_instance_fixture(
                Path(tmp) / "p2_consec",
                instance_id="sympy__sympy-201",
                model_patch=_VALID_PATCH,
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    '{"type": "tool_call", "tool": "read_file", "args": {"path": "sympy/core/mul.py"}}\n'
                    '{"type": "tool_call", "tool": "read_file", "args": {"path": "sympy/core/mul.py"}}\n'
                    '{"type": "tool_call", "tool": "read_file", "args": {"path": "sympy/core/mul.py"}}\n'
                    "Phase 3/3 [:patch_and_verify]\n"
                    '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest sympy/core/tests/test_mul.py"}}\n'
                ),
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertEqual(a1.primary_pathology, "P2")

            # 2. Edit-revert oscillation (>=2 cycles)
            d2 = _write_instance_fixture(
                Path(tmp) / "p2_osc",
                instance_id="sympy__sympy-202",
                model_patch=_VALID_PATCH,
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    "Phase 3/3 [:patch_and_verify]\n"
                    "tool_call: edit_file path=sympy/core/mul.py\n"
                    "tool_call: bash cmd='git checkout -- sympy/core/mul.py'\n"
                    "tool_call: edit_file path=sympy/core/mul.py\n"
                    "tool_call: bash cmd='git checkout -- sympy/core/mul.py'\n"
                    "tool_call: bash cmd='python bin/test sympy/core/tests/test_mul.py'\n"
                ),
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertEqual(a2.primary_pathology, "P2")

    def test_p3_tool_policy_mask_friction_and_cloud_osint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d1 = _write_instance_fixture(
                Path(tmp) / "p3_policy",
                instance_id="pylint-dev__pylint-301",
                model_patch="",
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                cloud_osint_count=1,
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    '{"type": "tool_call", "tool": "github_code_search", "args": {"query": "foo"}}\n'
                    '{"type": "tool_call", "tool": "edit_file", "args": {"path": "pylint/lint.py"}}\n'
                    '{"type": "tool_result", "tool": "edit_file", "rejected": true, "reason": "Write tool masked: not allowed in locate stage"}\n'
                    "Phase 3/3 [:patch_and_verify]\n"
                ),
                stderr="Policy engine blocked command: policy weight 90 exceeds max weight 75\n",
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertEqual(a1.verdict, AttributionVerdict.AUXILIARY_PATHOLOGY.value)
            self.assertEqual(a1.primary_pathology, "P3")
            # Negative guard: rejected write call should NOT spuriously fire P4
            hit_codes = {h.code for h in a1.pathologies}
            self.assertNotIn("P4", hit_codes)

    def test_p4_edit_and_ast_malformation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # SyntaxError in eval_output + AST failure in solver
            d1 = _write_instance_fixture(
                Path(tmp) / "p4_syntax",
                instance_id="astropy__astropy-401",
                model_patch=_VALID_PATCH,
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    "Phase 2/3 [:reproduce]\n"
                    "Phase 3/3 [:patch_and_verify]\n"
                    "replace_symbol failed: AST parse error on astropy/units/core.py\n"
                    '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest astropy/units/tests/test_core.py"}}\n'
                ),
                eval_output="E   SyntaxError: invalid syntax (core.py, line 42)\n",
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertEqual(a1.primary_pathology, "P4")

            # Non-rejected edit call yielding empty patch
            d2 = _write_instance_fixture(
                Path(tmp) / "p4_empty",
                instance_id="astropy__astropy-402",
                model_patch="",
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    "Phase 3/3 [:patch_and_verify]\n"
                    '{"type": "tool_call", "tool": "edit_file", "args": {"path": "astropy/units/core.py"}}\n'
                ),
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertEqual(a2.primary_pathology, "P4")

    def test_p5_verification_blindness_skip_and_unresolved_env_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Skipped running tests in patch_and_verify and exited 0
            d1 = _write_instance_fixture(
                Path(tmp) / "p5_skip",
                instance_id="matplotlib__matplotlib-501",
                model_patch=_VALID_PATCH,
                solver_rc=0,
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    "Phase 2/3 [:reproduce]\n"
                    "Phase 3/3 [:patch_and_verify]\n"
                    '{"type": "tool_call", "tool": "edit_file", "args": {"path": "lib/matplotlib/axes.py"}}\n'
                ),
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertEqual(a1.primary_pathology, "P5")

            # 2. Ran pytest in patch_and_verify, hit ImportError/DeprecationWarning, never re-ran cleanly
            d2 = _write_instance_fixture(
                Path(tmp) / "p5_env_err",
                instance_id="astropy__astropy-8872",
                repo="astropy/astropy",
                model_patch=_VALID_PATCH,
                solver_rc=0,
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    "Phase 2/3 [:reproduce]\n"
                    "Phase 3/3 [:patch_and_verify]\n"
                    '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest astropy/units/tests/test_quantity.py"}}\n'
                    "DeprecationWarning: distutils Version classes are deprecated (enable_deprecations_as_exceptions)\n"
                    "collected 0 items / 2 errors\n"
                ),
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertEqual(a2.primary_pathology, "P5")

    def test_p6_collateral_regression_and_overreach_and_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. F2P 100% fixed, P2P regressed
            d1 = _write_instance_fixture(
                Path(tmp) / "p6_p2p",
                instance_id="django__django-601",
                model_patch=_VALID_PATCH,
                solver_rc=0,
                f2p_total=2,
                f2p_passed=2,
                f2p_failed=[],
                p2p_total=10,
                p2p_passed=8,
                p2p_failed=["test_other_1", "test_other_2"],
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    "Phase 2/3 [:reproduce]\n"
                    "Phase 3/3 [:patch_and_verify]\n"
                    '{"type": "tool_call", "tool": "bash", "args": {"command": "python ./tests/runtests.py auth_tests"}}\n'
                    "Ran 12 tests in 0.1s\nOK\n"
                ),
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertEqual(a1.verdict, AttributionVerdict.AUXILIARY_PATHOLOGY.value)
            self.assertEqual(a1.primary_pathology, "P6")
            self.assertTrue(a1.counterfactuals["f2p_100pct_fixed"])
            self.assertTrue(a1.counterfactuals["salvage_candidate"])

            # 2. >=6 touched files with stray repro script
            big_patch = "\n".join(
                f"diff --git a/pkg/mod_{i}.py b/pkg/mod_{i}.py\n+++ b/pkg/mod_{i}.py\n@@ -1 +1 @@\n+x=1"
                for i in range(6)
            ) + "\ndiff --git a/reproduce_bug.py b/reproduce_bug.py\n+++ b/reproduce_bug.py\n@@ -0,0 +1 @@\n+print(1)\n"
            d2 = _write_instance_fixture(
                Path(tmp) / "p6_stray",
                instance_id="django__django-602",
                model_patch=big_patch,
                solver_rc=0,
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    "Phase 2/3 [:reproduce]\n"
                    "Phase 3/3 [:patch_and_verify]\n"
                    '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest tests/test_x.py"}}\n'
                    "5 passed in 0.2s\n"
                ),
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertEqual(a2.primary_pathology, "P6")

    def test_causal_precedence_selects_p3_over_p2_and_p1(self) -> None:
        # Verify causal rank ordering matches spec: P3 < P2 < P4 < P1 < P5 < P6
        ranks = [PATHOLOGY_SPECS[c].causal_rank for c in ("P3", "P2", "P4", "P1", "P5", "P6")]
        self.assertEqual(ranks, [1, 2, 3, 4, 5, 6])

        with tempfile.TemporaryDirectory() as tmp:
            d = _write_instance_fixture(
                Path(tmp) / "multi",
                instance_id="sphinx-doc__sphinx-701",
                repo="sphinx-doc/sphinx",
                solver_rc=124,
                model_patch="",
                phases_seen=["locate"],
                cloud_osint_count=0,
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    '{"type": "tool_call", "tool": "edit_file", "args": {"path": "sphinx/ext.py"}}\n'
                    '{"type": "tool_result", "tool": "edit_file", "rejected": true, "reason": "not allowed in locate"}\n'
                    '{"type": "tool_call", "tool": "read_file", "args": {"path": "sphinx/ext.py"}}\n'
                    '{"type": "tool_call", "tool": "read_file", "args": {"path": "sphinx/ext.py"}}\n'
                    '{"type": "tool_call", "tool": "read_file", "args": {"path": "sphinx/ext.py"}}\n'
                ),
            )
            autopsy = classify_instance(load_cohort_traces(d)[0])
            self.assertEqual(autopsy.verdict, AttributionVerdict.AUXILIARY_PATHOLOGY.value)
            self.assertEqual(autopsy.primary_pathology, "P3")
            self.assertEqual(autopsy.primary_slug, "tool_policy_or_mask_friction")
            self.assertEqual([h.code for h in autopsy.pathologies], ["P3", "P2", "P1"])

    def test_core_reasoning_miss_when_clean_run_fails_f2p(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = _write_instance_fixture(
                Path(tmp) / "core_miss",
                instance_id="pytest-dev__pytest-801",
                repo="pytest-dev/pytest",
                solver_rc=0,
                model_patch=_VALID_PATCH,
                phases_seen=["locate", "reproduce", "patch_and_verify"],
                f2p_total=1,
                f2p_passed=0,
                f2p_failed=["testing/test_bug.py::test_fix"],
                p2p_total=5,
                p2p_passed=5,
                p2p_failed=[],
                stdout=(
                    "Phase 1/3 [:locate]\n"
                    '{"type": "tool_call", "tool": "read_file", "args": {"path": "src/_pytest/main.py"}}\n'
                    "Phase 2/3 [:reproduce]\n"
                    '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest testing/test_bug.py"}}\n'
                    "Phase 3/3 [:patch_and_verify]\n"
                    '{"type": "tool_call", "tool": "edit_file", "args": {"path": "src/_pytest/main.py"}}\n'
                    '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest testing/test_bug.py"}}\n'
                    "1 passed in 0.15s\n"
                ),
            )
            autopsy = classify_instance(load_cohort_traces(d)[0])
            self.assertEqual(
                autopsy.verdict, AttributionVerdict.CORE_REASONING_MISS.value
            )
            self.assertEqual(autopsy.subtag, "core_reasoning_miss")
            self.assertIsNone(autopsy.primary_pathology)
            self.assertEqual(autopsy.pathologies, [])


class ReporterAndCLITests(unittest.TestCase):
    def _build_cohort(self, cohort_dir: Path, *, improved: bool = False) -> None:
        inst_root = cohort_dir / "instances"
        # 1. RESOLVED
        _write_instance_fixture(
            inst_root / "django__django-11099",
            instance_id="django__django-11099",
            repo="django/django",
            resolved=True,
            f2p_total=1,
            f2p_passed=1,
            f2p_failed=[],
            model_patch=_VALID_PATCH,
            phases_seen=["locate", "reproduce", "patch_and_verify"],
        )
        # 2. INFRA_FAULT or RESOLVED (if improved)
        _write_instance_fixture(
            inst_root / "psf__requests-2148",
            instance_id="psf__requests-2148",
            repo="psf/requests",
            resolved=improved,
            f2p_total=1,
            f2p_passed=1 if improved else 0,
            f2p_failed=[] if improved else ["tests/test_requests.py::test_err"],
            solver_rc=0 if improved else 1,
            model_patch=_VALID_PATCH if improved else "",
            stderr="" if improved else "tokio-tungstenite websocket handshake failed HTTP 502\n",
            phases_seen=["locate", "reproduce", "patch_and_verify"] if improved else [],
        )
        # 3. AUXILIARY_PATHOLOGY (P1 or CORE_REASONING_MISS if improved)
        _write_instance_fixture(
            inst_root / "sympy__sympy-12481",
            instance_id="sympy__sympy-12481",
            repo="sympy/sympy",
            resolved=False,
            solver_rc=0 if improved else 124,
            model_patch=_VALID_PATCH if improved else "",
            phases_seen=["locate", "reproduce", "patch_and_verify"] if improved else ["locate"],
            stdout=(
                "Phase 1/3 [:locate]\nPhase 2/3 [:reproduce]\nPhase 3/3 [:patch_and_verify]\n"
                '{"type": "tool_call", "tool": "bash", "args": {"command": "python bin/test"}}\n'
                "1 passed\n"
                if improved
                else "Phase 1/3 [:locate]\n"
            ),
        )
        # 4. P6 counterfactual
        _write_instance_fixture(
            inst_root / "astropy__astropy-8872",
            instance_id="astropy__astropy-8872",
            repo="astropy/astropy",
            resolved=False,
            f2p_total=1,
            f2p_passed=1,
            f2p_failed=[],
            p2p_total=5,
            p2p_passed=4,
            p2p_failed=["astropy/units/tests/test_quantity.py::test_p2p"],
            model_patch=_VALID_PATCH,
            phases_seen=["locate", "reproduce", "patch_and_verify"],
            stdout=(
                "Phase 1/3 [:locate]\nPhase 3/3 [:patch_and_verify]\n"
                '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest astropy/units/tests/test_quantity.py"}}\n'
            ),
        )

    def test_cli_analyze_compare_and_inspect_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cohort_v1 = root / "hy4-v1"
            cohort_v3 = root / "hy4-v3"
            self._build_cohort(cohort_v1, improved=False)
            self._build_cohort(cohort_v3, improved=True)

            # 1. analyze
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc_analyze = forensics_cli.main(["analyze", str(cohort_v1)])
            self.assertEqual(rc_analyze, 0)
            md_path = cohort_v1 / "FORENSICS_REPORT.md"
            json_path = cohort_v1 / "forensics_summary.json"
            self.assertTrue(md_path.is_file())
            self.assertTrue(json_path.is_file())

            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("Duhem 4-Bucket Attribution", md_text)
            self.assertIn("6-Pathology Pareto Table", md_text)
            self.assertIn("Counterfactual Low-Hanging Fruit", md_text)

            summary_data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(summary_data["total_instances"], 4)
            self.assertEqual(summary_data["verdict_counts"]["RESOLVED"], 1)
            self.assertEqual(summary_data["verdict_counts"]["INFRA_FAULT"], 1)
            self.assertEqual(summary_data["verdict_counts"]["AUXILIARY_PATHOLOGY"], 2)
            self.assertEqual(summary_data["counterfactuals"]["f2p_100pct_fixed_count"], 1)

            # 2. compare
            cmp_md_out = root / "COMPARE.md"
            cmp_json_out = root / "compare.json"
            cmp_buf = io.StringIO()
            with contextlib.redirect_stdout(cmp_buf):
                rc_cmp = forensics_cli.main(
                    [
                        "compare",
                        str(cohort_v1),
                        str(cohort_v3),
                        "--out",
                        str(cmp_md_out),
                        "--out-json",
                        str(cmp_json_out),
                    ]
                )
            self.assertEqual(rc_cmp, 0)
            self.assertTrue(cmp_md_out.is_file())
            self.assertTrue(cmp_json_out.is_file())
            cmp_data = json.loads(cmp_json_out.read_text(encoding="utf-8"))
            self.assertEqual(cmp_data["deltas"]["verdict_deltas"]["RESOLVED"], 1)
            self.assertIn("Cross-Cohort Forensics Comparison", cmp_buf.getvalue())

            # Direct helper sanity
            comp_direct = compare_cohorts([cohort_v1, cohort_v3])
            self.assertIn("Behavioral Pathology Shift", render_comparison_markdown(comp_direct))
            rep_direct = analyze_cohort(cohort_v1)
            self.assertIn("Per-Instance Autopsy Table", render_cohort_markdown(rep_direct))

            # 3. inspect (Markdown and JSON + missing instance error)
            insp_buf = io.StringIO()
            with contextlib.redirect_stdout(insp_buf):
                rc_insp = forensics_cli.main(
                    ["inspect", str(cohort_v1), "--instance-id", "astropy__astropy-8872"]
                )
            self.assertEqual(rc_insp, 0)
            self.assertIn("AUXILIARY_PATHOLOGY", insp_buf.getvalue())
            self.assertIn("P6", insp_buf.getvalue())

            insp_json_buf = io.StringIO()
            with contextlib.redirect_stdout(insp_json_buf):
                rc_insp_json = forensics_cli.main(
                    [
                        "inspect",
                        str(cohort_v1),
                        "--instance-id",
                        "astropy__astropy-8872",
                        "--json",
                    ]
                )
            self.assertEqual(rc_insp_json, 0)
            insp_payload = json.loads(insp_json_buf.read_text() if hasattr(insp_json_buf, "read_text") else insp_json_buf.getvalue())
            self.assertEqual(insp_payload["autopsy"]["primary_pathology"], "P6")

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_missing = forensics_cli.main(
                    ["inspect", str(cohort_v1), "--instance-id", "nonexistent__id-999"]
                )
            self.assertEqual(rc_missing, 1)
            self.assertIn("not found", err_buf.getvalue())


class V2CalibrationRegressionTests(unittest.TestCase):
    def test_enginedge_v3_tool_call_result_parsing_canonical_args_and_turns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stderr = "\n".join(
                [
                    "/usr/local/bin/enginedge: /lib/x86_64-linux-gnu/libc.so.6: weak version `GLIBC_2.39' not found (required by /usr/local/bin/enginedge)",
                    "Phase 1/3 [:locate]",
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"pkg/mod.py\\", \\"start_line\\": 1, \\"end_line\\": 50}","tool":"read_file"}',
                    '✔️ [Tool Result] {"result":"{\\"content\\":\\"raise ValueError(\\\\\\"not allowed in locate: access denied and rejected\\\\\\")\\"}","tool":"read_file"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"pkg/mod.py\\", \\"start_line\\": 51, \\"end_line\\": 100}","tool":"read_file"}',
                    '✔️ [Tool Result] {"result":"{\\"content\\":\\"def ok(): return True\\"}","tool":"read_file"}',
                    "Phase 3/3 [:patch_and_verify]",
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"pytest tests/test_mod.py\\"}","tool":"run_verification"}',
                    '✔️ [Tool Result] {"result":"Error: Security policy rejected: Forbidden shell metacharacter \';\' strictly blocked by policy","tool":"run_verification"}',
                ]
            )
            d = _write_instance_fixture(
                Path(tmp) / "v3_parse",
                instance_id="django__django-9001",
                model_patch=_VALID_PATCH,
                stderr=stderr,
            )
            trace = load_cohort_traces(d)[0]
            # Only 3 [Tool Call] lines -> never duplicated by [Tool Result]
            self.assertEqual(len(trace.tool_events), 3)
            self.assertEqual(trace.turn_count_observed, 3)
            self.assertEqual(trace.phase_first_turn.get("locate"), 1)
            self.assertEqual(trace.phase_first_turn.get("patch_and_verify"), 3)
            # read_file returning source code with "denied"/"rejected" is NOT rejected
            self.assertFalse(trace.tool_events[0].rejected)
            self.assertFalse(trace.tool_events[1].rejected)
            # Distinct canonical_args for different line ranges
            self.assertEqual(trace.tool_events[0].target, "pkg/mod.py")
            self.assertEqual(trace.tool_events[1].target, "pkg/mod.py")
            self.assertNotEqual(
                trace.tool_events[0].canonical_args,
                trace.tool_events[1].canonical_args,
            )
            # Real policy rejection marks preceding run_verification as rejected
            self.assertTrue(trace.tool_events[2].rejected)
            self.assertIn("Security policy rejected", trace.tool_events[2].rejection_reason)

    def test_infra_fault_skips_tool_payloads_weak_glibc_and_detects_httpbin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Benign weak GLIBC warning + "broken pipe" inside [Tool Result] / [Thought] -> NOT INFRA_FAULT
            stderr = "\n".join(
                [
                    "/usr/local/bin/enginedge: /lib/x86_64-linux-gnu/libc.so.6: weak version `GLIBC_2.39' not found (required by /usr/local/bin/enginedge)",
                    "Phase 1/3 [:locate]",
                    "💭 [Thought] Checking broken pipe and HTTP 502 error handling in code.",
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"git log -n 3 --grep=pipe\\"}","tool":"run_verification"}',
                    '✔️ [Tool Result] {"result":"{\\"stdout\\":\\"fix broken pipe error\\"}","tool":"run_verification"}',
                    "Phase 3/3 [:patch_and_verify]",
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"pkg/a.py\\", \\"old_string\\": \\"a\\", \\"new_string\\": \\"b\\"}","tool":"edit_file"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"pytest tests/test_a.py\\"}","tool":"run_verification"}',
                    '✔️ [Tool Result] {"result":"{\\"stdout\\":\\"1 passed in 0.1s\\"}","tool":"run_verification"}',
                ]
            )
            d1 = _write_instance_fixture(
                Path(tmp) / "no_false_infra",
                instance_id="sphinx-doc__sphinx-9001",
                repo="sphinx-doc/sphinx",
                model_patch=_VALID_PATCH,
                stderr=stderr,
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertEqual(a1.verdict, AttributionVerdict.CORE_REASONING_MISS.value)

            # 2. Upstream httpbin external network eval failure -> INFRA_FAULT (infra_upstream_external_network)
            d2 = _write_instance_fixture(
                Path(tmp) / "httpbin_infra",
                instance_id="psf__requests-1766",
                repo="psf/requests",
                model_patch=_VALID_PATCH,
                p2p_total=79,
                p2p_passed=45,
                p2p_failed=[
                    f"test_requests.py::RequestsTestCase::test_HTTP_200_OK_{i}"
                    for i in range(12)
                ],
                eval_output="ConnectionError: HTTPConnectionPool(host='httpbin.org', port=80): NewConnectionError\n",
                stderr="Phase 1/3 [:locate]\nPhase 3/3 [:patch_and_verify]\n",
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertEqual(a2.verdict, AttributionVerdict.INFRA_FAULT.value)
            self.assertEqual(a2.subtag, "infra_upstream_external_network")
            self.assertTrue(any("SWE-bench#701" in r for r in a2.infra_reasons))

    def test_p4_excludes_read_only_tool_results_and_zero_edit_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. SyntaxError inside read_file result on edited run -> NOT P4
            stderr_ro = "\n".join(
                [
                    "Phase 1/3 [:locate]",
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"pkg/parser.py\\"}","tool":"read_file"}',
                    '✔️ [Tool Result] {"result":"{\\"content\\":\\"except (SyntaxError, IndentationError): pass\\"}","tool":"read_file"}',
                    "Phase 3/3 [:patch_and_verify]",
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"pkg/parser.py\\", \\"old_string\\": \\"x\\", \\"new_string\\": \\"y\\"}","tool":"edit_file"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"pytest tests/test_parser.py\\"}","tool":"run_verification"}',
                    '✔️ [Tool Result] {"result":"{\\"stdout\\":\\"2 passed in 0.1s\\"}","tool":"run_verification"}',
                ]
            )
            d1 = _write_instance_fixture(
                Path(tmp) / "p4_ro",
                instance_id="pylint-dev__pylint-9001",
                repo="pylint-dev/pylint",
                model_patch=_VALID_PATCH,
                stderr=stderr_ro,
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertNotIn("P4", {h.code for h in a1.pathologies})

            # 2. Real SyntaxError in run_verification result after edit -> P4
            stderr_real = "\n".join(
                [
                    "Phase 1/3 [:locate]",
                    "Phase 3/3 [:patch_and_verify]",
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"pkg/parser.py\\", \\"old_string\\": \\"x\\", \\"new_string\\": \\"def broken(:\\"}","tool":"edit_file"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"pytest tests/test_parser.py\\"}","tool":"run_verification"}',
                    '✔️ [Tool Result] {"result":"{\\"stderr\\":\\"SyntaxError: invalid syntax\\"}","tool":"run_verification"}',
                ]
            )
            d2 = _write_instance_fixture(
                Path(tmp) / "p4_real",
                instance_id="pylint-dev__pylint-9002",
                repo="pylint-dev/pylint",
                model_patch=_VALID_PATCH,
                stderr=stderr_real,
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertEqual(a2.primary_pathology, "P4")

    def test_p1_zero_edit_stall_and_headless_timeout_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Headless timeout (rc=1) + zero edits -> solver_timed_out=True + P1
            stderr_stall = "\n".join(
                [
                    "Phase 1/3 [:locate]",
                    "Phase 2/3 [:reproduce]",
                    "Phase 3/3 [:patch_and_verify]",
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"a.py\\"}","tool":"read_file"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"b.py\\"}","tool":"read_file"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"c.py\\"}","tool":"read_file"}',
                    "Error: Headless agent timed out after 720 seconds",
                ]
            )
            d1 = _write_instance_fixture(
                Path(tmp) / "p1_stall",
                instance_id="sympy__sympy-9001",
                repo="sympy/sympy",
                solver_rc=1,
                model_patch="",
                stderr=stderr_stall,
            )
            t1 = load_cohort_traces(d1)[0]
            self.assertTrue(t1.solver_timed_out)
            a1 = classify_instance(t1)
            self.assertEqual(a1.primary_pathology, "P1")
            self.assertNotIn("P4", {h.code for h in a1.pathologies})

            # 2. Headless timeout (rc=1) with non-empty patch -> timeout_with_nonempty_patch=True
            d2 = _write_instance_fixture(
                Path(tmp) / "p1_to_patch",
                instance_id="pylint-dev__pylint-9003",
                repo="pylint-dev/pylint",
                solver_rc=1,
                model_patch=_VALID_PATCH,
                stderr="Phase 1/3 [:locate]\nPhase 3/3 [:patch_and_verify]\nError: Headless agent timed out after 720 seconds\n",
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertTrue(a2.counterfactuals["timeout_with_nonempty_patch"])
            self.assertTrue(a2.counterfactuals["salvage_candidate"])

    def test_p3_git_archaeology_vs_benign_git_and_minor_recoverable_friction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Git archaeology probe -> blocking P3 with git_archaeology
            stderr_arch = "\n".join(
                [
                    "Phase 1/3 [:locate]",
                    "Phase 3/3 [:patch_and_verify]",
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"git branch -a && git log --all --oneline -n 5\\"}","tool":"run_verification"}',
                    '✔️ [Tool Result] {"result":"{\\"stdout\\":\\"* (no branch)\\"}","tool":"run_verification"}',
                ]
            )
            d1 = _write_instance_fixture(
                Path(tmp) / "p3_arch",
                instance_id="sympy__sympy-9002",
                repo="sympy/sympy",
                model_patch=_VALID_PATCH,
                stderr=stderr_arch,
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertEqual(a1.primary_pathology, "P3")
            self.assertEqual(a1.metrics["git_archaeology_count"], 1)
            self.assertIn("git_archaeology", a1.pathologies[0].summary)

            # 2. Benign git commands + minor recoverable policy rejection -> CORE_REASONING_MISS + metrics
            stderr_minor = "\n".join(
                [
                    "Phase 1/3 [:locate]",
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"pkg/a.py\\"}","tool":"read_file"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"git status --short && git diff\\"}","tool":"run_verification"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"git log -n 5 -- pkg/a.py\\"}","tool":"run_verification"}',
                    "Phase 3/3 [:patch_and_verify]",
                    '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"pkg/a.py\\", \\"old_string\\": \\"x\\", \\"new_string\\": \\"y\\"}","tool":"edit_file"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"pytest tests/test_a.py; echo done\\"}","tool":"run_verification"}',
                    '✔️ [Tool Result] {"result":"Error: Security policy rejected: Forbidden shell metacharacter \';\' strictly blocked by policy","tool":"run_verification"}',
                    '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"pytest tests/test_a.py\\"}","tool":"run_verification"}',
                    '✔️ [Tool Result] {"result":"{\\"stdout\\":\\"3 passed in 0.2s\\"}","tool":"run_verification"}',
                ]
            )
            d2 = _write_instance_fixture(
                Path(tmp) / "p3_minor",
                instance_id="astropy__astropy-9001",
                repo="astropy/astropy",
                model_patch=_VALID_PATCH,
                stderr=stderr_minor,
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertEqual(a2.verdict, AttributionVerdict.CORE_REASONING_MISS.value)
            self.assertEqual(a2.metrics["git_archaeology_count"], 0)
            self.assertEqual(a2.metrics["minor_policy_rejections"], 1)

    def test_p2_canonical_args_prevents_false_loops_and_detects_edit_oscillation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Distinct read_file ranges & distinct run_verification commands -> NO P2
            lines = [
                "Phase 1/3 [:locate]",
                *[
                    f'🛠️ [Tool Call] {{"arguments":"{{\\"path\\": \\"pkg/a.py\\", \\"start_line\\": {i * 20 + 1}, \\"end_line\\": {(i + 1) * 20}}}","tool":"read_file"}}'
                    for i in range(6)
                ],
                "Phase 3/3 [:patch_and_verify]",
                '🛠️ [Tool Call] {"arguments":"{\\"path\\": \\"pkg/a.py\\", \\"old_string\\": \\"x\\", \\"new_string\\": \\"y\\"}","tool":"edit_file"}',
                *[
                    f'🛠️ [Tool Call] {{"arguments":"{{\\"command\\": \\"pytest tests/test_{i}.py\\"}}","tool":"run_verification"}}'
                    for i in range(6)
                ],
                '✔️ [Tool Result] {"result":"{\\"stdout\\":\\"1 passed\\"}","tool":"run_verification"}',
            ]
            d1 = _write_instance_fixture(
                Path(tmp) / "p2_distinct",
                instance_id="astropy__astropy-9002",
                repo="astropy/astropy",
                model_patch=_VALID_PATCH,
                stderr="\n".join(lines),
            )
            a1 = classify_instance(load_cohort_traces(d1)[0])
            self.assertEqual(a1.verdict, AttributionVerdict.CORE_REASONING_MISS.value)
            self.assertNotIn("P2", {h.code for h in a1.pathologies})

            # 2. >= 6 non-rejected edits on same file (unresolved) -> P2 edit_oscillation
            osc_lines = [
                "Phase 1/3 [:locate]",
                "Phase 3/3 [:patch_and_verify]",
                *[
                    f'🛠️ [Tool Call] {{"arguments":"{{\\"path\\": \\"pkg/a.py\\", \\"old_string\\": \\"v{i}\\", \\"new_string\\": \\"v{i+1}\\"}}","tool":"edit_file"}}'
                    for i in range(6)
                ],
                '🛠️ [Tool Call] {"arguments":"{\\"command\\": \\"pytest tests/test_a.py\\"}","tool":"run_verification"}',
            ]
            d2 = _write_instance_fixture(
                Path(tmp) / "p2_edit_osc",
                instance_id="pylint-dev__pylint-9004",
                repo="pylint-dev/pylint",
                model_patch=_VALID_PATCH,
                stderr="\n".join(osc_lines),
            )
            a2 = classify_instance(load_cohort_traces(d2)[0])
            self.assertEqual(a2.primary_pathology, "P2")
            self.assertIn("edit_oscillation", a2.pathologies[0].summary)


class RealTracesV3SampleTests(unittest.TestCase):
    def test_real_traces_v3_sample_six_instance_calibration(self) -> None:
        sample_dir = Path(_REPO_ROOT) / "tests" / "fixtures" / "real_traces_v3_sample"
        self.assertTrue(sample_dir.is_dir())
        report = analyze_cohort(sample_dir)
        self.assertEqual(report.total_instances, 6)

        by_id = {a.instance_id: a for a in report.autopsies}

        # 1. django__django-11951: RESOLVED (clean_pass), turn_count_observed == 24
        dj = by_id["django__django-11951"]
        self.assertEqual(dj.verdict, AttributionVerdict.RESOLVED.value)
        self.assertEqual(dj.subtag, ResolvedSubtag.clean_pass.value)
        self.assertEqual(dj.metrics["turn_count_observed"], 24)

        # 2. sphinx-doc__sphinx-9258: AUXILIARY_PATHOLOGY (NOT INFRA_FAULT), P3 (git_archaeology) + P1, NO P4
        spx = by_id["sphinx-doc__sphinx-9258"]
        self.assertEqual(spx.verdict, AttributionVerdict.AUXILIARY_PATHOLOGY.value)
        spx_codes = {h.code for h in spx.pathologies}
        self.assertIn("P3", spx_codes)
        self.assertIn("P1", spx_codes)
        self.assertNotIn("P4", spx_codes)
        spx_p3 = next(h for h in spx.pathologies if h.code == "P3")
        self.assertIn("git_archaeology", spx_p3.summary)
        self.assertGreater(spx.metrics["git_archaeology_count"], 0)
        self.assertTrue(spx.metrics["solver_timed_out"])

        # 3. sympy__sympy-12481: AUXILIARY_PATHOLOGY, P1 + P3 (git_archaeology), NO false P2, NO P4
        sym = by_id["sympy__sympy-12481"]
        self.assertEqual(sym.verdict, AttributionVerdict.AUXILIARY_PATHOLOGY.value)
        sym_codes = {h.code for h in sym.pathologies}
        self.assertIn("P1", sym_codes)
        self.assertIn("P3", sym_codes)
        self.assertNotIn("P2", sym_codes)
        self.assertNotIn("P4", sym_codes)
        sym_p3 = next(h for h in sym.pathologies if h.code == "P3")
        self.assertIn("git_archaeology", sym_p3.summary)
        self.assertTrue(sym.metrics["solver_timed_out"])

        # 4. pylint-dev__pylint-6528: AUXILIARY_PATHOLOGY, P2 (edit_oscillation) + P6, NO P4, NO blocking P3
        pyl = by_id["pylint-dev__pylint-6528"]
        self.assertEqual(pyl.verdict, AttributionVerdict.AUXILIARY_PATHOLOGY.value)
        pyl_codes = {h.code for h in pyl.pathologies}
        self.assertIn("P2", pyl_codes)
        self.assertIn("P6", pyl_codes)
        self.assertNotIn("P3", pyl_codes)
        self.assertNotIn("P4", pyl_codes)
        pyl_p2 = next(h for h in pyl.pathologies if h.code == "P2")
        self.assertIn("edit_oscillation", pyl_p2.summary)
        self.assertTrue(pyl.counterfactuals["f2p_100pct_fixed"])
        self.assertTrue(pyl.counterfactuals["timeout_with_nonempty_patch"])

        # 5. astropy__astropy-13236: CORE_REASONING_MISS (minor P3 friction in metrics, NO P2)
        ast = by_id["astropy__astropy-13236"]
        self.assertEqual(ast.verdict, AttributionVerdict.CORE_REASONING_MISS.value)
        self.assertEqual(ast.pathologies, [])
        self.assertGreater(ast.metrics["minor_policy_rejections"], 0)

        # 6. psf__requests-1766: INFRA_FAULT (infra_upstream_external_network), NOT P3
        req = by_id["psf__requests-1766"]
        self.assertEqual(req.verdict, AttributionVerdict.INFRA_FAULT.value)
        self.assertEqual(req.subtag, "infra_upstream_external_network")
        self.assertEqual(req.pathologies, [])


if __name__ == "__main__":
    unittest.main()
