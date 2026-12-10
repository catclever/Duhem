"""
Comprehensive stdlib `unittest` suite for Layer 2 Curated Stress-Probe Suites (`duhem/probes`),
`modal_batch` `--probe-suite` integration, and `[TOKEN_USAGE]` telemetry parsing/reporting.

Runs strictly on Python 3.9+ stdlib without installing `modal` or `pyarrow`.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from duhem.forensics import (
    AttributionVerdict,
    analyze_cohort,
    classify_instance,
    compare_cohorts,
    parse_instance_dir,
    parse_token_usage,
    render_cohort_markdown,
    render_comparison_markdown,
    render_instance_inspection,
)
from duhem.forensics import cli as forensics_cli
from duhem.probes import (
    ProbeCase,
    ProbeSuite,
    filter_probes_by_category,
    get_probe_category_map,
    get_probe_instance_ids,
    list_probe_suites,
    load_probe_suite,
)
from duhem.probes import cli as probes_cli
from duhem.swe_bench import modal_batch

_VALID_PATCH = (
    "diff --git a/pkg/mod.py b/pkg/mod.py\n"
    "--- a/pkg/mod.py\n"
    "+++ b/pkg/mod.py\n"
    "@@ -1,1 +1,2 @@\n"
    "-    return None\n"
    "+    return True\n"
)


def _write_probe_instance(
    inst_dir: Path,
    *,
    instance_id: str,
    repo: str,
    resolved: bool = False,
    solver_rc: int = 0,
    model_patch: str = _VALID_PATCH,
    stdout: str = "",
    stderr: str = "",
    f2p_total: int = 1,
    f2p_passed: int = 0,
    f2p_failed: list[str] | None = None,
    p2p_total: int = 2,
    p2p_passed: int = 2,
    p2p_failed: list[str] | None = None,
    phases_seen: list[str] | None = None,
) -> None:
    inst_dir.mkdir(parents=True, exist_ok=True)
    if stdout:
        (inst_dir / "enginedge_stdout.log").write_text(stdout, encoding="utf-8")
    if stderr:
        (inst_dir / "enginedge_stderr.log").write_text(stderr, encoding="utf-8")
    if model_patch:
        (inst_dir / "model.patch").write_text(model_patch, encoding="utf-8")

    summary = {
        "instance_id": instance_id,
        "repo": repo,
        "model": "deepseek-v4.1-flash",
        "profile": "default",
        "max_turns": 120,
        "solver_rc": solver_rc,
        "solver_elapsed_sec": 30.0,
        "eval_elapsed_sec": 10.0,
        "patch_bytes": len(model_patch),
        "audit": {
            "phases_seen": (
                phases_seen
                if phases_seen is not None
                else ["locate", "reproduce", "patch_and_verify"]
            ),
            "cloud_osint_hits": [],
            "cloud_osint_count": 0,
        },
        "eval_summary": {
            "evaluated": True,
            "exit_code": 0 if resolved else 1,
            "runner_exit_zero": resolved,
            "fail_to_pass": {
                "total": f2p_total,
                "passed": f2p_passed if resolved or f2p_passed else (f2p_total if resolved else 0),
                "failed": f2p_failed if f2p_failed is not None else ([] if resolved else ["test_f2p"]),
                "missing": [],
            },
            "pass_to_pass": {
                "total": p2p_total,
                "passed": p2p_passed,
                "failed": p2p_failed if p2p_failed is not None else [],
                "missing": [],
            },
            "resolved": resolved,
        },
        "resolved": resolved,
        "error": None,
    }
    (inst_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


class ProbeRegistryTests(unittest.TestCase):
    def test_v1_stress_12_manifest_integrity_and_category_counts(self) -> None:
        suites = list_probe_suites()
        self.assertIn("v1_stress_12", suites)

        suite = load_probe_suite("v1_stress_12")
        self.assertIsInstance(suite, ProbeSuite)
        self.assertEqual(suite.name, "v1_stress_12")
        self.assertEqual(suite.version, "1.0")
        self.assertTrue(suite.description)
        self.assertEqual(len(suite.probes), 12)

        ids = [p.instance_id for p in suite.probes]
        self.assertEqual(len(set(ids)), 12)

        cat_counts = Counter(p.category for p in suite.probes)
        self.assertEqual(
            dict(cat_counts),
            {
                "regression_trap": 4,
                "edit_oscillation_and_deadline": 3,
                "archaeology_or_stall": 2,
                "reasoning_control_miss": 2,
                "clean_pass_canary": 1,
            },
        )
        self.assertEqual(set(suite.categories.keys()), set(cat_counts.keys()))

        expected_pairs = {
            ("django__django-13028", "django/django", "regression_trap"),
            ("pylint-dev__pylint-6528", "pylint-dev/pylint", "regression_trap"),
            ("pylint-dev__pylint-7277", "pylint-dev/pylint", "regression_trap"),
            ("pytest-dev__pytest-7521", "pytest-dev/pytest", "regression_trap"),
            ("mwaskom__seaborn-3069", "mwaskom/seaborn", "edit_oscillation_and_deadline"),
            ("pytest-dev__pytest-6197", "pytest-dev/pytest", "edit_oscillation_and_deadline"),
            ("django__django-13033", "django/django", "edit_oscillation_and_deadline"),
            ("sphinx-doc__sphinx-9258", "sphinx-doc/sphinx", "archaeology_or_stall"),
            ("sympy__sympy-12481", "sympy/sympy", "archaeology_or_stall"),
            ("astropy__astropy-13236", "astropy/astropy", "reasoning_control_miss"),
            ("mwaskom__seaborn-3187", "mwaskom/seaborn", "reasoning_control_miss"),
            ("django__django-11951", "django/django", "clean_pass_canary"),
        }
        actual_pairs = {(p.instance_id, p.repo, p.category) for p in suite.probes}
        self.assertEqual(actual_pairs, expected_pairs)

        for probe in suite.probes:
            self.assertIsInstance(probe, ProbeCase)
            self.assertTrue(probe.baseline_signal)
            self.assertTrue(probe.expected_gate)
            d = probe.to_dict()
            self.assertEqual(d["instance_id"], probe.instance_id)

        suite_dict = suite.to_dict()
        self.assertEqual(suite_dict["name"], "v1_stress_12")
        self.assertEqual(len(suite_dict["probes"]), 12)

    def test_registry_filtering_and_error_handling(self) -> None:
        all_ids = get_probe_instance_ids("v1_stress_12")
        self.assertEqual(len(all_ids), 12)

        reg_ids = get_probe_instance_ids("v1_stress_12", categories="regression_trap")
        self.assertEqual(
            reg_ids,
            [
                "django__django-13028",
                "pylint-dev__pylint-6528",
                "pylint-dev__pylint-7277",
                "pytest-dev__pytest-7521",
            ],
        )

        multi = filter_probes_by_category(
            "v1_stress_12", ["archaeology_or_stall", "clean_pass_canary"]
        )
        self.assertEqual(
            [p.instance_id for p in multi],
            [
                "sphinx-doc__sphinx-9258",
                "sympy__sympy-12481",
                "django__django-11951",
            ],
        )

        cat_map = get_probe_category_map("v1_stress_12")
        self.assertEqual(len(cat_map), 12)
        self.assertEqual(cat_map["django__django-11951"], "clean_pass_canary")
        self.assertEqual(cat_map["astropy__astropy-13236"], "reasoning_control_miss")

        with self.assertRaises(FileNotFoundError):
            load_probe_suite("nonexistent_suite_v99")

        with self.assertRaises(ValueError):
            load_probe_suite("   ")

        with self.assertRaises(ValueError):
            filter_probes_by_category("v1_stress_12", "unknown_category")


class ProbesCLITests(unittest.TestCase):
    def _build_synthetic_probe_cohort(
        self,
        cohort_dir: Path,
        *,
        resolve_regression_traps: bool = False,
        with_tokens: bool = False,
    ) -> None:
        suite = load_probe_suite("v1_stress_12")
        inst_root = cohort_dir / "instances"
        for idx, probe in enumerate(suite.probes):
            if probe.category == "clean_pass_canary":
                resolved = True
            elif probe.category == "regression_trap":
                resolved = resolve_regression_traps
            else:
                resolved = False

            tok_line = ""
            if with_tokens:
                tok_line = (
                    f'[TOKEN_USAGE] {{"prompt_tokens": {1000 + idx * 100}, '
                    f'"completion_tokens": {200 + idx * 10}, "total_tokens": {1200 + idx * 110}}}\n'
                )

            if probe.category == "archaeology_or_stall":
                stdout = (
                    tok_line
                    + "Phase 1/3 [:locate]\n"
                    + '{"type": "tool_call", "tool": "bash", "args": {"command": "git log --all -n 5"}}\n'
                )
                patch = ""
                solver_rc = 124
                phases = ["locate"]
                f2p_passed = 0
                p2p_failed: list[str] = []
            elif probe.category == "regression_trap" and not resolved:
                stdout = (
                    tok_line
                    + "Phase 1/3 [:locate]\nPhase 3/3 [:patch_and_verify]\n"
                    + '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest tests/test_x.py"}}\n'
                    + "1 passed in 0.1s\n"
                )
                patch = _VALID_PATCH
                solver_rc = 0
                phases = ["locate", "reproduce", "patch_and_verify"]
                f2p_passed = 1
                p2p_failed = ["tests/test_existing.py::test_regressed"]
            else:
                stdout = (
                    tok_line
                    + "Phase 1/3 [:locate]\nPhase 2/3 [:reproduce]\nPhase 3/3 [:patch_and_verify]\n"
                    + '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest tests/test_x.py"}}\n'
                    + "2 passed in 0.1s\n"
                )
                patch = _VALID_PATCH
                solver_rc = 0
                phases = ["locate", "reproduce", "patch_and_verify"]
                f2p_passed = 1 if resolved else 0
                p2p_failed = []

            _write_probe_instance(
                inst_root / probe.instance_id,
                instance_id=probe.instance_id,
                repo=probe.repo,
                resolved=resolved,
                solver_rc=solver_rc,
                model_patch=patch,
                stdout=stdout,
                f2p_total=1,
                f2p_passed=f2p_passed,
                f2p_failed=[] if (resolved or f2p_passed == 1) else ["test_target"],
                p2p_total=2,
                p2p_passed=1 if p2p_failed else 2,
                p2p_failed=p2p_failed,
                phases_seen=phases,
            )

    def test_probes_cli_list_and_run_cmd(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = probes_cli.main(["list", "--suite", "v1_stress_12"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("v1_stress_12", out)
        self.assertIn("12/12", out)
        self.assertIn("django__django-13028", out)

        json_buf = io.StringIO()
        with contextlib.redirect_stdout(json_buf):
            rc_json = probes_cli.main(
                [
                    "list",
                    "--suite",
                    "v1_stress_12",
                    "--category",
                    "regression_trap,clean_pass_canary",
                    "--json",
                ]
            )
        self.assertEqual(rc_json, 0)
        parsed = json.loads(json_buf.getvalue())
        self.assertEqual(parsed["count"], 5)
        self.assertEqual(
            [p["instance_id"] for p in parsed["probes"]],
            [
                "django__django-13028",
                "pylint-dev__pylint-6528",
                "pylint-dev__pylint-7277",
                "pytest-dev__pytest-7521",
                "django__django-11951",
            ],
        )

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_err = probes_cli.main(["list", "--suite", "missing_suite"])
        self.assertEqual(rc_err, 1)
        self.assertIn("ERROR:", err_buf.getvalue())

        cmd_buf = io.StringIO()
        with contextlib.redirect_stdout(cmd_buf):
            rc_cmd = probes_cli.main(
                [
                    "run-cmd",
                    "--suite",
                    "v1_stress_12",
                    "--category",
                    "regression_trap",
                    "--batch-name",
                    "my_probe_run",
                    "--model",
                    "deepseek-v4.1-flash",
                    "--profile",
                    "default",
                    "--concurrency",
                    "2",
                    "--max-budget-usd",
                    "3.0",
                ]
            )
        self.assertEqual(rc_cmd, 0)
        cmd_out = cmd_buf.getvalue().strip()
        self.assertIn(".venv/bin/python -m duhem.swe_bench.modal_batch", cmd_out)
        self.assertIn("--probe-suite v1_stress_12", cmd_out)
        self.assertIn("--probe-category regression_trap", cmd_out)
        self.assertIn("--batch-name my_probe_run", cmd_out)
        self.assertIn("--model deepseek-v4.1-flash", cmd_out)

    def test_probes_cli_compare_with_categories_and_token_usage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_dir = root / "baseline_probe"
            cand_dir = root / "candidate_probe"
            self._build_synthetic_probe_cohort(
                base_dir, resolve_regression_traps=False, with_tokens=False
            )
            self._build_synthetic_probe_cohort(
                cand_dir, resolve_regression_traps=True, with_tokens=True
            )

            out_md = root / "PROBE_COMPARE.md"
            out_json = root / "probe_compare.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = probes_cli.main(
                    [
                        "compare",
                        str(base_dir),
                        str(cand_dir),
                        "--suite",
                        "v1_stress_12",
                        "--out",
                        str(out_md),
                        "--out-json",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(out_md.is_file())
            self.assertTrue(out_json.is_file())

            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("## Probe Suite Breakdown (v1_stress_12)", md_text)
            self.assertIn("regression_trap", md_text)
            self.assertIn("## Token Usage Comparison", md_text)

            cmp_json = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(cmp_json["probe_suite"], "v1_stress_12")
            self.assertIsNone(cmp_json["cohorts"][0]["token_usage"])
            self.assertIsNotNone(cmp_json["cohorts"][1]["token_usage"])
            self.assertEqual(
                cmp_json["cohorts"][1]["token_usage"]["instances_with_tokens"], 12
            )
            self.assertEqual(
                cmp_json["deltas"]["probe_category_deltas"]["regression_trap"]["resolved_delta"],
                4,
            )


class ModalBatchProbeIntegrationTests(unittest.TestCase):
    def _build_probe_dataset_with_extras(self) -> list[dict[str, Any]]:
        suite = load_probe_suite("v1_stress_12")
        rows: list[dict[str, Any]] = [
            {
                "instance_id": "django__django-11099",
                "repo": "django/django",
                "base_commit": "aaa111",
                "problem_statement": "Extra non-probe instance 1",
                "test_patch": "diff --git a/tests/app/tests.py b/tests/app/tests.py\n",
                "FAIL_TO_PASS": json.dumps(["test_extra (app.tests.ExtraTests)"]),
                "PASS_TO_PASS": json.dumps([]),
            },
            {
                "instance_id": "psf__requests-5414",
                "repo": "psf/requests",
                "base_commit": "bbb222",
                "problem_statement": "Extra non-probe instance 2",
                "test_patch": "diff --git a/tests/test_requests.py b/tests/test_requests.py\n",
                "FAIL_TO_PASS": json.dumps(["tests/test_requests.py::test_timeout"]),
                "PASS_TO_PASS": json.dumps([]),
            },
        ]
        # Insert probe rows in reversed order to verify suite ordering is preserved
        for probe in reversed(suite.probes):
            if probe.repo == "django/django":
                tp = "diff --git a/tests/app/tests.py b/tests/app/tests.py\n"
                f2p = ["test_fix (app.tests.FixTests)"]
            else:
                tp = "diff --git a/tests/test_mod.py b/tests/test_mod.py\n"
                f2p = ["tests/test_mod.py::test_fix"]
            rows.append(
                {
                    "instance_id": probe.instance_id,
                    "repo": probe.repo,
                    "base_commit": "deadbeef",
                    "problem_statement": f"Fix {probe.instance_id}",
                    "test_patch": tp,
                    "FAIL_TO_PASS": json.dumps(f2p),
                    "PASS_TO_PASS": json.dumps([]),
                }
            )
        return rows

    def test_select_instances_with_probe_suite_and_category_and_limit_override(self) -> None:
        dataset = self._build_probe_dataset_with_extras()
        expected_12 = get_probe_instance_ids("v1_stress_12")

        # 1. Selecting with probe_suite selects all 12 without explicit limit
        selected_all = modal_batch.select_instances(dataset, probe_suite="v1_stress_12")
        self.assertEqual([r["instance_id"] for r in selected_all], expected_12)
        self.assertEqual(len(selected_all), 12)

        # 2. Category filtering
        selected_arch = modal_batch.select_instances(
            dataset,
            probe_suite="v1_stress_12",
            probe_category="archaeology_or_stall",
        )
        self.assertEqual(
            [r["instance_id"] for r in selected_arch],
            ["sphinx-doc__sphinx-9258", "sympy__sympy-12481"],
        )

        # 3. Intersection with --instances preserves probe suite order
        selected_inter = modal_batch.select_instances(
            dataset,
            probe_suite="v1_stress_12",
            instances="django__django-11951,django__django-13028,django__django-11099",
        )
        self.assertEqual(
            [r["instance_id"] for r in selected_inter],
            ["django__django-13028", "django__django-11951"],
        )

        # 4. Explicit limit override works
        selected_lim = modal_batch.select_instances(
            dataset, probe_suite="v1_stress_12", limit=5
        )
        self.assertEqual([r["instance_id"] for r in selected_lim], expected_12[:5])

    def test_dry_run_cli_with_probe_suite_selects_all_12_without_limit(self) -> None:
        dataset = self._build_probe_dataset_with_extras()
        expected_12 = get_probe_instance_ids("v1_stress_12")

        # Keep backward-compatible default arg behavior
        self.assertEqual(modal_batch.build_arg_parser().parse_args([]).limit, 10)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp).resolve()
            fixture_path = tmp_path / "fixture.jsonl"
            fixture_path.write_text(
                "\n".join(json.dumps(r) for r in dataset) + "\n", encoding="utf-8"
            )
            batch_out = tmp_path / "probe_dry_run"

            # Without explicit --limit -> all 12 selected
            buf_all = io.StringIO()
            with contextlib.redirect_stdout(buf_all):
                rc = modal_batch.main(
                    [
                        "--parquet-path",
                        str(fixture_path),
                        "--output-dir",
                        str(batch_out),
                        "--probe-suite",
                        "v1_stress_12",
                        "--dry-run",
                        "--enginedge-bin",
                        str(tmp_path / "missing_enginedge"),
                    ]
                )
            self.assertEqual(rc, 0)
            out_all = buf_all.getvalue()
            self.assertIn("12 instances", out_all)
            self.assertIn("probe_suite=v1_stress_12", out_all)
            self.assertIn("probe_category", out_all)
            for iid in expected_12:
                self.assertIn(iid, out_all)
            self.assertNotIn("django__django-11099", out_all)

            # With --probe-category filter
            buf_cat = io.StringIO()
            with contextlib.redirect_stdout(buf_cat):
                rc_cat = modal_batch.main(
                    [
                        "--parquet-path",
                        str(fixture_path),
                        "--output-dir",
                        str(batch_out),
                        "--probe-suite",
                        "v1_stress_12",
                        "--probe-category",
                        "regression_trap",
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc_cat, 0)
            out_cat = buf_cat.getvalue()
            self.assertIn("4 instances", out_cat)
            self.assertIn("pylint-dev__pylint-6528", out_cat)
            self.assertNotIn("django__django-11951", out_cat)

            # With explicit --limit 3 override
            buf_lim = io.StringIO()
            with contextlib.redirect_stdout(buf_lim):
                rc_lim = modal_batch.main(
                    [
                        "--parquet-path",
                        str(fixture_path),
                        "--output-dir",
                        str(batch_out),
                        "--probe-suite",
                        "v1_stress_12",
                        "--limit",
                        "3",
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc_lim, 0)
            self.assertIn("3 instances", buf_lim.getvalue())


class TokenUsageTelemetryTests(unittest.TestCase):
    def test_parse_token_usage_legacy_and_multi_event_aggregation(self) -> None:
        # 1. Legacy logs without [TOKEN_USAGE] -> (None, None, None)
        self.assertEqual(
            parse_token_usage(["Phase 1/3 [:locate]"], ["some stderr line"]),
            (None, None, None),
        )

        # 2. Tool Result / Thought lines mentioning token_usage are ignored; real events summed
        stdout = [
            '✔️ [Tool Result] {"result": "{\\"type\\": \\"token_usage\\", \\"total_tokens\\": 99999}", "tool": "read_file"}',
            '[TOKEN_USAGE] {"prompt_tokens": 1200, "completion_tokens": 300, "total_tokens": 1500}',
        ]
        stderr = [
            '{"type": "token_usage", "usage": {"input_tokens": 800, "output_tokens": 200}}',
            '[TOKEN_USAGE] {"prompt_tokens": 500, "completion_tokens": 100}',
        ]
        self.assertEqual(parse_token_usage(stdout, stderr), (2500, 600, 3100))

    def test_token_usage_in_trace_autopsy_cohort_compare_and_inspect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            legacy_cohort = root / "legacy_cohort"
            tok_cohort = root / "tok_cohort"

            # Legacy cohort (no tokens)
            _write_probe_instance(
                legacy_cohort / "instances" / "django__django-11951",
                instance_id="django__django-11951",
                repo="django/django",
                resolved=True,
                f2p_passed=1,
                stdout="Phase 1/3 [:locate]\nPhase 3/3 [:patch_and_verify]\n",
            )
            legacy_trace = parse_instance_dir(
                legacy_cohort / "instances" / "django__django-11951"
            )
            self.assertIsNone(legacy_trace.prompt_tokens)
            self.assertIsNone(legacy_trace.completion_tokens)
            self.assertIsNone(legacy_trace.total_tokens)
            legacy_autopsy = classify_instance(legacy_trace)
            self.assertIsNone(legacy_autopsy.metrics["total_tokens"])
            legacy_inspect = render_instance_inspection(legacy_autopsy, legacy_trace)
            self.assertNotIn("Token Usage", legacy_inspect)

            legacy_report = analyze_cohort(legacy_cohort)
            self.assertIsNone(legacy_report.token_usage)
            legacy_md = render_cohort_markdown(legacy_report)
            self.assertNotIn("Total Tokens", legacy_md)
            self.assertNotIn("Token Usage", legacy_md)

            # Cohort with [TOKEN_USAGE] telemetry (one with tokens, one without)
            _write_probe_instance(
                tok_cohort / "instances" / "django__django-11951",
                instance_id="django__django-11951",
                repo="django/django",
                resolved=True,
                f2p_passed=1,
                stdout=(
                    '[TOKEN_USAGE] {"prompt_tokens": 1000, "completion_tokens": 250, "total_tokens": 1250}\n'
                    '[TOKEN_USAGE] {"prompt_tokens": 500, "completion_tokens": 150}\n'
                    "Phase 1/3 [:locate]\nPhase 3/3 [:patch_and_verify]\n"
                ),
            )
            _write_probe_instance(
                tok_cohort / "instances" / "astropy__astropy-13236",
                instance_id="astropy__astropy-13236",
                repo="astropy/astropy",
                resolved=False,
                f2p_passed=0,
                stdout=(
                    "Phase 1/3 [:locate]\nPhase 2/3 [:reproduce]\nPhase 3/3 [:patch_and_verify]\n"
                    '{"type": "tool_call", "tool": "bash", "args": {"command": "pytest"}}\n'
                    "1 passed in 0.1s\n"
                ),
                stderr='{"event": "token_usage", "usage": {"input_tokens": 2000, "output_tokens": 400, "total_tokens": 2400}}\n',
            )

            tok_report = analyze_cohort(tok_cohort, probe_suite="v1_stress_12")
            self.assertEqual(tok_report.probe_suite, "v1_stress_12")
            self.assertEqual(
                tok_report.probe_categories["clean_pass_canary"]["resolved"], 1
            )
            self.assertEqual(
                tok_report.probe_categories["reasoning_control_miss"]["core_reasoning_miss"],
                1,
            )
            self.assertIsNotNone(tok_report.token_usage)
            assert tok_report.token_usage is not None
            self.assertEqual(tok_report.token_usage["instances_with_tokens"], 2)
            self.assertEqual(tok_report.token_usage["prompt_tokens"], 3500)
            self.assertEqual(tok_report.token_usage["completion_tokens"], 800)
            self.assertEqual(tok_report.token_usage["total_tokens"], 4300)
            self.assertAlmostEqual(tok_report.token_usage["avg_total_tokens"], 2150.0)

            tok_md = render_cohort_markdown(tok_report)
            self.assertIn("Token Usage", tok_md)
            self.assertIn("Total Tokens", tok_md)
            self.assertIn("1,900", tok_md)
            self.assertIn("2,400", tok_md)
            self.assertIn("## Probe Suite Breakdown (v1_stress_12)", tok_md)

            # Inspection view shows token usage line
            tok_autopsy = next(
                a for a in tok_report.autopsies if a.instance_id == "django__django-11951"
            )
            tok_trace = parse_instance_dir(
                tok_cohort / "instances" / "django__django-11951"
            )
            self.assertEqual(tok_autopsy.verdict, AttributionVerdict.RESOLVED.value)
            self.assertEqual(tok_autopsy.metrics["total_tokens"], 1900)
            insp_md = render_instance_inspection(tok_autopsy, tok_trace)
            self.assertIn("Token Usage", insp_md)
            self.assertIn("total=1900", insp_md)

            # Comparison with legacy vs token cohort includes token table, legacy vs legacy omits it
            cmp_legacy = compare_cohorts([legacy_cohort, legacy_cohort])
            self.assertNotIn("Token Usage", render_comparison_markdown(cmp_legacy))

            cmp_mixed = compare_cohorts([legacy_cohort, tok_cohort], probe_suite="v1_stress_12")
            cmp_mixed_md = render_comparison_markdown(cmp_mixed)
            self.assertIn("## Token Usage Comparison", cmp_mixed_md)
            self.assertIn("4,300", cmp_mixed_md)
            self.assertIn("## Probe Suite Breakdown (v1_stress_12)", cmp_mixed_md)

            # Forensics CLI analyze --probe-suite
            cli_out = root / "cli_forensics.md"
            cli_json = root / "cli_forensics.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = forensics_cli.main(
                    [
                        "analyze",
                        str(tok_cohort),
                        "--probe-suite",
                        "v1_stress_12",
                        "--out-md",
                        str(cli_out),
                        "--out-json",
                        str(cli_json),
                    ]
                )
            self.assertEqual(rc, 0)
            cli_payload = json.loads(cli_json.read_text(encoding="utf-8"))
            self.assertEqual(cli_payload["probe_suite"], "v1_stress_12")
            self.assertEqual(cli_payload["token_usage"]["total_tokens"], 4300)


    def test_parse_token_usage_deduplicates_stage_heartbeat_and_workflow_scopes(self) -> None:
        full_stderr = [
            '[TOKEN_USAGE] {"scope":"stage","stage":"locate","prompt_tokens":100,"completion_tokens":20,"total_tokens":120}',
            '[TOKEN_USAGE] {"scope":"heartbeat","stage":"patch_and_verify","prompt_tokens":300,"completion_tokens":30,"total_tokens":330}',
            '[TOKEN_USAGE] {"scope":"stage","stage":"patch_and_verify","prompt_tokens":500,"completion_tokens":50,"total_tokens":550}',
            '[TOKEN_USAGE] {"scope":"workflow","prompt_tokens":600,"completion_tokens":70,"total_tokens":670}',
        ]
        self.assertEqual(parse_token_usage([], full_stderr), (600, 70, 670))

        timeout_stderr = [
            '[TOKEN_USAGE] {"scope":"stage","stage":"locate","prompt_tokens":100,"completion_tokens":20,"total_tokens":120}',
            '[TOKEN_USAGE] {"scope":"heartbeat","stage":"patch_and_verify","prompt_tokens":200,"completion_tokens":25,"total_tokens":225}',
            '[TOKEN_USAGE] {"scope":"heartbeat","stage":"patch_and_verify","prompt_tokens":450,"completion_tokens":40,"total_tokens":490}',
        ]
        self.assertEqual(parse_token_usage([], timeout_stderr), (550, 60, 610))

if __name__ == "__main__":
    unittest.main()
