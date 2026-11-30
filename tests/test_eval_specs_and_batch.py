"""
Comprehensive stdlib `unittest` suite for Duhem packages, `eval_specs`, `modal_canary`, and `modal_batch`.

Runs cleanly on Python 3 stdlib without installing `modal` or `pyarrow`.
"""

from __future__ import annotations

import contextlib
import importlib
import inspect
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

try:
    from duhem.swe_bench import eval_specs, modal_batch, modal_canary
except ImportError:
    _SWE_DIR = str(Path(_REPO_ROOT) / "duhem" / "swe_bench")
    if _SWE_DIR not in sys.path:
        sys.path.insert(0, _SWE_DIR)
    import eval_specs  # type: ignore[no-redef]
    import modal_batch  # type: ignore[no-redef]
    import modal_canary  # type: ignore[no-redef]


class EvalSpecsDirectivesAndCommandTests(unittest.TestCase):
    def test_supported_repos_contains_all_12_swebench_verified_repos(self) -> None:
        expected = {
            "django/django",
            "sympy/sympy",
            "sphinx-doc/sphinx",
            "matplotlib/matplotlib",
            "scikit-learn/scikit-learn",
            "astropy/astropy",
            "pydata/xarray",
            "pytest-dev/pytest",
            "pylint-dev/pylint",
            "psf/requests",
            "mwaskom/seaborn",
            "pallets/flask",
        }
        self.assertEqual(len(eval_specs.SUPPORTED_REPOS), 12)
        self.assertEqual(set(eval_specs.SUPPORTED_REPOS), expected)

    def test_default_eval_network_repos_and_default_eval_block_network(self) -> None:
        self.assertEqual(eval_specs.DEFAULT_EVAL_NETWORK_REPOS, ("psf/requests",))
        self.assertFalse(eval_specs.default_eval_block_network("psf/requests"))
        self.assertFalse(eval_specs.default_eval_block_network("psf__requests-5414"))
        self.assertFalse(eval_specs.default_eval_block_network(" psf/requests "))

        for repo in eval_specs.SUPPORTED_REPOS:
            if repo == "psf/requests":
                self.assertFalse(eval_specs.default_eval_block_network(repo))
            else:
                self.assertTrue(eval_specs.default_eval_block_network(repo), msg=repo)

        self.assertTrue(eval_specs.default_eval_block_network("django__django-11099"))
        self.assertTrue(eval_specs.default_eval_block_network("astropy__astropy-8872"))
        self.assertTrue(eval_specs.default_eval_block_network("pallets__flask-5014"))

    def test_infer_repo_handles_hyphenated_instance_ids_and_explicit_repo(self) -> None:
        self.assertEqual(
            eval_specs.infer_repo({"instance_id": "scikit-learn__scikit-learn-13496"}),
            "scikit-learn/scikit-learn",
        )
        self.assertEqual(
            eval_specs.infer_repo("sphinx-doc__sphinx-8595"),
            "sphinx-doc/sphinx",
        )
        self.assertEqual(
            eval_specs.infer_repo("pytest-dev__pytest-7432"),
            "pytest-dev/pytest",
        )
        self.assertEqual(
            eval_specs.infer_repo(
                {"repo": "pydata/xarray", "instance_id": "custom_id_without_sep"}
            ),
            "pydata/xarray",
        )

    def test_django_directives_from_patch_and_asset_deletion_filtering(self) -> None:
        test_patch = "\n".join(
            [
                "diff --git a/tests/auth_tests/test_validators.py b/tests/auth_tests/test_validators.py",
                "index 1111111..2222222 100644",
                "--- a/tests/auth_tests/test_validators.py",
                "+++ b/tests/auth_tests/test_validators.py",
                "@@ -1,3 +1,4 @@",
                "diff --git a/tests/model_fields/tests.py b/tests/model_fields/tests.py",
                "--- a/tests/model_fields/tests.py",
                "+++ b/tests/model_fields/tests.py",
                "@@ -10,2 +10,5 @@",
                "diff --git a/tests/i18n/__init__.py b/tests/i18n/__init__.py",
                "--- a/tests/i18n/__init__.py",
                "+++ b/tests/i18n/__init__.py",
                "@@ -1,2 +1,3 @@",
                "diff --git a/tests/old_removed.py b/tests/old_removed.py",
                "deleted file mode 100644",
                "--- a/tests/old_removed.py",
                "+++ /dev/null",
                "diff --git a/tests/auth_tests/data/fixture.json b/tests/auth_tests/data/fixture.json",
                "--- a/tests/auth_tests/data/fixture.json",
                "+++ b/tests/auth_tests/data/fixture.json",
                "@@ -1 +1 @@",
                "diff --git a/django/contrib/auth/validators.py b/django/contrib/auth/validators.py",
                "--- a/django/contrib/auth/validators.py",
                "+++ b/django/contrib/auth/validators.py",
                "@@ -1 +1 @@",
            ]
        )
        directives = eval_specs.extract_test_directives("django/django", test_patch)
        self.assertEqual(
            directives,
            ["auth_tests.test_validators", "model_fields.tests", "i18n"],
        )
        cmd = eval_specs.build_eval_command("django/django", test_patch)
        self.assertEqual(
            cmd,
            "/opt/miniconda3/envs/testbed/bin/python ./tests/runtests.py "
            "--verbosity 2 --settings=test_sqlite --parallel 1 "
            "auth_tests.test_validators model_fields.tests i18n",
        )

    def test_django_directives_fallback_supports_py310_and_py311_method_ids(self) -> None:
        f2p = [
            "test_ascii_validator (auth_tests.test_validators.UsernameValidatorsTests)",
            "test_slug_field (model_fields.tests.SlugFieldTests.test_slug_field)",
        ]
        p2p = [
            "test_unicode_validator (auth_tests.test_validators.UsernameValidatorsTests.test_unicode_validator)",
        ]
        directives = eval_specs.extract_test_directives(
            "django/django", "", fail_to_pass=f2p, pass_to_pass=p2p
        )
        self.assertEqual(directives, ["auth_tests.test_validators", "model_fields.tests"])

    def test_sympy_and_sphinx_commands_and_asset_filtering(self) -> None:
        sympy_patch = (
            "diff --git a/sympy/core/tests/test_arit.py b/sympy/core/tests/test_arit.py\n"
            "--- a/sympy/core/tests/test_arit.py\n"
            "+++ b/sympy/core/tests/test_arit.py\n"
            "@@ -1,2 +1,3 @@\n"
        )
        self.assertEqual(
            eval_specs.build_eval_command("sympy/sympy", sympy_patch),
            "PYTHONWARNINGS='ignore::UserWarning,ignore::SyntaxWarning' "
            "/opt/miniconda3/envs/testbed/bin/python bin/test -C --verbose "
            "sympy/core/tests/test_arit.py",
        )

        sphinx_patch = (
            "diff --git a/tests/roots/test-root/index.rst b/tests/roots/test-root/index.rst\n"
            "--- a/tests/roots/test-root/index.rst\n"
            "+++ b/tests/roots/test-root/index.rst\n"
            "@@ -1 +1,2 @@\n"
            "diff --git a/tests/test_build_html.py b/tests/test_build_html.py\n"
            "--- a/tests/test_build_html.py\n"
            "+++ b/tests/test_build_html.py\n"
            "@@ -10,3 +10,6 @@\n"
        )
        self.assertEqual(
            eval_specs.build_eval_command("sphinx-doc/sphinx", sphinx_patch),
            "/opt/miniconda3/envs/testbed/bin/tox --current-env -epy39 -v -- -rA "
            "tests/test_build_html.py",
        )

    def test_all_nine_pytest_repos_build_compatible_pytest_command_and_fallback(self) -> None:
        pytest_repos = [
            ("matplotlib/matplotlib", "lib/matplotlib/tests/test_axes.py"),
            ("scikit-learn/scikit-learn", "sklearn/metrics/tests/test_classification.py"),
            ("astropy/astropy", "astropy/io/fits/tests/test_hdulist.py"),
            ("pydata/xarray", "xarray/tests/test_dataset.py"),
            ("pytest-dev/pytest", "testing/test_collection.py"),
            ("pylint-dev/pylint", "tests/checkers/unittest_variables.py"),
            ("psf/requests", "tests/test_requests.py"),
            ("mwaskom/seaborn", "tests/test_categorical.py"),
            ("pallets/flask", "tests/test_basic.py"),
        ]
        asset_only_patch = (
            "diff --git a/data/sample.fits b/data/sample.fits\n"
            "--- a/data/sample.fits\n"
            "+++ b/data/sample.fits\n"
            "@@ -1 +1 @@\n"
            "diff --git a/data/matrix.npz b/data/matrix.npz\n"
            "--- a/data/matrix.npz\n"
            "+++ b/data/matrix.npz\n"
            "@@ -1 +1 @@\n"
        )
        for repo, test_file in pytest_repos:
            cmd = eval_specs.build_eval_command(
                repo,
                asset_only_patch,
                fail_to_pass=[f"{test_file}::test_bug_fix[case1]"],
                pass_to_pass=[f"{test_file}::test_regression"],
            )
            self.assertNotIn("--no-header", cmd)
            if repo == "astropy/astropy":
                self.assertEqual(
                    cmd,
                    "/opt/miniconda3/envs/testbed/bin/pytest -rA --tb=short "
                    f"-o addopts= -p no:cacheprovider -W ignore::DeprecationWarning {test_file}",
                )
            else:
                self.assertEqual(
                    cmd,
                    f"/opt/miniconda3/envs/testbed/bin/pytest -rA --tb=short -p no:cacheprovider {test_file}",
                )

    def test_astropy_eval_command_overrides_addopts_and_ignores_deprecation_warnings(self) -> None:
        astropy_patch = (
            "diff --git a/astropy/units/tests/test_quantity.py b/astropy/units/tests/test_quantity.py\n"
            "--- a/astropy/units/tests/test_quantity.py\n"
            "+++ b/astropy/units/tests/test_quantity.py\n"
            "@@ -1 +1,2 @@\n"
        )
        expected = (
            "/opt/miniconda3/envs/testbed/bin/pytest -rA --tb=short "
            "-o addopts= -p no:cacheprovider -W ignore::DeprecationWarning "
            "astropy/units/tests/test_quantity.py"
        )
        self.assertEqual(
            eval_specs.build_eval_command("astropy/astropy", astropy_patch),
            expected,
        )
        self.assertEqual(
            eval_specs.build_eval_command("astropy__astropy-8872", astropy_patch),
            expected,
        )

    def test_extract_patch_target_paths_handles_modify_delete_new_rename_and_dedup(self) -> None:
        patch_text = "\n".join(
            [
                "diff --git a/sympy/combinatorics/tests/test_permutations.py b/sympy/combinatorics/tests/test_permutations.py",
                "index 111..222 100644",
                "--- a/sympy/combinatorics/tests/test_permutations.py",
                "+++ b/sympy/combinatorics/tests/test_permutations.py",
                "@@ -345,1 +345,5 @@",
                "diff --git a/tests/data/fixture.json b/tests/data/fixture.json",
                "--- a/tests/data/fixture.json",
                "+++ b/tests/data/fixture.json",
                "@@ -1 +1 @@",
                "diff --git a/tests/legacy_test.py b/tests/legacy_test.py",
                "deleted file mode 100644",
                "--- a/tests/legacy_test.py",
                "+++ /dev/null",
                "diff --git a/tests/new_regression.py b/tests/new_regression.py",
                "new file mode 100644",
                "index 000..333",
                "--- /dev/null",
                "+++ b/tests/new_regression.py",
                "@@ -0,0 +1,4 @@",
                "diff --git a/tests/created_by_header_only.py b/tests/created_by_header_only.py",
                "--- /dev/null",
                "+++ b/tests/created_by_header_only.py",
                "@@ -0,0 +1,2 @@",
                "diff --git a/tests/old_name.py b/tests/renamed_target.py",
                "similarity index 98%",
                "rename from tests/old_name.py",
                "rename to tests/renamed_target.py",
                "--- a/tests/old_name.py",
                "+++ b/tests/renamed_target.py",
                "@@ -1 +1 @@",
                # Duplicate entry to verify deduplication preserves first-seen order
                "diff --git a/sympy/combinatorics/tests/test_permutations.py b/sympy/combinatorics/tests/test_permutations.py",
                "--- a/sympy/combinatorics/tests/test_permutations.py",
                "+++ b/sympy/combinatorics/tests/test_permutations.py",
                "@@ -10,1 +10,2 @@",
            ]
        )
        reset_paths, new_paths = eval_specs.extract_patch_target_paths(patch_text)
        self.assertEqual(
            reset_paths,
            [
                "sympy/combinatorics/tests/test_permutations.py",
                "tests/data/fixture.json",
                "tests/legacy_test.py",
                "tests/old_name.py",
            ],
        )
        self.assertEqual(
            new_paths,
            [
                "tests/new_regression.py",
                "tests/created_by_header_only.py",
                "tests/renamed_target.py",
            ],
        )
        # Ensure _extract_modified_py_files reuses _iter_diff_entries cleanly
        self.assertEqual(
            eval_specs._extract_modified_py_files(patch_text),
            [
                "sympy/combinatorics/tests/test_permutations.py",
                "tests/new_regression.py",
                "tests/created_by_header_only.py",
                "tests/renamed_target.py",
            ],
        )


class EvalSpecsGradingTests(unittest.TestCase):
    def test_grade_django_single_line_multiline_docstring_py311_and_expected_failure(self) -> None:
        django_output = "\n".join(
            [
                "Creating test database for alias 'default'...",
                "test_ascii_validator (auth_tests.test_validators.UsernameValidatorsTests) ... ok",
                "test_multiline_doc (auth_tests.test_validators.UsernameValidatorsTests)",
                "Verify that validator handles edge cases (like trailing newline)",
                "across a four-line docstring description",
                "without confusing the parser",
                "on line four ... ok",
                "test_py311_style (auth_tests.test_validators.UsernameValidatorsTests.test_py311_style) ... ok",
                "test_known_xfail (auth_tests.test_validators.UsernameValidatorsTests) ... expected failure",
                "----------------------------------------------------------------------",
                "Ran 4 tests in 0.012s",
                "OK (expected failures=1)",
            ]
        )
        res = eval_specs.grade_eval_output(
            repo="django/django",
            output=django_output,
            fail_to_pass=[
                "test_ascii_validator (auth_tests.test_validators.UsernameValidatorsTests)",
                "test_multiline_doc (auth_tests.test_validators.UsernameValidatorsTests)",
                "test_py311_style (auth_tests.test_validators.UsernameValidatorsTests)",
            ],
            pass_to_pass=[
                "test_known_xfail (auth_tests.test_validators.UsernameValidatorsTests)",
            ],
            exit_code=0,
            test_directives=["auth_tests.test_validators"],
        )
        self.assertTrue(res["resolved"])
        self.assertTrue(res["runner_exit_zero"])
        self.assertEqual(res["fail_to_pass"]["passed"], 3)
        self.assertEqual(res["pass_to_pass"]["passed"], 1)
        self.assertEqual(res["fail_to_pass"]["failed"], [])
        self.assertEqual(res["fail_to_pass"]["missing"], [])

    def test_grade_django_detects_failures_and_missing_or_skipped_tests(self) -> None:
        django_output = "\n".join(
            [
                "test_good (app.tests.SampleTests) ... ok",
                "test_broken (app.tests.SampleTests) ... FAIL",
                "test_skipped_one (app.tests.SampleTests) ... skipped 'SQLite unsupported'",
            ]
        )
        res = eval_specs.grade_eval_output(
            repo="django/django",
            output=django_output,
            fail_to_pass=[
                "test_broken (app.tests.SampleTests)",
                "test_not_ran (app.tests.SampleTests)",
            ],
            pass_to_pass=[
                "test_good (app.tests.SampleTests)",
                "test_skipped_one (app.tests.SampleTests)",
            ],
            exit_code=1,
        )
        self.assertFalse(res["resolved"])
        self.assertFalse(res["runner_exit_zero"])
        self.assertEqual(res["fail_to_pass"]["failed"], ["test_broken (app.tests.SampleTests)"])
        self.assertEqual(res["fail_to_pass"]["missing"], ["test_not_ran (app.tests.SampleTests)"])
        self.assertEqual(
            res["pass_to_pass"]["missing"], ["test_skipped_one (app.tests.SampleTests)"]
        )

    def test_grade_sympy_verbose_runner_and_pytest_fallback(self) -> None:
        sympy_verbose = "\n".join(
            [
                "============================= test process starts ==============================",
                "sympy/core/tests/test_arit.py[5]",
                "test_add_mul ok",
                "test_known_issue f",
                "test_div_zero F",
                "test_boom E",
                "test_optional s",
            ]
        )
        res_fail = eval_specs.grade_eval_output(
            repo="sympy/sympy",
            output=sympy_verbose,
            fail_to_pass=["test_add_mul", "test_div_zero"],
            pass_to_pass=["test_known_issue", "test_optional"],
            exit_code=1,
        )
        self.assertFalse(res_fail["resolved"])
        self.assertEqual(res_fail["fail_to_pass"]["passed"], 1)
        self.assertEqual(res_fail["fail_to_pass"]["failed"], ["test_div_zero"])
        self.assertEqual(res_fail["pass_to_pass"]["passed"], 1)
        self.assertEqual(res_fail["pass_to_pass"]["missing"], ["test_optional"])

        sympy_pass = "\n".join(
            [
                "sympy/core/tests/test_arit.py[2]",
                "test_add_mul ok",
                "test_known_issue f",
            ]
        )
        res_ok = eval_specs.grade_eval_output(
            repo="sympy/sympy",
            output=sympy_pass,
            fail_to_pass=["test_add_mul"],
            pass_to_pass=["test_known_issue"],
            exit_code=0,
        )
        self.assertTrue(res_ok["resolved"])

        sympy_pytest_out = "\n".join(
            [
                "=========================== short test summary info ============================",
                "PASSED sympy/core/tests/test_arit.py::test_add_mul",
                "PASSED sympy/core/tests/test_arit.py::test_known_issue",
            ]
        )
        res_pytest = eval_specs.grade_eval_output(
            repo="sympy/sympy",
            output=sympy_pytest_out,
            fail_to_pass=["test_add_mul"],
            pass_to_pass=["sympy/core/tests/test_arit.py::test_known_issue"],
            exit_code=0,
        )
        self.assertTrue(res_pytest["resolved"])

    def test_grade_pytest_handles_parametrized_brackets_reasons_and_errors(self) -> None:
        pytest_out = "\n".join(
            [
                "=========================== short test summary info ============================",
                "PASSED ./tests/test_calc.py::test_op[param-1-param-2]",
                "PASSED tests/test_calc.py::test_spaces[10 - 3]",
                "FAILED tests/test_calc.py::test_bad[a - b] - AssertionError: expected a - b == 0",
                "ERROR tests/test_calc.py::test_fixture_boom[x-y] - RuntimeError: setup failed - bad env",
            ]
        )
        graded_fail = eval_specs.grade_eval_output(
            repo="pytest-dev/pytest",
            output=pytest_out,
            fail_to_pass=[
                "tests/test_calc.py::test_op[param-1-param-2]",
                "tests/test_calc.py::test_bad[a - b]",
            ],
            pass_to_pass=[
                "tests/test_calc.py::test_spaces[10 - 3]",
                "tests/test_calc.py::test_fixture_boom[x-y]",
            ],
            exit_code=1,
        )
        self.assertFalse(graded_fail["resolved"])
        self.assertEqual(graded_fail["fail_to_pass"]["passed"], 1)
        self.assertEqual(
            graded_fail["fail_to_pass"]["failed"], ["tests/test_calc.py::test_bad[a - b]"]
        )
        self.assertEqual(graded_fail["pass_to_pass"]["passed"], 1)
        self.assertEqual(
            graded_fail["pass_to_pass"]["failed"],
            ["tests/test_calc.py::test_fixture_boom[x-y]"],
        )

        # Verbose-only fallback when -rA summary block is absent
        verbose_only = "\n".join(
            [
                "tests/test_requests.py::test_PreparedRequest[param-1-param-2] PASSED [ 50%]",
                "tests/test_requests.py::test_redirect PASSED [100%]",
            ]
        )
        graded_pass = eval_specs.grade_eval_output(
            repo="psf/requests",
            output=verbose_only,
            fail_to_pass=["tests/test_requests.py::test_PreparedRequest[param-1-param-2]"],
            pass_to_pass=["tests/test_requests.py::test_redirect"],
            exit_code=0,
        )
        self.assertTrue(graded_pass["resolved"])

    def test_grade_pytest_truncated_parquet_brackets_and_container_expanded_paths(self) -> None:
        pytest_7490_out = "\n".join(
            [
                "=========================== short test summary info ============================",
                "PASSED testing/test_skipping.py::TestXFail::test_xfail_raises[TypeError-TypeError-*1 xfailed*]",
                'PASSED testing/test_skipping.py::TestSkipif::test_skipif_reporting[True, reason="invalid platform"]',
                "PASSED testing/test_skipping.py::test_new_fix",
            ]
        )
        res_pytest = eval_specs.grade_eval_output(
            repo="pytest-dev/pytest",
            output=pytest_7490_out,
            fail_to_pass=["testing/test_skipping.py::test_new_fix"],
            pass_to_pass=[
                "testing/test_skipping.py::TestXFail::test_xfail_raises[TypeError-TypeError-*1",
                "testing/test_skipping.py::TestSkipif::test_skipif_reporting[True,",
            ],
            exit_code=0,
        )
        self.assertTrue(res_pytest["resolved"])
        self.assertEqual(res_pytest["pass_to_pass"]["passed"], 2)

        pylint_6528_out = "\n".join(
            [
                "=========================== short test summary info ============================",
                "PASSED tests/test_self.py::TestCallbackOptions::test_output_of_callback_options[command3-Confidence(name='HIGH', description=]",
                'PASSED tests/test_self.py::TestRunTC::test_output_file_can_be_combined_with_output_format_option[json-"message": "ok"]',
                "PASSED tests/test_self.py::TestRunTC::test_stdin[/testbed/tests/mymodule.py-mymodule-/testbed/tests/mymodule.py]",
                "FAILED tests/test_self.py::TestRunTC::test_stdin[mymodule.py-mymodule-mymodule.py] - AssertionError: sibling failed",
                "PASSED tests/test_self.py::test_fix",
            ]
        )
        res_pylint = eval_specs.grade_eval_output(
            repo="pylint-dev/pylint",
            output=pylint_6528_out,
            fail_to_pass=["tests/test_self.py::test_fix"],
            pass_to_pass=[
                "tests/test_self.py::TestCallbackOptions::test_output_of_callback_options[command3-Confidence(name='HIGH',",
                'tests/test_self.py::TestRunTC::test_output_file_can_be_combined_with_output_format_option[json-"message":',
                "tests/test_self.py::TestRunTC::test_stdin[/mymodule.py]",
            ],
            exit_code=1,
        )
        # Sibling test_stdin[mymodule.py-...] FAILED must NOT match test_stdin[/mymodule.py]!
        self.assertTrue(res_pylint["resolved"])
        self.assertEqual(res_pylint["pass_to_pass"]["passed"], 3)

        # Negative guard: closed brackets do NOT trigger prefix fallback
        closed_out = "\n".join(
            [
                "=========================== short test summary info ============================",
                "PASSED tests/test_self.py::test_fn[a-extra]",
            ]
        )
        res_closed = eval_specs.grade_eval_output(
            repo="pylint-dev/pylint",
            output=closed_out,
            fail_to_pass=["tests/test_self.py::test_fn[a]"],
            pass_to_pass=[],
            exit_code=0,
        )
        self.assertFalse(res_closed["resolved"])
        self.assertEqual(res_closed["fail_to_pass"]["missing"], ["tests/test_self.py::test_fn[a]"])

    def test_grade_pytest_truncated_and_expanded_paths_fail_conservatively_on_failure(self) -> None:
        mixed_out = "\n".join(
            [
                "=========================== short test summary info ============================",
                "PASSED testing/test_skipping.py::TestSkipif::test_skipif_reporting[True, reason='mac']",
                "FAILED testing/test_skipping.py::TestSkipif::test_skipif_reporting[True, reason='linux'] - AssertionError",
                "FAILED tests/test_self.py::TestRunTC::test_stdin[/testbed/tests/mymodule.py-alt] - AssertionError",
                "PASSED tests/test_self.py::test_fix",
            ]
        )
        res = eval_specs.grade_eval_output(
            repo="pytest-dev/pytest",
            output=mixed_out,
            fail_to_pass=["tests/test_self.py::test_fix"],
            pass_to_pass=[
                "testing/test_skipping.py::TestSkipif::test_skipif_reporting[True,",
                "tests/test_self.py::TestRunTC::test_stdin[/mymodule.py]",
            ],
            exit_code=1,
        )
        self.assertFalse(res["resolved"])
        self.assertEqual(
            res["pass_to_pass"]["failed"],
            [
                "testing/test_skipping.py::TestSkipif::test_skipif_reporting[True,",
                "tests/test_self.py::TestRunTC::test_stdin[/mymodule.py]",
            ],
        )


class BillingAndCircuitBreakerTests(unittest.TestCase):
    def test_parse_billing_summary_handles_ansi_dollar_signs_and_credits(self) -> None:
        ansi_text = (
            "\x1b[1mModal Billing Summary\x1b[0m\n"
            "\x1b[36mMetered Cost:\x1b[0m    $0.42\n"
            "Credits:        -$0.42\n"
            "\x1b[32mBilled Cost:\x1b[0m     $0.00\n"
        )
        parsed = modal_batch.parse_billing_summary(ansi_text)
        self.assertAlmostEqual(parsed["metered_cost"], 0.42)
        self.assertAlmostEqual(parsed["credits"], -0.42)
        self.assertAlmostEqual(parsed["billed_cost"], 0.0)

        no_dollar_text = (
            "Metered Cost:    1.25\n"
            "Credits:        -1.25\n"
            "Billed Cost:     0.00\n"
        )
        parsed_plain = modal_batch.parse_billing_summary(no_dollar_text)
        self.assertAlmostEqual(parsed_plain["metered_cost"], 1.25)
        self.assertAlmostEqual(parsed_plain["credits"], -1.25)
        self.assertAlmostEqual(parsed_plain["billed_cost"], 0.0)

        with self.assertRaises(ValueError):
            modal_batch.parse_billing_summary("Unrelated CLI output without billing fields")

    def test_circuit_breaker_stays_closed_within_starter_credits_and_budget(self) -> None:
        snapshots = iter(
            [
                "Metered Cost: $10.00\nCredits: -$10.00\nBilled Cost: $0.00",
                "Metered Cost: $12.50\nCredits: -$12.50\nBilled Cost: $0.00",
            ]
        )
        breaker = modal_batch.BillingCircuitBreaker(
            max_budget_usd=5.0, billing_fetcher=lambda: next(snapshots)
        )
        breaker.check("pre-batch")
        self.assertFalse(breaker.tripped)
        state = breaker.check("post-batch")
        self.assertFalse(state["tripped"])
        self.assertAlmostEqual(state["metered_delta_usd"], 2.50)

    def test_circuit_breaker_trips_on_nonzero_billed_cost(self) -> None:
        snapshots = iter(
            [
                "Metered Cost: $10.00\nCredits: -$10.00\nBilled Cost: $0.00",
                "Metered Cost: $10.20\nCredits: -$10.00\nBilled Cost: $0.20",
            ]
        )
        breaker = modal_batch.BillingCircuitBreaker(
            max_budget_usd=5.0, billing_fetcher=lambda: next(snapshots)
        )
        breaker.check("pre-batch")
        self.assertFalse(breaker.tripped)
        breaker.check("pre-dispatch:inst-2")
        self.assertTrue(breaker.tripped)
        self.assertIn("Billed Cost", breaker.reason or "")

    def test_circuit_breaker_trips_when_metered_delta_reaches_max_budget(self) -> None:
        snapshots = iter(
            [
                "Metered Cost: $2.00\nCredits: -$2.00\nBilled Cost: $0.00",
                "Metered Cost: $7.00\nCredits: -$7.00\nBilled Cost: $0.00",
            ]
        )
        breaker = modal_batch.BillingCircuitBreaker(
            max_budget_usd=5.0, billing_fetcher=lambda: next(snapshots)
        )
        breaker.check("pre-batch")
        breaker.check("pre-dispatch:inst-3")
        self.assertTrue(breaker.tripped)
        self.assertAlmostEqual(breaker.metered_delta_usd, 5.0)
        self.assertIn("Metered spend delta", breaker.reason or "")


class BatchSamplingDryRunAndExecutionTests(unittest.TestCase):
    def _build_12_repo_dataset(self, per_repo: int = 2) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for repo in eval_specs.SUPPORTED_REPOS:
            slug_prefix = repo.replace("/", "__")
            for i in range(1, per_repo + 1):
                iid = f"{slug_prefix}-{1000 + i}"
                if repo == "django/django":
                    test_patch = (
                        f"diff --git a/tests/app_{i}/tests.py b/tests/app_{i}/tests.py\n"
                        f"--- a/tests/app_{i}/tests.py\n"
                        f"+++ b/tests/app_{i}/tests.py\n"
                        "@@ -1 +1,2 @@\n"
                    )
                    f2p = [f"test_fix_{i} (app_{i}.tests.FixTests)"]
                else:
                    test_patch = (
                        f"diff --git a/tests/test_mod_{i}.py b/tests/test_mod_{i}.py\n"
                        f"--- a/tests/test_mod_{i}.py\n"
                        f"+++ b/tests/test_mod_{i}.py\n"
                        "@@ -1 +1,2 @@\n"
                    )
                    f2p = [f"tests/test_mod_{i}.py::test_fix_{i}"]
                rows.append(
                    {
                        "instance_id": iid,
                        "repo": repo,
                        "base_commit": "deadbeef1234",
                        "problem_statement": f"Fix issue in {iid}",
                        "test_patch": test_patch,
                        "FAIL_TO_PASS": json.dumps(f2p),
                        "PASS_TO_PASS": json.dumps([]),
                    }
                )
        return rows

    def test_clamp_concurrency_enforces_1_to_3_bounds_and_default_is_2(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(modal_batch.clamp_concurrency(0), 1)
            self.assertEqual(modal_batch.clamp_concurrency(-2), 1)
            self.assertEqual(modal_batch.clamp_concurrency(2), 2)
            self.assertEqual(modal_batch.clamp_concurrency(8), 3)
        self.assertIn("clamping to 1", buf.getvalue())
        self.assertIn("clamping to 3", buf.getvalue())

        batch_args = modal_batch.build_arg_parser().parse_args([])
        self.assertEqual(batch_args.concurrency, 2)
        self.assertEqual(batch_args.max_turns, 120)
        self.assertEqual(batch_args.sandbox_timeout, 900)
        self.assertEqual(batch_args.agent_timeout, 720)
        self.assertFalse(batch_args.re_eval)
        self.assertFalse(batch_args.allow_eval_network)
        self.assertIsNone(batch_args.allow_network_repos)
        self.assertFalse(batch_args.strict_offline_eval)

        run_batch_params = inspect.signature(modal_batch.run_batch).parameters
        self.assertEqual(run_batch_params["max_turns"].default, 120)
        self.assertEqual(run_batch_params["agent_timeout"].default, 720)
        self.assertEqual(run_batch_params["sandbox_timeout"].default, 900)
        self.assertFalse(run_batch_params["strict_offline_eval"].default)

        canary_args = modal_canary.build_arg_parser().parse_args([])
        self.assertEqual(canary_args.max_turns, 120)
        self.assertEqual(canary_args.sandbox_timeout, 900)
        self.assertEqual(canary_args.agent_timeout, 720)
        self.assertFalse(canary_args.eval_only)
        self.assertFalse(canary_args.allow_eval_network)
        self.assertFalse(canary_args.strict_offline_eval)
        self.assertIsNone(
            inspect.signature(modal_canary.evaluate_patch).parameters["eval_block_network"].default
        )
        self.assertIsNone(
            inspect.signature(modal_canary.execute_instance).parameters["eval_block_network"].default
        )

    def test_stratified_selection_covers_all_12_repos_deterministically(self) -> None:
        dataset = self._build_12_repo_dataset(per_repo=3)
        pick_a = modal_batch.select_instances(
            dataset, stratified=True, seed=42, limit=12
        )
        pick_b = modal_batch.select_instances(
            list(reversed(dataset)), stratified=True, seed=42, limit=12
        )
        self.assertEqual([r["instance_id"] for r in pick_a], [r["instance_id"] for r in pick_b])
        self.assertEqual(len(pick_a), 12)
        self.assertEqual({r["repo"] for r in pick_a}, set(eval_specs.SUPPORTED_REPOS))

    def test_instance_file_and_repo_filters(self) -> None:
        dataset = self._build_12_repo_dataset(per_repo=2)
        with tempfile.TemporaryDirectory() as tmp:
            ids_file = Path(tmp) / "ids.txt"
            ids_file.write_text(
                "# comment line\n"
                "sympy__sympy-1002\n"
                "django__django-1001, pytest-dev__pytest-1001\n",
                encoding="utf-8",
            )
            filtered = modal_batch.select_instances(
                dataset,
                instances=f"@{ids_file}",
                repos="django/django,sympy/sympy",
                limit=10,
            )
            self.assertEqual(
                [r["instance_id"] for r in filtered],
                ["sympy__sympy-1002", "django__django-1001"],
            )

    def test_dry_run_cli_on_jsonl_fixture_succeeds_without_modal_or_enginedge(self) -> None:
        dataset = self._build_12_repo_dataset(per_repo=1)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp).resolve()
            fixture_path = tmp_path / "fixture.jsonl"
            fixture_path.write_text(
                "\n".join(json.dumps(r) for r in dataset) + "\n", encoding="utf-8"
            )
            batch_out = tmp_path / "batch_preview"

            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = modal_batch.main(
                    [
                        "--parquet-path",
                        str(fixture_path),
                        "--output-dir",
                        str(batch_out),
                        "--stratified",
                        "--seed",
                        "42",
                        "--limit",
                        "4",
                        "--dry-run",
                        "--enginedge-bin",
                        str(tmp_path / "missing_enginedge_binary"),
                    ]
                )

            self.assertEqual(rc, 0)
            out_text = stdout_buf.getvalue()
            for col in ("instance_id", "repo", "primary_image", "eval_cmd", "resume_status"):
                self.assertIn(col, out_text)
            self.assertFalse(batch_out.exists())

    def test_batch_loop_resume_retry_errors_and_artifacts(self) -> None:
        dataset = self._build_12_repo_dataset(per_repo=1)[:3]
        calls: list[str] = []
        calls_lock = threading.Lock()

        def fake_executor(instance: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            iid = instance["instance_id"]
            with calls_lock:
                calls.append(iid)
                attempt_num = calls.count(iid)
            if iid == dataset[1]["instance_id"] and attempt_num == 1:
                raise RuntimeError("transient network glitch")
            is_resolved = iid != dataset[2]["instance_id"]
            return {
                "instance_id": iid,
                "repo": instance["repo"],
                "image": f"ghcr.io/epoch-research/swe-bench.eval.x86_64.{iid}:latest",
                "profile": kwargs["profile"],
                "model": kwargs["model"],
                "model_name_or_path": f"dalembert-swe_bench-{kwargs['model']}",
                "model_patch": f"diff --git a/x.py b/x.py\n# patch for {iid}\n",
                "max_turns": kwargs["max_turns"],
                "solver_rc": 0,
                "solver_elapsed_sec": 12.5,
                "eval_elapsed_sec": 4.2,
                "audit": {
                    "phases_seen": ["locate", "reproduce", "patch_and_verify"],
                    "cloud_osint_hits": [],
                    "cloud_osint_count": 0,
                },
                "patch_bytes": 42,
                "eval_cmd": "pytest",
                "eval_summary": {
                    "evaluated": True,
                    "exit_code": 0 if is_resolved else 1,
                    "runner_exit_zero": is_resolved,
                    "test_directives": [],
                    "fail_to_pass": {"total": 1, "passed": 1 if is_resolved else 0, "failed": [], "missing": []},
                    "pass_to_pass": {"total": 0, "passed": 0, "failed": [], "missing": []},
                    "resolved": is_resolved,
                },
                "resolved": is_resolved,
                "error": None,
            }

        billing_ok = lambda: "Metered Cost: $0.50\nCredits: -$0.50\nBilled Cost: $0.00"

        with tempfile.TemporaryDirectory() as tmp:
            batch_dir = Path(tmp) / "batch_test_run"

            # Pass 1: runs all 3; instance[1] errors
            sum1 = modal_batch.run_batch(
                dataset,
                batch_dir=batch_dir,
                batch_name="batch_test_run",
                executor=fake_executor,
                billing_fetcher=billing_ok,
            )
            self.assertEqual(len(calls), 3)
            self.assertCountEqual(calls[:3], [d["instance_id"] for d in dataset])
            self.assertEqual(sum1["completed_count"], 3)
            self.assertEqual(sum1["resolved_count"], 1)
            self.assertEqual(sum1["error_count"], 1)

            # Pass 2: --resume without --retry-errors skips all 3 cached instances
            sum2 = modal_batch.run_batch(
                dataset,
                batch_dir=batch_dir,
                batch_name="batch_test_run",
                resume=True,
                retry_errors=False,
                executor=fake_executor,
                billing_fetcher=billing_ok,
            )
            self.assertEqual(len(calls), 3)  # zero new executions!
            self.assertEqual(sum2["resumed_count"], 3)
            self.assertEqual(sum2["executed_count"], 0)

            # Pass 3: --resume + --retry-errors re-runs ONLY instance[1], which now resolves!
            sum3 = modal_batch.run_batch(
                dataset,
                batch_dir=batch_dir,
                batch_name="batch_test_run",
                resume=True,
                retry_errors=True,
                executor=fake_executor,
                billing_fetcher=billing_ok,
            )
            self.assertEqual(calls[3:], [dataset[1]["instance_id"]])
            self.assertEqual(sum3["resumed_count"], 2)
            self.assertEqual(sum3["executed_count"], 1)
            self.assertEqual(sum3["resolved_count"], 2)
            self.assertEqual(sum3["error_count"], 0)
            self.assertAlmostEqual(sum3["pass_at_1"], round(2 / 3, 4))

            # Verify generated artifacts on disk
            pred_lines = (batch_dir / "predictions.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(pred_lines), 3)
            pred_ids = [json.loads(line)["instance_id"] for line in pred_lines]
            self.assertEqual(pred_ids, [d["instance_id"] for d in dataset])

            saved_summary = json.loads((batch_dir / "batch_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(saved_summary["resolved_count"], 2)
            self.assertEqual(saved_summary["phase_stats"]["full_3_phase_count"], 3)

            report_md = (batch_dir / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("## Summary Metrics", report_md)
            self.assertIn("## Billing Guardrail Status", report_md)
            self.assertIn("## Per-Repository Pass@1", report_md)
            self.assertIn("## Per-Instance Results", report_md)

    def test_staggered_dispatch_applies_between_concurrent_workers(self) -> None:
        dataset = self._build_12_repo_dataset(per_repo=1)[:3]
        recorded_sleeps: list[float] = []

        def fake_executor(instance: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            return {
                "instance_id": instance["instance_id"],
                "repo": instance["repo"],
                "model_patch": "diff --git a/a.py b/a.py\n",
                "solver_rc": 0,
                "solver_elapsed_sec": 1.0,
                "audit": {"phases_seen": ["locate"], "cloud_osint_hits": [], "cloud_osint_count": 0},
                "eval_summary": {"evaluated": True, "resolved": True},
                "resolved": True,
                "error": None,
            }

        billing_ok = lambda: "Metered Cost: $0.10\nCredits: -$0.10\nBilled Cost: $0.00"

        with tempfile.TemporaryDirectory() as tmp:
            summary = modal_batch.run_batch(
                dataset,
                batch_dir=Path(tmp) / "stagger_batch",
                batch_name="stagger_batch",
                concurrency=2,
                dispatch_stagger_sec=1.5,
                sleep_fn=recorded_sleeps.append,
                executor=fake_executor,
                billing_fetcher=billing_ok,
            )
            self.assertEqual(summary["completed_count"], 3)
            # First dispatch has 0 wait; dispatches #2 and #3 stagger by 1.5s each!
            self.assertEqual(recorded_sleeps, [1.5, 1.5])

    def test_batch_circuit_breaker_halts_mid_batch_when_budget_exceeded(self) -> None:
        dataset = self._build_12_repo_dataset(per_repo=1)[:3]
        dispatched: list[str] = []

        # Billing sequence:
        # 1. pre-batch: $1.00
        # 2. pre-dispatch inst[0]: $1.00 -> runs inst[0]
        # 3. pre-dispatch inst[1]: $3.60 (delta $2.60 >= max_budget $2.50) -> TRIPS!
        # 4. post-batch: $3.60
        billing_snapshots = iter(
            [
                "Metered Cost: $1.00\nCredits: -$1.00\nBilled Cost: $0.00",
                "Metered Cost: $1.00\nCredits: -$1.00\nBilled Cost: $0.00",
                "Metered Cost: $3.60\nCredits: -$3.60\nBilled Cost: $0.00",
                "Metered Cost: $3.60\nCredits: -$3.60\nBilled Cost: $0.00",
            ]
        )

        def fake_executor(instance: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            iid = instance["instance_id"]
            dispatched.append(iid)
            return {
                "instance_id": iid,
                "repo": instance["repo"],
                "model_patch": "diff --git a/a.py b/a.py\n",
                "solver_rc": 0,
                "solver_elapsed_sec": 5.0,
                "audit": {"phases_seen": ["locate"], "cloud_osint_hits": [], "cloud_osint_count": 0},
                "eval_summary": {"evaluated": True, "resolved": True},
                "resolved": True,
                "error": None,
            }

        with tempfile.TemporaryDirectory() as tmp:
            batch_dir = Path(tmp) / "cb_halt_batch"
            summary = modal_batch.run_batch(
                dataset,
                batch_dir=batch_dir,
                batch_name="cb_halt_batch",
                max_budget_usd=2.50,
                executor=fake_executor,
                billing_fetcher=lambda: next(billing_snapshots),
            )
            self.assertEqual(dispatched, [dataset[0]["instance_id"]])
            self.assertTrue(summary["billing"]["tripped"])
            self.assertEqual(summary["completed_count"], 1)
            self.assertEqual(summary["halted_count"], 2)
            report_md = (batch_dir / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("**TRIPPED**", report_md)

    def test_re_eval_targets_subset_preserves_siblings_solver_fields_and_per_repo_network(self) -> None:
        dataset = self._build_12_repo_dataset(per_repo=1)
        by_repo = {row["repo"]: row for row in dataset}
        sympy_inst = by_repo["sympy/sympy"]
        requests_inst = by_repo["psf/requests"]
        django_inst = by_repo["django/django"]
        subset = [sympy_inst, requests_inst, django_inst]

        solver_calls: list[str] = []
        eval_calls: list[tuple[str, bool, str]] = []
        eval_lock = threading.Lock()

        def fail_if_solver_called(*args: Any, **kwargs: Any) -> dict[str, Any]:
            solver_calls.append("called")
            raise AssertionError("Solver executor must NEVER be called in re_eval mode")

        def fake_eval_executor(
            instance: dict[str, Any],
            *,
            model_patch: str,
            app: Any,
            eval_block_network: bool,
            run_dir: Path,
        ) -> dict[str, Any]:
            iid = str(instance["instance_id"])
            with eval_lock:
                eval_calls.append((iid, eval_block_network, model_patch))
            return {
                "image": f"ghcr.io/epoch-research/swe-bench.eval.x86_64.{iid}:latest",
                "eval_cmd": "pytest -rA",
                "eval_elapsed_sec": 7.5,
                "eval_summary": {
                    "evaluated": True,
                    "exit_code": 0,
                    "runner_exit_zero": True,
                    "test_directives": [],
                    "fail_to_pass": {"total": 1, "passed": 1, "failed": [], "missing": []},
                    "pass_to_pass": {"total": 0, "passed": 0, "failed": [], "missing": []},
                    "resolved": True,
                },
                "resolved": True,
                "eval_block_network": eval_block_network,
            }

        billing_ok = lambda: "Metered Cost: $1.00\nCredits: -$1.00\nBilled Cost: $0.00"

        with tempfile.TemporaryDirectory() as tmp:
            batch_dir = Path(tmp) / "reeval_batch"
            instances_root = batch_dir / "instances"

            # Pre-populate all 3 instances: sympy & requests unresolved, django already resolved
            for inst, pre_resolved, solver_rc in (
                (sympy_inst, False, 124),
                (requests_inst, False, 0),
                (django_inst, True, 0),
            ):
                iid = inst["instance_id"]
                inst_dir = instances_root / iid
                inst_dir.mkdir(parents=True, exist_ok=True)
                patch_content = f"diff --git a/src.py b/src.py\n# saved patch {iid}\n"
                (inst_dir / "model.patch").write_text(patch_content, encoding="utf-8")
                (inst_dir / "enginedge_stdout.log").write_text(
                    "Phase 1/3 [:locate]\nPhase 2/3 [:reproduce]\nPhase 3/3 [:patch_and_verify]\n",
                    encoding="utf-8",
                )
                (inst_dir / "summary.json").write_text(
                    json.dumps(
                        {
                            "instance_id": iid,
                            "repo": inst["repo"],
                            "image": "old-image:latest",
                            "profile": "custom-prof",
                            "model": "sonnet-custom",
                            "model_name_or_path": "dalembert-swe_bench-sonnet-custom",
                            "model_patch": patch_content,
                            "max_turns": 60,
                            "solver_rc": solver_rc,
                            "solver_elapsed_sec": 321.5,
                            "eval_elapsed_sec": 99.0,
                            "audit": {
                                "phases_seen": ["locate", "reproduce", "patch_and_verify"],
                                "cloud_osint_hits": [],
                                "cloud_osint_count": 0,
                            },
                            "patch_bytes": len(patch_content),
                            "eval_cmd": "old-cmd",
                            "eval_summary": {"evaluated": True, "resolved": pre_resolved},
                            "resolved": pre_resolved,
                            "error": None,
                        }
                    ),
                    encoding="utf-8",
                )

            summary = modal_batch.run_batch(
                subset,
                batch_dir=batch_dir,
                batch_name="reeval_batch",
                re_eval=True,
                re_eval_instances=f"{sympy_inst['instance_id']},{requests_inst['instance_id']}",
                allow_network_repos="psf/requests",
                executor=fail_if_solver_called,
                eval_executor=fake_eval_executor,
                billing_fetcher=billing_ok,
            )

            self.assertEqual(solver_calls, [])
            self.assertEqual(
                {(iid, blk) for iid, blk, _ in eval_calls},
                {
                    (sympy_inst["instance_id"], True),
                    (requests_inst["instance_id"], False),
                },
            )
            self.assertEqual(summary["selected_count"], 3)
            self.assertEqual(summary["completed_count"], 3)
            self.assertEqual(summary["resumed_count"], 1)
            self.assertEqual(summary["executed_count"], 2)
            self.assertEqual(summary["resolved_count"], 3)
            self.assertEqual(summary["error_count"], 0)
            self.assertAlmostEqual(summary["pass_at_1"], 1.0)

            # Verify sympy summary preserved solver fields & patch on disk while updating eval fields
            sympy_saved = json.loads(
                (instances_root / sympy_inst["instance_id"] / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(sympy_saved["profile"], "custom-prof")
            self.assertEqual(sympy_saved["model"], "sonnet-custom")
            self.assertEqual(sympy_saved["model_name_or_path"], "dalembert-swe_bench-sonnet-custom")
            self.assertEqual(sympy_saved["max_turns"], 60)
            self.assertEqual(sympy_saved["solver_rc"], 124)
            self.assertEqual(sympy_saved["solver_elapsed_sec"], 321.5)
            self.assertEqual(
                sympy_saved["audit"]["phases_seen"], ["locate", "reproduce", "patch_and_verify"]
            )
            self.assertTrue(sympy_saved["resolved"])
            self.assertTrue(sympy_saved["eval_block_network"])
            self.assertEqual(sympy_saved["eval_elapsed_sec"], 7.5)
            self.assertEqual(
                (instances_root / sympy_inst["instance_id"] / "model.patch").read_text(encoding="utf-8"),
                f"diff --git a/src.py b/src.py\n# saved patch {sympy_inst['instance_id']}\n",
            )
            self.assertIn(
                "Phase 1/3 [:locate]",
                (instances_root / sympy_inst["instance_id"] / "enginedge_stdout.log").read_text(encoding="utf-8"),
            )

            # Verify predictions.jsonl, batch_summary.json, and REPORT.md retain all 3 instances
            pred_lines = (batch_dir / "predictions.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(pred_lines), 3)
            self.assertEqual(
                [json.loads(line)["instance_id"] for line in pred_lines],
                [inst["instance_id"] for inst in subset],
            )
            report_md = (batch_dir / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("**100.0%** (3/3)", report_md)
            self.assertIn(django_inst["instance_id"], report_md)

    def test_re_eval_cli_skips_enginedge_check_and_reevaluates_existing_dirs(self) -> None:
        dataset = self._build_12_repo_dataset(per_repo=1)[:2]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp).resolve()
            fixture_path = tmp_path / "fixture.jsonl"
            fixture_path.write_text(
                "\n".join(json.dumps(r) for r in dataset) + "\n", encoding="utf-8"
            )
            batch_dir = tmp_path / "cli_reeval"
            inst0_dir = batch_dir / "instances" / dataset[0]["instance_id"]
            inst0_dir.mkdir(parents=True, exist_ok=True)
            (inst0_dir / "model.patch").write_text("diff --git a/f.py b/f.py\n", encoding="utf-8")

            with mock.patch.object(
                modal_batch,
                "run_batch",
                return_value={
                    "batch_name": "cli_reeval",
                    "completed_count": 1,
                    "selected_count": 2,
                    "resolved_count": 1,
                    "pass_at_1": 1.0,
                    "billing": {"tripped": False},
                },
            ) as run_batch_mock:
                rc = modal_batch.main(
                    [
                        "--parquet-path",
                        str(fixture_path),
                        "--output-dir",
                        str(batch_dir),
                        "--limit",
                        "2",
                        "--re-eval",
                        "--allow-network-repos",
                        "psf/requests",
                        "--enginedge-bin",
                        str(tmp_path / "nonexistent_enginedge"),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(run_batch_mock.call_args.kwargs["re_eval"])
            self.assertEqual(run_batch_mock.call_args.kwargs["allow_network_repos"], "psf/requests")
            self.assertFalse(run_batch_mock.call_args.kwargs["strict_offline_eval"])

    def test_batch_eval_network_default_whitelist_empty_clear_and_strict_offline_override(self) -> None:
        dataset = self._build_12_repo_dataset(per_repo=1)
        by_repo = {row["repo"]: row for row in dataset}
        requests_inst = by_repo["psf/requests"]
        django_inst = by_repo["django/django"]
        astropy_inst = by_repo["astropy/astropy"]
        subset = [requests_inst, django_inst, astropy_inst]
        billing_ok = lambda: "Metered Cost: $0.50\nCredits: -$0.50\nBilled Cost: $0.00"

        def _make_stub_summary(inst: dict[str, Any], eval_block_network: bool) -> dict[str, Any]:
            iid = str(inst["instance_id"])
            return {
                "instance_id": iid,
                "repo": inst["repo"],
                "model_patch": f"diff --git a/src.py b/src.py\n# {iid}\n",
                "solver_rc": 0,
                "solver_elapsed_sec": 1.0,
                "eval_elapsed_sec": 1.0,
                "audit": {"phases_seen": ["locate"], "cloud_osint_hits": [], "cloud_osint_count": 0},
                "eval_summary": {"evaluated": True, "resolved": True},
                "resolved": True,
                "eval_block_network": eval_block_network,
                "error": None,
            }

        def _run_case(
            tmp_dir: Path,
            name: str,
            *,
            re_eval: bool = False,
            **batch_kwargs: Any,
        ) -> dict[str, bool]:
            recorded: dict[str, bool] = {}
            rec_lock = threading.Lock()
            batch_dir = tmp_dir / name

            if re_eval:
                for inst in subset:
                    inst_dir = batch_dir / "instances" / inst["instance_id"]
                    inst_dir.mkdir(parents=True, exist_ok=True)
                    (inst_dir / "model.patch").write_text("diff --git a/x.py b/x.py\n", encoding="utf-8")

                def fake_eval_exec(
                    instance: dict[str, Any],
                    *,
                    model_patch: str,
                    app: Any,
                    eval_block_network: bool,
                    run_dir: Path,
                ) -> dict[str, Any]:
                    with rec_lock:
                        recorded[instance["repo"]] = eval_block_network
                    return {
                        "image": "img:latest",
                        "eval_cmd": "pytest",
                        "eval_elapsed_sec": 1.0,
                        "eval_summary": {"evaluated": True, "resolved": True},
                        "resolved": True,
                        "eval_block_network": eval_block_network,
                    }

                modal_batch.run_batch(
                    subset,
                    batch_dir=batch_dir,
                    batch_name=name,
                    re_eval=True,
                    eval_executor=fake_eval_exec,
                    billing_fetcher=billing_ok,
                    **batch_kwargs,
                )
            else:
                def fake_exec(instance: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
                    with rec_lock:
                        recorded[instance["repo"]] = kwargs["eval_block_network"]
                    return _make_stub_summary(instance, kwargs["eval_block_network"])

                modal_batch.run_batch(
                    subset,
                    batch_dir=batch_dir,
                    batch_name=name,
                    executor=fake_exec,
                    billing_fetcher=billing_ok,
                    **batch_kwargs,
                )
            return recorded

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp).resolve()

            # 1. Default whitelist: psf/requests -> False, other repos -> True (normal & re_eval)
            for re_eval_mode in (False, True):
                res_default = _run_case(
                    tmp_path, f"default_reeval_{re_eval_mode}", re_eval=re_eval_mode
                )
                self.assertEqual(
                    res_default,
                    {
                        "psf/requests": False,
                        "django/django": True,
                        "astropy/astropy": True,
                    },
                )

            # 2. Explicit empty string "" clears default whitelist -> all repos offline (True)
            res_empty_str = _run_case(tmp_path, "empty_str", allow_network_repos="")
            self.assertEqual(
                res_empty_str,
                {
                    "psf/requests": True,
                    "django/django": True,
                    "astropy/astropy": True,
                },
            )

            # 3. Explicit empty list [] also clears default whitelist -> all repos offline (True)
            res_empty_list = _run_case(
                tmp_path, "empty_list", re_eval=True, allow_network_repos=[]
            )
            self.assertEqual(
                res_empty_list,
                {
                    "psf/requests": True,
                    "django/django": True,
                    "astropy/astropy": True,
                },
            )

            # 4. Explicit repo list replaces default whitelist (django allowed, psf/requests offline)
            res_custom = _run_case(
                tmp_path, "custom_repo", allow_network_repos="django/django"
            )
            self.assertEqual(
                res_custom,
                {
                    "psf/requests": True,
                    "django/django": False,
                    "astropy/astropy": True,
                },
            )

            # 5. strict_offline_eval=True wins over defaults, allow_eval_network=True, and allow_network_repos
            for re_eval_mode in (False, True):
                res_strict = _run_case(
                    tmp_path,
                    f"strict_reeval_{re_eval_mode}",
                    re_eval=re_eval_mode,
                    strict_offline_eval=True,
                    allow_eval_network=True,
                    allow_network_repos="psf/requests",
                )
                self.assertEqual(
                    res_strict,
                    {
                        "psf/requests": True,
                        "django/django": True,
                        "astropy/astropy": True,
                    },
                )

            # 6. Backward compatibility: legacy fixed-signature custom executor without eval_block_network
            legacy_calls: list[str] = []

            def legacy_fixed_executor(
                instance: dict[str, Any],
                *,
                app: Any,
                enginedge_bin: str,
                ws_url: str,
                auth_token: str,
                profile: str,
                model: str,
                max_turns: int,
                agent_timeout: int,
                sandbox_timeout: int,
                run_dir: Path,
            ) -> dict[str, Any]:
                legacy_calls.append(instance["instance_id"])
                return _make_stub_summary(instance, True)

            modal_batch.run_batch(
                [django_inst],
                batch_dir=tmp_path / "legacy_exec",
                batch_name="legacy_exec",
                executor=legacy_fixed_executor,
                billing_fetcher=billing_ok,
            )
            self.assertEqual(legacy_calls, [django_inst["instance_id"]])

            # 7. CLI argument forwarding for --strict-offline-eval and --allow-network-repos ""
            fixture_path = tmp_path / "fixture.jsonl"
            fixture_path.write_text(
                "\n".join(json.dumps(r) for r in subset) + "\n", encoding="utf-8"
            )
            with mock.patch.object(
                modal_batch,
                "run_batch",
                return_value={
                    "batch_name": "cli_strict",
                    "completed_count": 3,
                    "selected_count": 3,
                    "resolved_count": 3,
                    "pass_at_1": 1.0,
                    "billing": {"tripped": False},
                },
            ) as run_batch_mock:
                rc = modal_batch.main(
                    [
                        "--parquet-path",
                        str(fixture_path),
                        "--output-dir",
                        str(tmp_path / "cli_strict"),
                        "--re-eval",
                        "--strict-offline-eval",
                        "--allow-network-repos",
                        "",
                        "--enginedge-bin",
                        str(tmp_path / "nonexistent_enginedge"),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(run_batch_mock.call_args.kwargs["strict_offline_eval"])
            self.assertEqual(run_batch_mock.call_args.kwargs["allow_network_repos"], "")


class ModalCanaryMultiRepoExecutionTests(unittest.TestCase):
    def _make_fake_proc(self, stdout: str = "", stderr: str = "", rc: int = 0) -> Any:
        proc = mock.MagicMock()
        proc.stdout = io.StringIO(stdout)
        proc.stderr = io.StringIO(stderr)
        proc.returncode = rc
        proc.wait.return_value = rc
        return proc

    def test_build_eval_script_isolates_only_test_patch_targets_without_checkout_f(self) -> None:
        test_patch = "\n".join(
            [
                "diff --git a/sympy/combinatorics/tests/test_permutations.py b/sympy/combinatorics/tests/test_permutations.py",
                "--- a/sympy/combinatorics/tests/test_permutations.py",
                "+++ b/sympy/combinatorics/tests/test_permutations.py",
                "@@ -345,1 +345,3 @@",
                "diff --git a/sympy/combinatorics/tests/test_added.py b/sympy/combinatorics/tests/test_added.py",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/sympy/combinatorics/tests/test_added.py",
                "@@ -0,0 +1,2 @@",
            ]
        )
        script = modal_canary.build_eval_script(
            test_patch,
            "/opt/miniconda3/envs/testbed/bin/python bin/test -C --verbose sympy/combinatorics/tests/test_permutations.py",
        )
        self.assertNotIn("git checkout -f", script)
        self.assertIn("git clean -fd", script)

        idx_model = script.index("/tmp/model.patch")
        idx_checkout = script.index('git checkout HEAD -- "$p"')
        idx_rm = script.index("rm -f -- sympy/combinatorics/tests/test_added.py")
        idx_test = script.index("/tmp/test.patch")
        idx_cmd = script.index("bin/test -C --verbose")

        self.assertLess(idx_model, idx_checkout)
        self.assertLess(idx_checkout, idx_rm)
        self.assertLess(idx_rm, idx_test)
        self.assertLess(idx_test, idx_cmd)
        self.assertIn("sympy/combinatorics/tests/test_permutations.py", script)

    def test_evaluate_patch_standalone_candidate_fallback_network_and_empty_patch(self) -> None:
        instance = {
            "instance_id": "sympy__sympy-12481",
            "base_commit": "abcd1234",
            "problem_statement": "Permutation cycles",
            "test_patch": (
                "diff --git a/sympy/combinatorics/tests/test_permutations.py "
                "b/sympy/combinatorics/tests/test_permutations.py\n"
                "--- a/sympy/combinatorics/tests/test_permutations.py\n"
                "+++ b/sympy/combinatorics/tests/test_permutations.py\n"
                "@@ -1 +1,2 @@\n"
            ),
            "FAIL_TO_PASS": ["test_non_disjoint"],
            "PASS_TO_PASS": ["test_existing"],
        }

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "sympy__sympy-12481"
            fake_modal = mock.MagicMock()

            # 1. Empty model_patch skips Sandbox creation completely
            with mock.patch.object(modal_canary, "_import_modal", return_value=fake_modal):
                empty_res = modal_canary.evaluate_patch(
                    instance,
                    model_patch="   \n",
                    app=mock.MagicMock(),
                    run_dir=run_dir,
                )
            fake_modal.Sandbox.create.assert_not_called()
            self.assertFalse(empty_res["eval_summary"]["evaluated"])
            self.assertFalse(empty_res["resolved"])
            self.assertTrue(empty_res["eval_block_network"])

            # 2. Standalone (base_image=None) falls back to 2nd candidate image & honors eval_block_network=False
            eval_sb = mock.MagicMock()
            eval_sb.exec.side_effect = [
                self._make_fake_proc("", "", 0),
                self._make_fake_proc("", "", 0),
                self._make_fake_proc(
                    "sympy/combinatorics/tests/test_permutations.py[2]\n"
                    "test_non_disjoint ok\n"
                    "test_existing ok\n",
                    "",
                    0,
                ),
            ]
            fake_modal.Image.from_registry.side_effect = [
                RuntimeError("ghcr unavailable"),
                mock.MagicMock(name="dockerhub_img"),
            ]
            fake_modal.Sandbox.create.return_value = eval_sb

            with mock.patch.object(modal_canary, "_import_modal", return_value=fake_modal):
                res = modal_canary.evaluate_patch(
                    instance,
                    model_patch="diff --git a/sympy/combinatorics/permutations.py b/sympy/combinatorics/permutations.py\n+fix\n",
                    app=mock.MagicMock(),
                    base_image=None,
                    eval_block_network=False,
                    run_dir=run_dir,
                )

            self.assertEqual(
                res["image"],
                "swebench/sweb.eval.x86_64.sympy_1776_sympy-12481:latest",
            )
            self.assertFalse(fake_modal.Sandbox.create.call_args.kwargs["block_network"])
            self.assertFalse(res["eval_block_network"])
            self.assertTrue(res["resolved"])
            eval_sb.terminate.assert_called_once()

    def test_canary_cli_eval_only_skips_enginedge_and_updates_artifacts(self) -> None:
        instance = {
            "instance_id": "psf__requests-2148",
            "repo": "psf/requests",
            "base_commit": "abcdef",
            "problem_statement": "Socket error",
            "test_patch": "",
            "FAIL_TO_PASS": ["tests/test_requests.py::test_fix"],
            "PASS_TO_PASS": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp).resolve().resolve()
            patch_path = tmp_path / "custom.patch"
            patch_path.write_text("diff --git a/requests/models.py b/requests/models.py\n+fix\n", encoding="utf-8")
            runs_dir = tmp_path / "runs" / "psf__requests-2148"
            runs_dir.mkdir(parents=True, exist_ok=True)
            (runs_dir / "canary_summary.json").write_text(
                json.dumps(
                    {
                        "profile": "prof-a",
                        "model": "hy4",
                        "max_turns": 40,
                        "solver_rc": 0,
                        "solver_elapsed_sec": 55.0,
                        "audit": {"phases_seen": ["locate"], "cloud_osint_hits": [], "cloud_osint_count": 0},
                    }
                ),
                encoding="utf-8",
            )

            fake_modal = mock.MagicMock()
            with (
                mock.patch.object(
                    modal_canary,
                    "__file__",
                    str(tmp_path / "duhem" / "swe_bench" / "modal_canary.py"),
                ),
                mock.patch.object(
                    modal_canary,
                    "run_billing_summary",
                    return_value="Metered Cost: $0.10\nCredits: -$0.10\nBilled Cost: $0.00",
                ),
                mock.patch.object(modal_canary, "load_swebench_instance", return_value=instance),
                mock.patch.object(modal_canary, "_import_modal", return_value=fake_modal),
                mock.patch.object(
                    modal_canary,
                    "evaluate_patch",
                    return_value={
                        "image": "img:latest",
                        "eval_cmd": "pytest",
                        "eval_elapsed_sec": 3.0,
                        "eval_summary": {"evaluated": True, "resolved": True},
                        "resolved": True,
                        "eval_block_network": False,
                    },
                ) as eval_mock,
            ):
                rc = modal_canary.main(
                    [
                        "--instance-id",
                        "psf__requests-2148",
                        "--eval-only",
                        "--patch-file",
                        str(patch_path),
                        "--allow-eval-network",
                        "--enginedge-bin",
                        str(tmp_path / "missing_bin"),
                    ]
                )

            self.assertEqual(rc, 0)
            self.assertFalse(eval_mock.call_args.kwargs["eval_block_network"])
            saved_summary = json.loads((runs_dir / "canary_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(saved_summary["solver_rc"], 0)
            self.assertFalse(saved_summary["eval_block_network"])
            self.assertTrue(saved_summary["eval_summary"]["resolved"])
            self.assertTrue((runs_dir / "predictions.jsonl").is_file())

    def test_execute_instance_normalizes_baseline_enforces_headroom_and_isolates_eval_network(self) -> None:
        solver_sb = mock.MagicMock()
        solver_sb.exec.side_effect = [
            # 1. enginedge --version
            self._make_fake_proc("enginedge 0.4.0\n", "", 0),
            # 2. normalize_solver_git_baseline
            self._make_fake_proc("", "", 0),
            # 3. write_remote_b64_file(/tmp/problem_statement.txt)
            self._make_fake_proc("", "", 0),
            # 4. solve_script
            self._make_fake_proc(
                "Phase 1/3 [:locate]\nPhase 2/3 [:reproduce]\nPhase 3/3 [:patch_and_verify]\n",
                "",
                0,
            ),
            # 5. git diff
            self._make_fake_proc("diff --git a/src/flask/app.py b/src/flask/app.py\n+fix\n", "", 0),
            # 6. git status --short
            self._make_fake_proc(" M src/flask/app.py\n", "", 0),
        ]

        eval_sb = mock.MagicMock()
        eval_sb.exec.side_effect = [
            # 1. write_remote_b64_file(/tmp/model.patch)
            self._make_fake_proc("", "", 0),
            # 2. write_remote_b64_file(/tmp/test.patch)
            self._make_fake_proc("", "", 0),
            # 3. eval_script
            self._make_fake_proc(
                "=========================== short test summary info ============================\n"
                "PASSED tests/test_basic.py::test_fix_case[a-b]\n"
                "PASSED tests/test_basic.py::test_existing\n",
                "",
                0,
            ),
        ]

        fake_modal = mock.MagicMock()
        fake_modal.Sandbox.create.return_value = eval_sb
        base_img_mock = mock.MagicMock()

        instance = {
            "instance_id": "pallets__flask-5014",
            "base_commit": "abcdef123456",
            "problem_statement": "Validate blueprint name cleanly",
            "test_patch": (
                "diff --git a/tests/test_basic.py b/tests/test_basic.py\n"
                "--- a/tests/test_basic.py\n"
                "+++ b/tests/test_basic.py\n"
                "@@ -1 +1,2 @@\n"
            ),
            "FAIL_TO_PASS": ["tests/test_basic.py::test_fix_case[a-b]"],
            "PASS_TO_PASS": ["tests/test_basic.py::test_existing"],
        }

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "pallets__flask-5014"
            with (
                mock.patch.object(modal_canary, "_import_modal", return_value=fake_modal),
                mock.patch.object(
                    modal_canary,
                    "create_solver_sandbox",
                    return_value=(
                        solver_sb,
                        "ghcr.io/epoch-research/swe-bench.eval.x86_64.pallets__flask-5014:latest",
                        base_img_mock,
                    ),
                ) as create_solver_mock,
            ):
                res = modal_canary.execute_instance(
                    instance,
                    app=mock.MagicMock(),
                    enginedge_bin="/bin/true",
                    ws_url="wss://example.invalid",
                    auth_token="secret",
                    profile="default",
                    model="hy4",
                    max_turns=45,
                    agent_timeout=540,
                    sandbox_timeout=600,
                    run_dir=run_dir,
                )

            # Verify effective_sandbox_timeout >= agent_timeout + 180 (720 when 540 & 600)
            self.assertEqual(
                create_solver_mock.call_args.kwargs["sandbox_timeout"],
                720,
            )

            # Verify normalize_solver_git_baseline ran at exec #2 BEFORE writing problem_statement (#3) and enginedge (#4)
            solver_exec_calls = solver_sb.exec.call_args_list
            self.assertEqual(solver_exec_calls[0].args, ("/usr/local/bin/enginedge", "--version"))
            baseline_cmd = solver_exec_calls[1].args[2]
            self.assertIn("container-env-baseline", baseline_cmd)
            self.assertIn("git for-each-ref", baseline_cmd)
            self.assertIn("git reflog expire --expire=now --all", baseline_cmd)
            self.assertIn("git gc --prune=now --quiet", baseline_cmd)
            self.assertIn("/tmp/problem_statement.txt", solver_exec_calls[2].args[2])
            self.assertIn("/usr/local/bin/enginedge --mode eval", solver_exec_calls[3].args[2])
            self.assertEqual(solver_exec_calls[3].kwargs["timeout"], 600)

            # Verify non-whitelisted repo eval_sb uses block_network=True and isolates only test_patch targets
            self.assertTrue(fake_modal.Sandbox.create.call_args.kwargs["block_network"])
            eval_script_arg = eval_sb.exec.call_args_list[2].args[2]
            self.assertNotIn("git checkout -f", eval_script_arg)
            self.assertIn("git clean -fd", eval_script_arg)
            self.assertIn("tests/test_basic.py", eval_script_arg)

            solver_sb.terminate.assert_called_once()
            eval_sb.terminate.assert_called_once()
            self.assertEqual(res["repo"], "pallets/flask")
            self.assertTrue(res["resolved"])
            self.assertTrue(res["eval_block_network"])
            self.assertEqual(res["audit"]["phases_seen"], ["locate", "reproduce", "patch_and_verify"])
            self.assertEqual(res["audit"]["cloud_osint_count"], 0)
            self.assertTrue((run_dir / "model.patch").is_file())
            self.assertTrue((run_dir / "eval_output.log").is_file())

    def test_evaluate_patch_and_canary_cli_network_defaults_and_strict_offline_override(self) -> None:
        requests_instance = {
            "instance_id": "psf__requests-5414",
            "repo": "psf/requests",
            "base_commit": "abcdef12",
            "problem_statement": "InvalidURL on empty label",
            "test_patch": (
                "diff --git a/tests/test_requests.py b/tests/test_requests.py\n"
                "--- a/tests/test_requests.py\n"
                "+++ b/tests/test_requests.py\n"
                "@@ -1 +1,2 @@\n"
            ),
            "FAIL_TO_PASS": ["tests/test_requests.py::TestTimeout::test_connect_timeout"],
            "PASS_TO_PASS": [],
        }
        django_instance = {
            "instance_id": "django__django-11099",
            "repo": "django/django",
            "base_commit": "123456ab",
            "problem_statement": "Username validator trailing newline",
            "test_patch": (
                "diff --git a/tests/auth_tests/test_validators.py b/tests/auth_tests/test_validators.py\n"
                "--- a/tests/auth_tests/test_validators.py\n"
                "+++ b/tests/auth_tests/test_validators.py\n"
                "@@ -1 +1,2 @@\n"
            ),
            "FAIL_TO_PASS": ["test_ascii_validator (auth_tests.test_validators.UsernameValidatorsTests)"],
            "PASS_TO_PASS": [],
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp).resolve()

            def _run_eval(inst: dict[str, Any], out_text: str, **kwargs: Any) -> tuple[dict[str, Any], Any]:
                eval_sb = mock.MagicMock()
                eval_sb.exec.side_effect = [
                    self._make_fake_proc("", "", 0),
                    self._make_fake_proc("", "", 0),
                    self._make_fake_proc(out_text, "", 0),
                ]
                fake_modal = mock.MagicMock()
                fake_modal.Sandbox.create.return_value = eval_sb
                with mock.patch.object(modal_canary, "_import_modal", return_value=fake_modal):
                    res = modal_canary.evaluate_patch(
                        inst,
                        model_patch="diff --git a/src.py b/src.py\n+fix\n",
                        app=mock.MagicMock(),
                        base_image=mock.MagicMock(),
                        run_dir=tmp_path / inst["instance_id"],
                        **kwargs,
                    )
                return res, fake_modal

            # 1. psf/requests defaults to block_network=False
            req_out = (
                "=========================== short test summary info ============================\n"
                "PASSED tests/test_requests.py::TestTimeout::test_connect_timeout\n"
            )
            res_req_default, modal_req_default = _run_eval(requests_instance, req_out)
            self.assertFalse(modal_req_default.Sandbox.create.call_args.kwargs["block_network"])
            self.assertFalse(res_req_default["eval_block_network"])
            self.assertTrue(res_req_default["resolved"])

            # 2. Explicit eval_block_network=True forces psf/requests offline
            res_req_strict, modal_req_strict = _run_eval(
                requests_instance, req_out, eval_block_network=True
            )
            self.assertTrue(modal_req_strict.Sandbox.create.call_args.kwargs["block_network"])
            self.assertTrue(res_req_strict["eval_block_network"])

            # 3. Non-whitelisted repo (django/django) defaults to block_network=True
            dj_out = "test_ascii_validator (auth_tests.test_validators.UsernameValidatorsTests) ... ok\n"
            res_dj_default, modal_dj_default = _run_eval(django_instance, dj_out)
            self.assertTrue(modal_dj_default.Sandbox.create.call_args.kwargs["block_network"])
            self.assertTrue(res_dj_default["eval_block_network"])
            self.assertTrue(res_dj_default["resolved"])

            # 4. modal_canary.main CLI flags: default (None) vs --strict-offline-eval (True) vs --allow-eval-network (False)
            patch_path = tmp_path / "req.patch"
            patch_path.write_text("diff --git a/requests/models.py b/requests/models.py\n+fix\n", encoding="utf-8")

            for cli_flags, expected_arg in (
                ([], None),
                (["--strict-offline-eval"], True),
                (["--allow-eval-network"], False),
                (["--strict-offline-eval", "--allow-eval-network"], True),
            ):
                fake_modal = mock.MagicMock()
                resolved_flag = (
                    eval_specs.default_eval_block_network("psf/requests")
                    if expected_arg is None
                    else expected_arg
                )
                with (
                    mock.patch.object(
                        modal_canary,
                        "__file__",
                        str(tmp_path / "duhem" / "swe_bench" / "modal_canary.py"),
                    ),
                    mock.patch.object(
                        modal_canary,
                        "run_billing_summary",
                        return_value="Metered Cost: $0.10\nCredits: -$0.10\nBilled Cost: $0.00",
                    ),
                    mock.patch.object(
                        modal_canary, "load_swebench_instance", return_value=requests_instance
                    ),
                    mock.patch.object(modal_canary, "_import_modal", return_value=fake_modal),
                    mock.patch.object(
                        modal_canary,
                        "evaluate_patch",
                        return_value={
                            "image": "img:latest",
                            "eval_cmd": "pytest",
                            "eval_elapsed_sec": 2.0,
                            "eval_summary": {"evaluated": True, "resolved": True},
                            "resolved": True,
                            "eval_block_network": resolved_flag,
                        },
                    ) as eval_mock,
                ):
                    rc = modal_canary.main(
                        [
                            "--instance-id",
                            "psf__requests-5414",
                            "--eval-only",
                            "--patch-file",
                            str(patch_path),
                            *cli_flags,
                        ]
                    )
                self.assertEqual(rc, 0, msg=f"flags={cli_flags}")
                self.assertEqual(
                    eval_mock.call_args.kwargs["eval_block_network"],
                    expected_arg,
                    msg=f"flags={cli_flags}",
                )

    def test_execute_instance_salvages_patch_and_evaluates_when_solver_times_out(self) -> None:
        timeout_proc = mock.MagicMock()
        timeout_proc.stdout = io.StringIO("Phase 1/3 [:locate]\nPhase 3/3 [:patch_and_verify]\n")
        timeout_proc.stderr = io.StringIO("")
        timeout_proc.wait.side_effect = TimeoutError("Solver process timed out at 600s")

        salvaged_diff = (
            "diff --git a/xarray/core/merge.py b/xarray/core/merge.py\n"
            "--- a/xarray/core/merge.py\n"
            "+++ b/xarray/core/merge.py\n"
            "@@ -10,1 +10,1 @@\n"
            "-attrs = dict(first.attrs)\n"
            "+attrs = first.attrs.copy()\n"
        )

        solver_sb = mock.MagicMock()
        solver_sb.exec.side_effect = [
            # 1. enginedge --version
            self._make_fake_proc("enginedge 0.4.0\n", "", 0),
            # 2. normalize_solver_git_baseline
            self._make_fake_proc("", "", 0),
            # 3. write_remote_b64_file(/tmp/problem_statement.txt)
            self._make_fake_proc("", "", 0),
            # 4. solve_script -> times out inside wait()!
            timeout_proc,
            # 5. git diff STILL runs and harvests patch!
            self._make_fake_proc(salvaged_diff, "", 0),
            # 6. git status --short
            self._make_fake_proc(" M xarray/core/merge.py\n", "", 0),
        ]

        eval_sb = mock.MagicMock()
        eval_sb.exec.side_effect = [
            self._make_fake_proc("", "", 0),
            self._make_fake_proc("", "", 0),
            self._make_fake_proc(
                "=========================== short test summary info ============================\n"
                "PASSED xarray/tests/test_merge.py::test_merge_combine_attrs_override_copy\n",
                "",
                0,
            ),
        ]

        fake_modal = mock.MagicMock()
        fake_modal.Sandbox.create.return_value = eval_sb

        instance = {
            "instance_id": "pydata__xarray-4629",
            "base_commit": "a41edc7f",
            "problem_statement": "merge(combine_attrs='override') references attrs instead of copying",
            "test_patch": (
                "diff --git a/xarray/tests/test_merge.py b/xarray/tests/test_merge.py\n"
                "--- a/xarray/tests/test_merge.py\n"
                "+++ b/xarray/tests/test_merge.py\n"
                "@@ -1 +1,2 @@\n"
            ),
            "FAIL_TO_PASS": ["xarray/tests/test_merge.py::test_merge_combine_attrs_override_copy"],
            "PASS_TO_PASS": [],
        }

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "pydata__xarray-4629"
            with (
                mock.patch.object(modal_canary, "_import_modal", return_value=fake_modal),
                mock.patch.object(
                    modal_canary,
                    "create_solver_sandbox",
                    return_value=(
                        solver_sb,
                        "ghcr.io/epoch-research/swe-bench.eval.x86_64.pydata__xarray-4629:latest",
                        mock.MagicMock(),
                    ),
                ),
            ):
                res = modal_canary.execute_instance(
                    instance,
                    app=mock.MagicMock(),
                    enginedge_bin="/bin/true",
                    ws_url="wss://example.invalid",
                    auth_token="secret",
                    profile="default",
                    model="hy4",
                    max_turns=45,
                    agent_timeout=540,
                    sandbox_timeout=780,
                    run_dir=run_dir,
                )

            self.assertEqual(res["solver_rc"], 124)
            self.assertEqual(res["model_patch"], salvaged_diff)
            self.assertGreater(res["patch_bytes"], 0)
            self.assertTrue(res["eval_summary"]["evaluated"])
            self.assertTrue(res["resolved"])
            self.assertEqual(res["audit"]["phases_seen"], ["locate", "patch_and_verify"])
            solver_sb.terminate.assert_called_once()
            eval_sb.terminate.assert_called_once()

    def test_execute_instance_records_structured_eval_timeout_without_crashing(self) -> None:
        solver_sb = mock.MagicMock()
        solver_sb.exec.side_effect = [
            self._make_fake_proc("enginedge 0.4.0\n", "", 0),
            self._make_fake_proc("", "", 0),
            self._make_fake_proc("", "", 0),
            self._make_fake_proc("Phase 1/3 [:locate]\n", "", 0),
            self._make_fake_proc("diff --git a/requests/api.py b/requests/api.py\n+x\n", "", 0),
            self._make_fake_proc(" M requests/api.py\n", "", 0),
        ]

        eval_timeout_proc = mock.MagicMock()
        eval_timeout_proc.stdout = io.StringIO("collecting ...\n")
        eval_timeout_proc.stderr = io.StringIO("")
        eval_timeout_proc.wait.side_effect = TimeoutError()

        eval_sb = mock.MagicMock()
        eval_sb.exec.side_effect = [
            self._make_fake_proc("", "", 0),
            self._make_fake_proc("", "", 0),
            eval_timeout_proc,
        ]

        fake_modal = mock.MagicMock()
        fake_modal.Sandbox.create.return_value = eval_sb

        instance = {
            "instance_id": "psf__requests-1921",
            "base_commit": "123456",
            "problem_statement": "Header None handling",
            "test_patch": "diff --git a/tests/test_requests.py b/tests/test_requests.py\n--- a/tests/test_requests.py\n+++ b/tests/test_requests.py\n@@ -1 +1,2 @@\n",
            "FAIL_TO_PASS": ["tests/test_requests.py::test_none_header"],
            "PASS_TO_PASS": [],
        }

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "psf__requests-1921"
            with (
                mock.patch.object(modal_canary, "_import_modal", return_value=fake_modal),
                mock.patch.object(
                    modal_canary,
                    "create_solver_sandbox",
                    return_value=(solver_sb, "img:latest", mock.MagicMock()),
                ),
            ):
                res = modal_canary.execute_instance(
                    instance,
                    app=mock.MagicMock(),
                    enginedge_bin="/bin/true",
                    ws_url="wss://example.invalid",
                    auth_token="secret",
                    profile="default",
                    model="hy4",
                    max_turns=45,
                    agent_timeout=540,
                    sandbox_timeout=780,
                    run_dir=run_dir,
                )

            self.assertIsNone(res["error"])
            self.assertTrue(res["eval_summary"]["evaluated"])
            self.assertEqual(res["eval_summary"]["exit_code"], 124)
            self.assertFalse(res["eval_summary"]["resolved"])
            self.assertIn("TimeoutError", res["eval_summary"]["eval_error"])
            eval_sb.terminate.assert_called_once()

    def test_execute_instance_exports_setuptools_stdlib_only_for_astropy(self) -> None:
        def _run_for_instance(instance: dict[str, Any], test_nodeid: str) -> tuple[str, str]:
            solver_sb = mock.MagicMock()
            solver_sb.exec.side_effect = [
                self._make_fake_proc("enginedge 0.4.0\n", "", 0),
                self._make_fake_proc("", "", 0),
                self._make_fake_proc("", "", 0),
                self._make_fake_proc(
                    "Phase 1/3 [:locate]\nPhase 2/3 [:reproduce]\nPhase 3/3 [:patch_and_verify]\n",
                    "",
                    0,
                ),
                self._make_fake_proc("diff --git a/src.py b/src.py\n+fix\n", "", 0),
                self._make_fake_proc(" M src.py\n", "", 0),
            ]
            eval_sb = mock.MagicMock()
            eval_sb.exec.side_effect = [
                self._make_fake_proc("", "", 0),
                self._make_fake_proc("", "", 0),
                self._make_fake_proc(
                    "=========================== short test summary info ============================\n"
                    f"PASSED {test_nodeid}\n",
                    "",
                    0,
                ),
            ]
            fake_modal = mock.MagicMock()
            fake_modal.Sandbox.create.return_value = eval_sb

            with tempfile.TemporaryDirectory() as tmp:
                run_dir = Path(tmp) / instance["instance_id"]
                with (
                    mock.patch.object(modal_canary, "_import_modal", return_value=fake_modal),
                    mock.patch.object(
                        modal_canary,
                        "create_solver_sandbox",
                        return_value=(solver_sb, "img:latest", mock.MagicMock()),
                    ),
                ):
                    res = modal_canary.execute_instance(
                        instance,
                        app=mock.MagicMock(),
                        enginedge_bin="/bin/true",
                        ws_url="wss://example.invalid",
                        auth_token="secret",
                        profile="default",
                        model="hy4",
                        max_turns=120,
                        agent_timeout=720,
                        sandbox_timeout=900,
                        run_dir=run_dir,
                    )
            self.assertTrue(res["resolved"])
            solve_script_arg = solver_sb.exec.call_args_list[3].args[2]
            eval_script_arg = eval_sb.exec.call_args_list[2].args[2]
            return solve_script_arg, eval_script_arg

        astropy_inst = {
            "instance_id": "astropy__astropy-8872",
            "base_commit": "b750a0e6",
            "problem_statement": "Quantity should preserve float16 dtype",
            "test_patch": (
                "diff --git a/astropy/units/tests/test_quantity.py b/astropy/units/tests/test_quantity.py\n"
                "--- a/astropy/units/tests/test_quantity.py\n"
                "+++ b/astropy/units/tests/test_quantity.py\n"
                "@@ -1 +1,2 @@\n"
            ),
            "FAIL_TO_PASS": ["astropy/units/tests/test_quantity.py::test_float16_preserved"],
            "PASS_TO_PASS": [],
        }
        astropy_solve, astropy_eval = _run_for_instance(
            astropy_inst, "astropy/units/tests/test_quantity.py::test_float16_preserved"
        )
        expected_prefix = (
            f'export PATH="{modal_canary.CONTAINER_ENV_PATH}"\n'
            "export SETUPTOOLS_USE_DISTUTILS=stdlib\n"
        )
        self.assertTrue(astropy_solve.startswith(expected_prefix))
        self.assertIn(
            "-o addopts= -p no:cacheprovider -W ignore::DeprecationWarning "
            "astropy/units/tests/test_quantity.py",
            astropy_eval,
        )

        requests_inst = {
            "instance_id": "psf__requests-2148",
            "base_commit": "abcdef12",
            "problem_statement": "Handle socket error cleanly",
            "test_patch": (
                "diff --git a/tests/test_requests.py b/tests/test_requests.py\n"
                "--- a/tests/test_requests.py\n"
                "+++ b/tests/test_requests.py\n"
                "@@ -1 +1,2 @@\n"
            ),
            "FAIL_TO_PASS": ["tests/test_requests.py::test_socket_error"],
            "PASS_TO_PASS": [],
        }
        requests_solve, requests_eval = _run_for_instance(
            requests_inst, "tests/test_requests.py::test_socket_error"
        )
        self.assertNotIn("SETUPTOOLS_USE_DISTUTILS", requests_solve)
        self.assertNotIn("-o addopts=", requests_eval)


class DuhemPackageAndRunsPathTests(unittest.TestCase):
    def test_duhem_packages_import_cleanly(self) -> None:
        duhem_pkg = importlib.import_module("duhem")
        swe_bench_pkg = importlib.import_module("duhem.swe_bench")
        forensics_pkg = importlib.import_module("duhem.forensics")
        probes_pkg = importlib.import_module("duhem.probes")

        self.assertEqual(duhem_pkg.__version__, "0.1.0")
        self.assertEqual(
            set(swe_bench_pkg.__all__),
            {"eval_specs", "modal_canary", "modal_batch"},
        )

        expected_pkg_root = Path(_REPO_ROOT).resolve() / "duhem"
        for mod in (duhem_pkg, swe_bench_pkg, forensics_pkg, probes_pkg):
            self.assertIsNotNone(mod.__file__)
            mod_path = Path(str(mod.__file__)).resolve()
            self.assertTrue(
                str(mod_path).startswith(str(expected_pkg_root)),
                msg=f"{mod.__name__} resolved outside {expected_pkg_root}: {mod_path}",
            )

    def test_default_runs_and_output_dirs_resolve_to_repo_root_runs(self) -> None:
        repo_root = Path(_REPO_ROOT).resolve()
        expected_runs = repo_root / "runs"

        self.assertEqual(modal_canary.DEFAULT_RUNS_DIR.resolve(), expected_runs)
        self.assertEqual(modal_canary.default_runs_dir(), expected_runs)
        self.assertEqual(
            modal_canary.default_instance_run_dir("django__django-11099"),
            expected_runs / "django__django-11099",
        )

        self.assertEqual(modal_batch.DEFAULT_RUNS_DIR.resolve(), expected_runs)
        self.assertEqual(modal_batch.default_runs_dir(), expected_runs)
        self.assertEqual(
            modal_batch.default_batch_dir("batch_20261130"),
            expected_runs / "batches" / "batch_20261130",
        )

        # Verify modal_batch.main default output_dir (without --output-dir) resolves to <repo_root>/runs/batches/<batch_name>
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp).resolve()
            fixture_path = tmp_path / "fixture.jsonl"
            fixture_path.write_text(
                json.dumps(
                    {
                        "instance_id": "django__django-11099",
                        "repo": "django/django",
                        "base_commit": "abcdef",
                        "problem_statement": "Trailing newline",
                        "test_patch": "",
                        "FAIL_TO_PASS": ["test_ascii (auth_tests.test_validators.Tests)"],
                        "PASS_TO_PASS": [],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = modal_batch.main(
                    [
                        "--parquet-path",
                        str(fixture_path),
                        "--batch-name",
                        "duhem_default_runs_check",
                        "--limit",
                        "1",
                        "--dry-run",
                        "--enginedge-bin",
                        str(tmp_path / "missing_enginedge"),
                    ]
                )
            self.assertEqual(rc, 0)
            expected_batch_dir = expected_runs / "batches" / "duhem_default_runs_check"
            self.assertIn(f"-> {expected_batch_dir}", stdout_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
