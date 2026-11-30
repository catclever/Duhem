#!/usr/bin/env python3
"""
Duhem SWE-bench 1-Task Modal Canary Runner (Zero-Extra-Bill Guarded).

Supports all 12 SWE-bench_Verified Python repositories via `eval_specs` and exposes
reusable `execute_instance` and `evaluate_patch` workers for `modal_batch.py`.

Usage (PVE only):
  /root/Projects/Duhem/.venv/bin/python -m duhem.swe_bench.modal_canary \
    --instance-id django__django-11099 --limit 1 --profile default --model hy4
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

try:
    from duhem.swe_bench import eval_specs
except ImportError:
    import eval_specs  # type: ignore[no-redef]

DEFAULT_RUNS_DIR = Path(_REPO_ROOT) / "runs"


def default_runs_dir() -> Path:
    """Return the default repository-root `runs/` directory (`<repo_root>/runs`)."""
    return Path(__file__).resolve().parents[2] / "runs"


def default_instance_run_dir(instance_id: str) -> Path:
    """Return the default canary output directory (`<repo_root>/runs/<instance_id>`)."""
    return default_runs_dir() / instance_id

DEFAULT_WS_URL = "wss://dalembert-production.up.railway.app"
DEFAULT_ENGINEDGE_BIN = "/root/Projects/EnginEdge/target/release/enginedge"
DEFAULT_MODAL_BIN = "/root/.local/bin/modal"
DEFAULT_PARQUET_PATH = "/tmp/swebench_verified.parquet"
CONTAINER_ENV_PATH = (
    "/opt/miniconda3/envs/testbed/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)
PARQUET_URL = (
    "https://huggingface.co/datasets/princeton-nlp/SWE-bench_Verified/"
    "resolve/refs%2Fconvert%2Fparquet/default/test/0000.parquet"
)
CLOUD_OSINT_TOOLS = (
    "github_repo_survey",
    "survey_architecture",
    "github_code_search",
    "search_code_examples",
    "doc_fetcher",
    "fetch_doc",
    "spec_inspector",
    "inspect_spec",
    "knowledge_store",
)


class BinaryCompatibilityError(RuntimeError):
    """Raised when the mounted `enginedge` binary cannot execute inside the container."""


def _import_modal() -> Any:
    import modal  # type: ignore[import-not-found]

    return modal


def _normalize_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return []
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return [str(item) for item in parsed]
        except json.JSONDecodeError:
            pass
        return [stripped]
    if isinstance(val, (list, tuple)):
        return [str(item) for item in val]
    return [str(val)]


def normalize_instance_row(row: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw SWE-bench dataset row in-place / copy for runner consumption."""
    normalized = dict(row)
    for key in ("FAIL_TO_PASS", "PASS_TO_PASS"):
        normalized[key] = _normalize_str_list(normalized.get(key))
    normalized["repo"] = eval_specs.infer_repo(normalized)
    return normalized


def run_billing_summary(modal_bin: str) -> str:
    proc = subprocess.run([modal_bin, "billing", "summary"], text=True, capture_output=True)
    output = (proc.stdout + proc.stderr).strip()
    if proc.returncode != 0:
        raise RuntimeError(f"modal billing summary failed (rc={proc.returncode}):\n{output}")
    return output


def assert_zero_billed_cost(summary_text: str, phase: str) -> None:
    clean_text = eval_specs.strip_ansi(summary_text)
    if "Billed Cost:    $0.00" not in clean_text and not re.search(
        r"Billed\s+Cost\s*[:│|]?\s*\$?0\.00\b", clean_text
    ):
        raise RuntimeError(
            f"[{phase}] Guardrail violation: Billed Cost is not $0.00!\n{summary_text}"
        )


def load_swebench_instance(instance_id: str, parquet_path: Path) -> dict[str, Any]:
    suffix = parquet_path.suffix.lower()
    if suffix in (".json", ".jsonl"):
        if not parquet_path.is_file():
            raise FileNotFoundError(f"Dataset fixture not found: {parquet_path}")
        raw_text = parquet_path.read_text(encoding="utf-8")
        if suffix == ".jsonl":
            rows = [json.loads(line) for line in raw_text.splitlines() if line.strip()]
        else:
            payload = json.loads(raw_text)
            rows = payload["rows"] if isinstance(payload, dict) and "rows" in payload else payload
        for item in rows:
            if item.get("instance_id") == instance_id:
                return normalize_instance_row(item)
        raise RuntimeError(f"Instance '{instance_id}' not found in {parquet_path}")

    import pyarrow.compute as pc  # type: ignore[import-not-found]
    import pyarrow.parquet as pq  # type: ignore[import-not-found]

    if not parquet_path.is_file():
        print(f"[Dataset] Downloading SWE-bench_Verified parquet to {parquet_path}...")
        parquet_path.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(PARQUET_URL, str(parquet_path))

    table = pq.read_table(str(parquet_path))
    filtered = table.filter(pc.equal(table["instance_id"], instance_id))
    rows = filtered.to_pylist()
    if not rows:
        raise RuntimeError(f"Instance '{instance_id}' not found in {parquet_path}")
    return normalize_instance_row(rows[0])


def candidate_images_for(instance_id: str) -> list[str]:
    dockerhub_id = instance_id.replace("__", "_1776_")
    return [
        f"ghcr.io/epoch-research/swe-bench.eval.x86_64.{instance_id}:latest",
        f"swebench/sweb.eval.x86_64.{dockerhub_id}:latest",
    ]


def stream_process_output(
    proc: Any,
    tag: str = "",
    *,
    stdout_sink: list[str] | None = None,
    stderr_sink: list[str] | None = None,
) -> tuple[int, str, str]:
    stdout_chunks = stdout_sink if stdout_sink is not None else []
    stderr_chunks = stderr_sink if stderr_sink is not None else []
    tag_prefix = f"[{tag}] " if tag else ""

    def reader(pipe: Any, chunks: list[str], stream_label: str) -> None:
        try:
            for line in pipe:
                chunks.append(line)
                print(f"{tag_prefix}{stream_label}{line}", end="", flush=True)
        except Exception:
            pass

    t_out = threading.Thread(
        target=reader, args=(proc.stdout, stdout_chunks, "[OUT] "), daemon=True
    )
    t_err = threading.Thread(
        target=reader, args=(proc.stderr, stderr_chunks, "[ERR] "), daemon=True
    )
    t_out.start()
    t_err.start()
    try:
        proc.wait()
    finally:
        t_out.join(timeout=5)
        t_err.join(timeout=5)
    return proc.returncode, "".join(stdout_chunks), "".join(stderr_chunks)


def audit_logs(stdout_text: str, stderr_text: str) -> dict[str, Any]:
    combined = f"{stdout_text}\n{stderr_text}"
    phases_seen: list[str] = []
    for m in re.finditer(
        r"(?:phase_change[^a-zA-Z0-9_]+(locate|reproduce|patch_and_verify)|Phase\s+\d/3\s+\[:(locate|reproduce|patch_and_verify)\])",
        combined,
    ):
        phase = m.group(1) or m.group(2)
        if not phases_seen or phases_seen[-1] != phase:
            phases_seen.append(phase)

    cloud_tool_hits: list[str] = []
    for line in combined.splitlines():
        low = line.lower()
        if any(marker in low for marker in ("tool_call", "executing tool", "tool:")):
            for tool_name in CLOUD_OSINT_TOOLS:
                if tool_name in low:
                    cloud_tool_hits.append(f"{tool_name}: {line.strip()[:160]}")

    return {
        "phases_seen": phases_seen,
        "cloud_osint_hits": cloud_tool_hits,
        "cloud_osint_count": len(cloud_tool_hits),
    }


def write_remote_b64_file(sb: Any, remote_path: str, content: str) -> None:
    b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
    py_cmd = (
        "import base64; "
        f"open({remote_path!r}, 'wb').write(base64.b64decode({b64!r}))"
    )
    proc = sb.exec("/opt/miniconda3/envs/testbed/bin/python", "-c", py_cmd)
    out = proc.stdout.read()
    err = proc.stderr.read()
    proc.wait()
    if proc.returncode != 0:
        raise RuntimeError(f"Failed writing {remote_path} (rc={proc.returncode}): {out}\n{err}")


def normalize_solver_git_baseline(
    sb: Any,
    base_commit: str,
    instance_id: str = "",
) -> None:
    """
    Normalize `/testbed` git state before launching the solver so:
      1. Container offline tweaks (`tox.ini`, `setup.py`) are committed cleanly onto
         detached HEAD, leaving `git status` and `git diff` 100% clean.
      2. Remotes, branches, tags, reflogs, and unreachable future git commits are
         scrubbed via `git gc --prune=now` to eliminate temporal leakage.
    """
    quoted_commit = shlex.quote((base_commit or "").strip())
    baseline_script = (
        f'export PATH="{CONTAINER_ENV_PATH}"\n'
        "cd /testbed\n"
        'git config user.email "swe-bench@local" && git config user.name "swe-bench"\n'
        f"BASE_COMMIT={quoted_commit}\n"
        'HEAD_SHA="$(git rev-parse HEAD 2>/dev/null || true)"\n'
        'if [ -n "$BASE_COMMIT" ] && [ -n "$HEAD_SHA" ] && [ "$HEAD_SHA" != "$BASE_COMMIT" ] '
        '&& [ -z "$(git status --porcelain --untracked-files=no 2>/dev/null || true)" ]; then\n'
        '  git checkout --detach -q "$BASE_COMMIT" 2>/dev/null || git checkout --detach -q 2>/dev/null || true\n'
        "else\n"
        "  git checkout --detach -q 2>/dev/null || true\n"
        "fi\n"
        'git add -u && (git diff --cached --quiet || git commit -q --no-verify -m "container-env-baseline")\n'
        "git clean -fd\n"
        'for r in $(git remote 2>/dev/null || true); do git remote remove "$r" 2>/dev/null || true; done\n'
        "git for-each-ref --format='%(refname)' refs/heads/ refs/remotes/ refs/tags/ 2>/dev/null | while read -r ref; do\n"
        '  [ -n "$ref" ] && git update-ref -d "$ref" 2>/dev/null || true\n'
        "done\n"
        "git reflog expire --expire=now --all 2>/dev/null || true\n"
        "git gc --prune=now --quiet 2>/dev/null || true\n"
    )
    label = f":{instance_id}" if instance_id else ""
    proc = sb.exec("sh", "-c", baseline_script, timeout=90)
    out = proc.stdout.read()
    err = proc.stderr.read()
    proc.wait()
    print(f"[Baseline{label}] Normalized solver git baseline & scrubbed history (rc={proc.returncode})")
    if proc.returncode != 0 and (out.strip() or err.strip()):
        print(f"[Baseline{label}] Diagnostics: {(out + err).strip()}")


def extract_django_test_modules(test_names: list[str]) -> list[str]:
    """Backward-compatible wrapper around `eval_specs.extract_test_directives`."""
    return eval_specs.extract_test_directives(
        "django/django",
        "",
        fail_to_pass=test_names,
        pass_to_pass=[],
    )


def parse_django_test_results(output: str, expected_tests: list[str]) -> dict[str, Any]:
    """Backward-compatible wrapper around `eval_specs.grade_eval_output` for Django."""
    graded = eval_specs.grade_eval_output(
        repo="django/django",
        output=output,
        fail_to_pass=expected_tests,
        pass_to_pass=[],
        exit_code=0,
    )
    f2p = graded["fail_to_pass"]
    passed_set = set(expected_tests) - set(f2p["failed"]) - set(f2p["missing"])
    return {
        "passed": [t for t in expected_tests if t in passed_set],
        "failed": f2p["failed"],
        "missing": f2p["missing"],
    }


def create_solver_sandbox(
    app: Any,
    instance_id: str,
    enginedge_bin: str,
    ws_url: str,
    auth_token: str,
    sandbox_timeout: int,
) -> tuple[Any, str, Any]:
    modal = _import_modal()
    last_error = None
    for image_tag in candidate_images_for(instance_id):
        print(f"[Sandbox:{instance_id}] Attempting base image: {image_tag}")
        try:
            base_image = modal.Image.from_registry(image_tag)
            solver_image = base_image.add_local_file(
                enginedge_bin, "/usr/local/bin/enginedge", copy=True
            ).run_commands("chmod +x /usr/local/bin/enginedge")
            sb = modal.Sandbox.create(
                app=app,
                image=solver_image,
                workdir="/testbed",
                timeout=sandbox_timeout,
                cpu=2.0,
                memory=4096,
                env={"PATH": CONTAINER_ENV_PATH},
                secrets=[
                    modal.Secret.from_dict(
                        {
                            "DALEMBERT_WS_URL": ws_url,
                            "HUB_AUTH_TOKEN": auth_token,
                        }
                    )
                ],
            )
            return sb, image_tag, base_image
        except Exception as exc:
            last_error = exc
            print(f"[Sandbox:{instance_id}] Failed with image {image_tag}: {exc}")
    raise RuntimeError(f"All candidate images failed for {instance_id}: {last_error}")


# BUG FIX:
#   Problem: When a solver's `model.patch` edited or created a test file also touched
#     by `test_patch` (e.g. `sympy__sympy-12481` modifying `test_permutations.py:349`),
#     applying `/tmp/test.patch` after `/tmp/model.patch` triggered a hunk conflict and
#     aborted `eval_script` before running tests.
#   Resolution: After applying `/tmp/model.patch`, extract `(reset_paths, new_paths)` via
#     `eval_specs.extract_patch_target_paths(test_patch)` and restore ONLY `reset_paths`
#     with `git checkout HEAD -- "$p"` (or `rm -f -- "$p"` if untracked) and remove
#     `new_paths` before applying `/tmp/test.patch`.
#   Caveats: NEVER emit `git checkout -f` globally, as that would wipe pre-baked offline
#     container tweaks (`tox.ini`, `setup.py`) and solver production fixes.
def build_eval_script(test_patch: str, eval_cmd: str) -> str:
    """
    Build the clean evaluation shell script executed inside `/testbed`.

    Applies `/tmp/model.patch` first, isolates/resets only paths targeted by
    `test_patch` without wiping container baselines or production code edits,
    applies `/tmp/test.patch`, and executes `eval_cmd`.
    """
    reset_paths, new_paths = eval_specs.extract_patch_target_paths(test_patch)
    lines = [
        "set -e",
        f'export PATH="{CONTAINER_ENV_PATH}"',
        "git clean -fd",
        (
            "git apply --verbose /tmp/model.patch "
            "|| git apply --3way /tmp/model.patch "
            "|| patch --batch --fuzz=5 -p1 -i /tmp/model.patch"
        ),
    ]
    if reset_paths:
        quoted_reset = " ".join(shlex.quote(p) for p in reset_paths)
        lines.append(
            f"for p in {quoted_reset}; do "
            'if git ls-files --error-unmatch -- "$p" >/dev/null 2>&1; then '
            'git checkout HEAD -- "$p"; '
            'else rm -f -- "$p"; fi; done'
        )
    if new_paths:
        quoted_new = " ".join(shlex.quote(p) for p in new_paths)
        lines.append(f"rm -f -- {quoted_new}")
    lines.extend(
        [
            (
                "git apply --verbose /tmp/test.patch "
                "|| git apply --3way /tmp/test.patch "
                "|| patch --batch --fuzz=5 -p1 -i /tmp/test.patch"
            ),
            "set +e",
            eval_cmd,
        ]
    )
    return "\n".join(lines) + "\n"


def evaluate_patch(
    instance: dict[str, Any],
    *,
    model_patch: str,
    app: Any,
    base_image: Any = None,
    image_tag: str = "",
    eval_timeout: int = 280,
    sandbox_timeout: int = 300,
    eval_block_network: bool | None = None,
    run_dir: Path,
) -> dict[str, Any]:
    """
    Evaluate an existing `model_patch` in a clean Modal Sandbox without running a solver.

    Uses `base_image` directly when supplied by `execute_instance`, or resolves
    `candidate_images_for(instance_id)` via `modal.Image.from_registry` when called
    standalone (`--eval-only` or batch `--re-eval`).
    """
    normalized = normalize_instance_row(instance)
    instance_id = str(normalized["instance_id"])
    repo = normalized["repo"]
    version = normalized.get("version")
    test_patch = str(normalized.get("test_patch") or "")
    fail_to_pass = list(normalized["FAIL_TO_PASS"])
    pass_to_pass = list(normalized["PASS_TO_PASS"])

    # Clean Evaluation Sandbox network isolation policy:
    #   1. Problem: `psf/requests` suites (e.g. `TestTimeout` blackhole IP tests in
    #      `psf__requests-5414`) hit immediate `ENETUNREACH` under `block_network=True`.
    #      Because Clean Evaluation executes only AFTER the Solver Sandbox exits,
    #      enabling network here carries zero data-leakage risk.
    #   2. Resolution: Default `eval_block_network=None` to
    #      `eval_specs.default_eval_block_network(repo)` (`False` for
    #      `DEFAULT_EVAL_NETWORK_REPOS`, `True` otherwise), while honoring explicit
    #      boolean overrides (`--strict-offline-eval` -> `True`, `--allow-eval-network` -> `False`).
    #   3. Caveats: All other 11 SWE-bench repositories remain strictly `block_network=True` by default.
    effective_block_network = (
        eval_specs.default_eval_block_network(repo)
        if eval_block_network is None
        else bool(eval_block_network)
    )

    run_dir.mkdir(parents=True, exist_ok=True)

    test_directives = eval_specs.extract_test_directives(
        repo,
        test_patch,
        fail_to_pass=fail_to_pass,
        pass_to_pass=pass_to_pass,
    )
    eval_cmd = eval_specs.build_eval_command(
        repo,
        test_patch,
        fail_to_pass=fail_to_pass,
        pass_to_pass=pass_to_pass,
        version=version,
    )

    eval_summary: dict[str, Any] = {
        "evaluated": False,
        "exit_code": None,
        "runner_exit_zero": False,
        "test_directives": test_directives,
        "fail_to_pass": None,
        "pass_to_pass": None,
        "resolved": False,
    }
    used_image_tag = image_tag or candidate_images_for(instance_id)[0]

    if not model_patch.strip():
        print(f"\n[Eval:{instance_id}] Skipping Clean Evaluation (empty model_patch)")
        return {
            "image": used_image_tag,
            "eval_cmd": eval_cmd,
            "eval_elapsed_sec": 0.0,
            "eval_summary": eval_summary,
            "resolved": False,
            "eval_block_network": effective_block_network,
        }

    modal = _import_modal()
    print(
        f"\n[Eval:{instance_id}] Launching Clean Official Evaluation Sandbox "
        f"(timeout={sandbox_timeout}s, cpu=2.0, memory=4096MB, block_network={effective_block_network})"
    )
    t_eval = time.time()

    eval_sb = None
    if base_image is not None:
        eval_sb = modal.Sandbox.create(
            app=app,
            image=base_image,
            workdir="/testbed",
            timeout=sandbox_timeout,
            cpu=2.0,
            memory=4096,
            block_network=effective_block_network,
            env={"PATH": CONTAINER_ENV_PATH},
        )
    else:
        candidates = candidate_images_for(instance_id)
        if image_tag:
            candidates = [image_tag] + [c for c in candidates if c != image_tag]
        last_error = None
        for cand_tag in candidates:
            print(f"[Eval:{instance_id}] Attempting evaluation image: {cand_tag}")
            try:
                cand_image = modal.Image.from_registry(cand_tag)
                eval_sb = modal.Sandbox.create(
                    app=app,
                    image=cand_image,
                    workdir="/testbed",
                    timeout=sandbox_timeout,
                    cpu=2.0,
                    memory=4096,
                    block_network=effective_block_network,
                    env={"PATH": CONTAINER_ENV_PATH},
                )
                used_image_tag = cand_tag
                break
            except Exception as exc:
                last_error = exc
                print(f"[Eval:{instance_id}] Failed with evaluation image {cand_tag}: {exc}")
        if eval_sb is None:
            raise RuntimeError(
                f"All candidate evaluation images failed for {instance_id}: {last_error}"
            )

    try:
        write_remote_b64_file(eval_sb, "/tmp/model.patch", model_patch)
        write_remote_b64_file(eval_sb, "/tmp/test.patch", test_patch)

        eval_script = build_eval_script(test_patch, eval_cmd)
        eval_out_sink: list[str] = []
        eval_err_sink: list[str] = []
        try:
            eval_proc = eval_sb.exec("sh", "-c", eval_script, timeout=eval_timeout)
            eval_rc, eval_out, eval_err = stream_process_output(
                eval_proc,
                tag=f"eval:{instance_id}",
                stdout_sink=eval_out_sink,
                stderr_sink=eval_err_sink,
            )
            combined_eval = f"{eval_out}\n{eval_err}"
            (run_dir / "eval_output.log").write_text(combined_eval, encoding="utf-8")

            eval_summary = eval_specs.grade_eval_output(
                repo=repo,
                output=combined_eval,
                fail_to_pass=fail_to_pass,
                pass_to_pass=pass_to_pass,
                exit_code=eval_rc,
                test_directives=test_directives,
            )
            if repo == "django/django":
                eval_summary["test_modules"] = list(test_directives)
        except Exception as eval_exc:
            print(
                f"[Eval:{instance_id}] Evaluation exec interrupted/timed out: {eval_exc!r}",
                file=sys.stderr,
            )
            partial_eval = (
                f"{''.join(eval_out_sink)}\n{''.join(eval_err_sink)}\n"
                f"[Eval Exception] {eval_exc!r}\n"
            )
            (run_dir / "eval_output.log").write_text(partial_eval, encoding="utf-8")
            eval_summary = {
                "evaluated": True,
                "exit_code": 124,
                "runner_exit_zero": False,
                "test_directives": test_directives,
                "fail_to_pass": None,
                "pass_to_pass": None,
                "resolved": False,
                "eval_error": repr(eval_exc),
            }
            if repo == "django/django":
                eval_summary["test_modules"] = list(test_directives)
    finally:
        print(f"[Sandbox:{instance_id}] Terminating Evaluation Sandbox...")
        eval_sb.terminate()

    eval_elapsed = time.time() - t_eval
    return {
        "image": used_image_tag,
        "eval_cmd": eval_cmd,
        "eval_elapsed_sec": round(eval_elapsed, 2),
        "eval_summary": eval_summary,
        "resolved": bool(eval_summary.get("resolved", False)),
        "eval_block_network": effective_block_network,
    }


def execute_instance(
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
    eval_block_network: bool | None = None,
) -> dict[str, Any]:
    """
    Execute a single SWE-bench_Verified instance across Solver + Clean Evaluation Modal
    Sandboxes using repository-aware evaluation specifications from `eval_specs`.
    """
    normalized = normalize_instance_row(instance)
    instance_id = str(normalized["instance_id"])
    repo = normalized["repo"]
    problem_statement = str(normalized["problem_statement"])
    base_commit = str(normalized["base_commit"])

    run_dir.mkdir(parents=True, exist_ok=True)

    effective_sandbox_timeout = max(int(sandbox_timeout), int(agent_timeout) + 180)
    solve_exec_timeout = int(agent_timeout) + 60

    model_patch = ""
    solver_rc = -1
    solver_stdout = ""
    solver_stderr = ""

    print(
        f"\n[Solver:{instance_id}] Launching Solver Modal Sandbox "
        f"(repo={repo}, timeout={effective_sandbox_timeout}s, cpu=2.0, memory=4096MB)"
    )
    t0 = time.time()
    sb, used_image_tag, base_image = create_solver_sandbox(
        app=app,
        instance_id=instance_id,
        enginedge_bin=enginedge_bin,
        ws_url=ws_url,
        auth_token=auth_token,
        sandbox_timeout=effective_sandbox_timeout,
    )
    try:
        ver_proc = sb.exec("/usr/local/bin/enginedge", "--version")
        ver_out = ver_proc.stdout.read()
        ver_err = ver_proc.stderr.read()
        ver_proc.wait()
        print(
            f"[Binary Check:{instance_id}] enginedge --version "
            f"(rc={ver_proc.returncode}): {(ver_out + ver_err).strip()}"
        )
        if ver_proc.returncode != 0:
            ldd_proc = sb.exec(
                "sh",
                "-c",
                "ldd /usr/local/bin/enginedge || true; cat /etc/os-release || true",
            )
            diag = ldd_proc.stdout.read() + ldd_proc.stderr.read()
            ldd_proc.wait()
            print(f"[Binary Mismatch Diagnostics:{instance_id}]\n{diag}")
            raise BinaryCompatibilityError(
                f"enginedge --version failed inside {used_image_tag} (rc={ver_proc.returncode})"
            )

        normalize_solver_git_baseline(sb, base_commit, instance_id=instance_id)
        write_remote_b64_file(sb, "/tmp/problem_statement.txt", problem_statement)

        # BUG FIX:
        #   Problem: On `astropy/astropy` SWE-bench containers, `setuptools==68.0.0`
        #     intercepts `distutils.version.LooseVersion` and emits a `DeprecationWarning`
        #     that `astropy/conftest.py` promotes to an exception, causing the Solver's own
        #     plain `pytest` verification calls to fail during test collection.
        #   Resolution: Inject `export SETUPTOOLS_USE_DISTUTILS=stdlib` right after `PATH`
        #     in `solve_script` when `repo == "astropy/astropy"` so child `pytest` calls
        #     use stdlib `distutils` cleanly without crashing collection.
        #   Caveats: Scoped exclusively to `astropy/astropy` and injected in `solve_script`
        #     (keeping `create_solver_sandbox`'s signature unchanged for existing mocks).
        extra_solver_env = (
            "export SETUPTOOLS_USE_DISTUTILS=stdlib\n"
            if repo == "astropy/astropy"
            else ""
        )
        solve_script = (
            f'export PATH="{CONTAINER_ENV_PATH}"\n'
            f"{extra_solver_env}"
            'PROBLEM_TEXT="$(cat /tmp/problem_statement.txt)"\n'
            'exec /usr/local/bin/enginedge --mode eval --hub-url "$DALEMBERT_WS_URL" run '
            f'--task-name "swe_{instance_id}" '
            "--workflow-mode swe_bench "
            "--no-cloud-tools "
            "--disabled-tools ping,echo "
            f'--profile "{profile}" '
            f'--model "{model}" '
            f"--max-turns {max_turns} "
            f"--timeout {agent_timeout} "
            '--task "$PROBLEM_TEXT"\n'
        )
        print(
            f"[Solver:{instance_id}] Running enginedge "
            f"(profile={profile}, model={model}, max_turns={max_turns}, "
            f"timeout={agent_timeout}s, exec_timeout={solve_exec_timeout}s)..."
        )
        solver_out_sink: list[str] = []
        solver_err_sink: list[str] = []
        try:
            solve_proc = sb.exec("sh", "-c", solve_script, timeout=solve_exec_timeout)
            solver_rc, solver_stdout, solver_stderr = stream_process_output(
                solve_proc,
                tag=instance_id,
                stdout_sink=solver_out_sink,
                stderr_sink=solver_err_sink,
            )
        except Exception as solve_exc:
            print(
                f"[Solver:{instance_id}] Solver exec interrupted/timed out: {solve_exc}",
                file=sys.stderr,
            )
            solver_rc = 124
            solver_stdout = "".join(solver_out_sink)
            solver_stderr = (
                "".join(solver_err_sink)
                + f"\n[Solver:{instance_id}] Solver exec interrupted/timed out: {solve_exc!r}\n"
            )

        diff_proc = sb.exec("git", "-C", "/testbed", "diff")
        model_patch = diff_proc.stdout.read()
        diff_err = diff_proc.stderr.read()
        diff_proc.wait()
        if diff_err.strip():
            print(f"[git diff stderr:{instance_id}] {diff_err.strip()}")

        status_proc = sb.exec("git", "-C", "/testbed", "status", "--short")
        print(f"[git status --short:{instance_id}]\n{status_proc.stdout.read().strip()}")
        status_proc.wait()
    finally:
        print(f"[Sandbox:{instance_id}] Terminating Solver Sandbox...")
        sb.terminate()

    solve_elapsed = time.time() - t0
    (run_dir / "enginedge_stdout.log").write_text(solver_stdout, encoding="utf-8")
    (run_dir / "enginedge_stderr.log").write_text(solver_stderr, encoding="utf-8")
    (run_dir / "model.patch").write_text(model_patch, encoding="utf-8")

    audit = audit_logs(solver_stdout, solver_stderr)
    print(f"\n[Audit:{instance_id}] elapsed={solve_elapsed:.1f}s, rc={solver_rc}")
    print(f"Image used: {used_image_tag}")
    print(f"Phases observed: {audit['phases_seen']}")
    print(f"Cloud OSINT tool hits: {audit['cloud_osint_count']}")
    print(f"Patch bytes: {len(model_patch)}")

    eval_result = evaluate_patch(
        normalized,
        model_patch=model_patch,
        app=app,
        base_image=base_image,
        image_tag=used_image_tag,
        eval_block_network=eval_block_network,
        run_dir=run_dir,
    )

    return {
        "instance_id": instance_id,
        "repo": repo,
        "image": eval_result["image"] or used_image_tag,
        "profile": profile,
        "model": model,
        "model_name_or_path": f"dalembert-swe_bench-{model}",
        "model_patch": model_patch,
        "max_turns": max_turns,
        "solver_rc": solver_rc,
        "solver_elapsed_sec": round(solve_elapsed, 2),
        "eval_elapsed_sec": eval_result["eval_elapsed_sec"],
        "audit": audit,
        "patch_bytes": len(model_patch),
        "eval_cmd": eval_result["eval_cmd"],
        "eval_summary": eval_result["eval_summary"],
        "resolved": bool(eval_result["resolved"]),
        "eval_block_network": eval_result["eval_block_network"],
        "error": None,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Duhem (Dalembert x EnginEdge) Modal SWE-bench 1-Task Canary"
    )
    parser.add_argument("--instance-id", default="django__django-11099")
    parser.add_argument("--limit", type=int, default=1)
    parser.add_argument("--profile", default="default")
    parser.add_argument("--model", default="hy4")
    parser.add_argument("--max-turns", type=int, default=120)
    parser.add_argument("--agent-timeout", type=int, default=720)
    parser.add_argument("--sandbox-timeout", type=int, default=900)
    parser.add_argument("--ws-url", default=os.environ.get("DALEMBERT_WS_URL", DEFAULT_WS_URL))
    parser.add_argument("--enginedge-bin", default=DEFAULT_ENGINEDGE_BIN)
    parser.add_argument("--modal-bin", default=DEFAULT_MODAL_BIN)
    parser.add_argument("--parquet-path", default=DEFAULT_PARQUET_PATH)
    parser.add_argument(
        "--runs-dir",
        default=None,
        help="Base runs directory override (default: <repo_root>/runs)",
    )
    parser.add_argument(
        "--eval-only",
        action="store_true",
        default=False,
        help="Re-evaluate an existing patch without launching a Solver Sandbox",
    )
    parser.add_argument(
        "--patch-file",
        default=None,
        help="Path to patch file for --eval-only (default: <repo_root>/runs/<instance_id>/model.patch)",
    )
    parser.add_argument(
        "--allow-eval-network",
        action="store_true",
        default=False,
        help=(
            "Force outbound network access (block_network=False) inside evaluation sandbox for all "
            "repositories (by default only eval_specs.DEFAULT_EVAL_NETWORK_REPOS ['psf/requests'] "
            "allows network; the other 11 repos stay offline block_network=True)"
        ),
    )
    parser.add_argument(
        "--strict-offline-eval",
        action="store_true",
        default=False,
        help=(
            "Force offline evaluation (block_network=True) for ALL repositories, overriding "
            "the default network whitelist (e.g. psf/requests) and --allow-eval-network"
        ),
    )
    return parser


def _load_existing_canary_summary(summary_path: Path) -> dict[str, Any]:
    if not summary_path.is_file():
        return {}
    try:
        payload = json.loads(summary_path.read_text(encoding="utf-8"))
        return payload if isinstance(payload, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # Guardrail: strict 1-task serial canary only
    if args.limit != 1:
        print(f"ERROR: Canary guard requires --limit 1 (got {args.limit})", file=sys.stderr)
        return 1
    if not args.eval_only and not Path(args.enginedge_bin).is_file():
        print(f"ERROR: EnginEdge binary not found at {args.enginedge_bin}", file=sys.stderr)
        return 1

    if args.strict_offline_eval:
        eval_block_network: bool | None = True
    elif args.allow_eval_network:
        eval_block_network = False
    else:
        eval_block_network = None

    runs_root = Path(args.runs_dir) if args.runs_dir else default_runs_dir()
    run_dir = runs_root / args.instance_id
    run_dir.mkdir(parents=True, exist_ok=True)

    model_patch = ""
    if args.eval_only:
        patch_path = Path(args.patch_file) if args.patch_file else (run_dir / "model.patch")
        if not patch_path.is_file():
            print(f"ERROR: Patch file not found for --eval-only: {patch_path}", file=sys.stderr)
            return 1
        model_patch = patch_path.read_text(encoding="utf-8")

    print("=== [1/6] Pre-Run Modal Billing Summary ===")
    pre_billing = run_billing_summary(args.modal_bin)
    print(pre_billing)
    assert_zero_billed_cost(pre_billing, "PRE-RUN")

    print(f"\n=== [2/6] Loading SWE-bench_Verified Instance: {args.instance_id} ===")
    instance = load_swebench_instance(args.instance_id, Path(args.parquet_path))
    repo = eval_specs.infer_repo(instance)
    print(
        f"Loaded {args.instance_id} (repo={repo}, base_commit={instance['base_commit']}, "
        f"F2P={len(instance['FAIL_TO_PASS'])}, P2P={len(instance['PASS_TO_PASS'])})"
    )

    modal = _import_modal()
    auth_token = os.environ.get("HUB_AUTH_TOKEN", "")
    app = modal.App.lookup("dalembert-swe-bench-canary", create_if_missing=True)

    if args.eval_only:
        print("\n=== [3/6 - 5/6] Executing Clean Evaluation Sandbox (--eval-only) ===")
        existing = _load_existing_canary_summary(run_dir / "canary_summary.json")
        stdout_path = run_dir / "enginedge_stdout.log"
        stderr_path = run_dir / "enginedge_stderr.log"
        existing_audit = existing.get("audit")
        if not (isinstance(existing_audit, dict) and "phases_seen" in existing_audit):
            stdout_text = stdout_path.read_text(encoding="utf-8") if stdout_path.is_file() else ""
            stderr_text = stderr_path.read_text(encoding="utf-8") if stderr_path.is_file() else ""
            existing_audit = audit_logs(stdout_text, stderr_text)

        eval_res = evaluate_patch(
            instance,
            model_patch=model_patch,
            app=app,
            eval_block_network=eval_block_network,
            run_dir=run_dir,
        )
        eff_model = existing.get("model") or args.model
        result = {
            "instance_id": instance["instance_id"],
            "repo": repo,
            "image": eval_res["image"] or existing.get("image") or "",
            "profile": existing.get("profile") or args.profile,
            "model": eff_model,
            "model_name_or_path": f"dalembert-swe_bench-{eff_model}",
            "model_patch": model_patch,
            "max_turns": existing.get("max_turns", args.max_turns),
            "solver_rc": existing.get("solver_rc"),
            "solver_elapsed_sec": existing.get("solver_elapsed_sec", 0.0),
            "eval_elapsed_sec": eval_res["eval_elapsed_sec"],
            "audit": existing_audit,
            "patch_bytes": len(model_patch),
            "eval_cmd": eval_res["eval_cmd"],
            "eval_summary": eval_res["eval_summary"],
            "resolved": bool(eval_res["resolved"]),
            "eval_block_network": eval_res["eval_block_network"],
            "error": None,
        }
    else:
        print("\n=== [3/6 - 5/6] Executing Solver & Clean Evaluation Sandboxes ===")
        try:
            result = execute_instance(
                instance,
                app=app,
                enginedge_bin=args.enginedge_bin,
                ws_url=args.ws_url,
                auth_token=auth_token,
                profile=args.profile,
                model=args.model,
                max_turns=args.max_turns,
                agent_timeout=args.agent_timeout,
                sandbox_timeout=args.sandbox_timeout,
                run_dir=run_dir,
                eval_block_network=eval_block_network,
            )
        except BinaryCompatibilityError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    prediction_record = {
        "instance_id": result["instance_id"],
        "model_name_or_path": result["model_name_or_path"],
        "model_patch": result["model_patch"],
    }
    pred_path = run_dir / "predictions.jsonl"
    pred_path.write_text(
        json.dumps(prediction_record, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    print("\n=== [6/6] Post-Run Modal Billing Summary ===")
    post_billing = run_billing_summary(args.modal_bin)
    print(post_billing)
    assert_zero_billed_cost(post_billing, "POST-RUN")

    report = {
        "instance_id": result["instance_id"],
        "repo": result["repo"],
        "image": result["image"],
        "profile": result["profile"],
        "model": result["model"],
        "max_turns": result["max_turns"],
        "solver_rc": result["solver_rc"],
        "solver_elapsed_sec": result["solver_elapsed_sec"],
        "audit": result["audit"],
        "patch_bytes": result["patch_bytes"],
        "eval_block_network": result["eval_block_network"],
        "eval_summary": result["eval_summary"],
        "pre_billing": pre_billing,
        "post_billing": post_billing,
    }
    (run_dir / "canary_summary.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print("\n=== CANARY SUMMARY JSON ===")
    print(json.dumps(report, indent=2, ensure_ascii=False))

    return 0 if (result["eval_summary"]["resolved"] and result["audit"]["cloud_osint_count"] == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
