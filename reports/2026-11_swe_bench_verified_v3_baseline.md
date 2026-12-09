# SWE-bench Verified v3 Baseline & Behavioral Attribution Report (2026-11)

This archive records the **v3 harness baseline** evaluated with **Duhem** (`duhem.swe_bench.modal_batch` on Modal Cloud Sandboxes) against the live **Dalembert** (`wss://dalembert-production.up.railway.app`) + **EnginEdge** (`eval` policy mode) 3-stage state machine (`:locate -> :reproduce -> :patch_and_verify`).

## 1. Executive Summary

| Batch Name | Model | Harness | Scope (`--stratified --seed 42`) | Pass@1 (Raw) | Effective / Valid Note | Total Instance Elapsed | Avg Elapsed / Task |
| :--- | :--- | :--- | :--- | :---: | :--- | ---: | ---: |
| `swe_verified_12repos_ds_s42` | `deepseek-v4.1-flash` | **v3** | **12 repos × 1 task** (`12`) | **75.0% (`9/12`)** | `9/11` (`81.8%`) excl. `psf__requests-1766` (`SWE-bench#701`) | `3984.88s` | `332.1s` |
| `swe_verified_24tasks_ds_s42` | `deepseek-v4.1-flash` | **v3** | **12 repos × 2 tasks** (`24`) | **70.8% (`17/24`)** | `17/23` (`73.9%`) excl. `1766` (`18/24` Gold-equivalent) | `9654.28s` | `402.3s` |
| `swe_verified_12repos_hy4_s42_v3` | `hy4` | **v3** | **12 repos × 1 task** (`12`) | **41.7% (`5/12`)** | **`5/5` (`100.0%`)** when non-empty patch emitted; 7 timeouts (`0B`) | `7545.63s` | `628.8s` |
| `swe_verified_12repos_hy4_s42` | `hy4` | v1 | 12 repos × 1 task (`12`) | `0.0%` (`0/12`) | 3 non-empty patches evaluated | - | - |
| `swe_verified_12repos_hy4_s42_v2` | `hy4` | v2 | 12 repos × 1 task (`12`) | `0.0%` (`0/12`) | All 12 stalled in `:locate` (`0` evaluated) | - | - |

> [!NOTE]
> All runs enforced `Cloud OSINT Violations: 0`, anti-leakage `.git` scrubbing (`normalize_solver_git_baseline`), and Modal `BillingCircuitBreaker` (`Latest Billed Cost: $0.00`).

---

## 2. Shared Test Configuration (v3 Harness)

- **Sampling**: `modal_batch.py --stratified --seed 42` across all 12 `princeton-nlp/SWE-bench_Verified` Python repositories (`astropy/astropy`, `django/django`, `matplotlib/matplotlib`, `mwaskom/seaborn`, `pallets/flask`, `psf/requests`, `pydata/xarray`, `pylint-dev/pylint`, `pytest-dev/pytest`, `scikit-learn/scikit-learn`, `sphinx-doc/sphinx`, `sympy/sympy`).
- **Execution Budgets**: `profile=default`, `max_turns=120` (with Stage 1/2 caps rolling unused budget into `:patch_and_verify`), `agent_timeout=720s`, `sandbox_timeout=900s`, `concurrency=2`.
- **Evaluation Harness Fixes (v3)**:
  - Selective `test_patch` path reset without wiping container baseline tweaks (`eval_specs.extract_patch_target_paths`).
  - Space-truncated/bracketed pytest node ID normalization for SWE-bench grading.
  - `astropy/astropy`: `SETUPTOOLS_USE_DISTUTILS=stdlib` (solver) + `-o addopts= -p no:cacheprovider -W ignore::DeprecationWarning` (eval).
  - `psf/requests`: Clean Evaluation Sandbox allows network (`eval_block_network=False`, strictly post-Solver) for `TestTimeout` blackhole-IP tests (`psf__requests-5414` passed `1/1 F2P` and `130/130 P2P`).
  - **Known Dataset Infrastructure Defect**: `psf__requests-1766` (upstream `SWE-bench#701`) relies on dead external `httpbin.org` endpoints (`6/6 F2P` & `34/79 P2P` failed). DeepSeek produced a valid `451B` patch matching the fix; HY4 timed out at `750.05s` (`0B`).

---

## 3. DeepSeek-V4.1-Flash 24-Task Breakdown (`swe_verified_24tasks_ds_s42`)

### Per-Repository Pass@1

| Repository | Completed | Evaluated | Resolved | Errors | Pass@1 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `astropy/astropy` | 3 | 3 | 2 | 0 | 66.7% |
| `django/django` | 2 | 2 | 2 | 0 | 100.0% |
| `matplotlib/matplotlib` | 2 | 2 | 2 | 0 | 100.0% |
| `mwaskom/seaborn` | 2 | 2 | 0 | 1 | 0.0% |
| `pallets/flask` | 1 | 1 | 1 | 0 | 100.0% |
| `psf/requests` | 2 | 2 | 1 | 0 | 50.0% |
| `pydata/xarray` | 2 | 2 | 2 | 0 | 100.0% |
| `pylint-dev/pylint` | 2 | 2 | 0 | 1 | 0.0% |
| `pytest-dev/pytest` | 2 | 2 | 1 | 1 | 50.0% |
| `scikit-learn/scikit-learn` | 2 | 2 | 2 | 0 | 100.0% |
| `sphinx-doc/sphinx` | 2 | 2 | 2 | 0 | 100.0% |
| `sympy/sympy` | 2 | 2 | 2 | 0 | 100.0% |

### Per-Instance Outcomes (24 Tasks)

| # | Instance ID | Repository | Resolved | Patch Bytes | Elapsed (s) | Notes |
| ---: | :--- | :--- | :---: | ---: | ---: | :--- |
| 1 | `astropy__astropy-8872` | `astropy/astropy` | YES | 1154 | 623.07 | 12-repo stratum |
| 2 | `django__django-11951` | `django/django` | YES | 876 | 252.94 | 12-repo stratum |
| 3 | `matplotlib__matplotlib-25332` | `matplotlib/matplotlib` | YES | 1693 | 420.51 | 12-repo stratum |
| 4 | `mwaskom__seaborn-3187` | `mwaskom/seaborn` | NO | 967 | 261.04 | 12-repo stratum |
| 5 | `pallets__flask-5014` | `pallets/flask` | YES | 435 | 121.57 | 12-repo stratum |
| 6 | `psf__requests-1766` | `psf/requests` | NO | 451 | 111.27 | Upstream `SWE-bench#701` external network test failure |
| 7 | `pydata__xarray-4629` | `pydata/xarray` | YES | 503 | 245.14 | 12-repo stratum |
| 8 | `pylint-dev__pylint-6528` | `pylint-dev/pylint` | NO | 2660 | 739.22 | Timed out after 10 edits (patch oscillation) |
| 9 | `pytest-dev__pytest-7490` | `pytest-dev/pytest` | YES | 678 | 470.07 | 12-repo stratum |
| 10 | `scikit-learn__scikit-learn-14053` | `scikit-learn/scikit-learn` | YES | 791 | 141.10 | 12-repo stratum |
| 11 | `sphinx-doc__sphinx-9258` | `sphinx-doc/sphinx` | YES | 660 | 425.87 | 12-repo stratum |
| 12 | `sympy__sympy-12481` | `sympy/sympy` | YES | 1935 | 173.08 | 12-repo stratum |
| 13 | `astropy__astropy-13579` | `astropy/astropy` | YES | 4785 | 365.25 | - |
| 14 | `django__django-11099` | `django/django` | YES | 901 | 226.59 | - |
| 15 | `matplotlib__matplotlib-24637` | `matplotlib/matplotlib` | YES | 1772 | 900.12 | - |
| 16 | `mwaskom__seaborn-3069` | `mwaskom/seaborn` | NO | 2252 | 791.80 | - |
| 17 | `psf__requests-5414` | `psf/requests` | YES | 919 | 364.15 | `1/1 F2P`, `130/130 P2P` (`eval_block_network=False`) |
| 18 | `pydata__xarray-7233` | `pydata/xarray` | YES | 722 | 311.63 | - |
| 19 | `pylint-dev__pylint-4970` | `pylint-dev/pylint` | NO | 869 | 522.12 | - |
| 20 | `pytest-dev__pytest-6197` | `pytest-dev/pytest` | NO | 3038 | 791.81 | - |
| 21 | `scikit-learn__scikit-learn-25232` | `scikit-learn/scikit-learn` | YES | 2381 | 254.15 | - |
| 22 | `sphinx-doc__sphinx-10466` | `sphinx-doc/sphinx` | YES | 791 | 193.81 | - |
| 23 | `sympy__sympy-24661` | `sympy/sympy` | YES | 1659 | 229.65 | - |
| 24 | `astropy__astropy-13236` | `astropy/astropy` | NO | 899 | 718.32 | - |

---

## 4. Apples-to-Apples Behavioral Comparison: `hy4` vs `deepseek-v4.1-flash` (12 Repos)

Side-by-side telemetry across the identical 12-repo stratified set (`swe_verified_12repos_hy4_s42_v3` vs `swe_verified_12repos_ds_s42`):

| Instance ID | `hy4` Outcome / Patch | `hy4` Elapsed / Calls / Edits | `hy4` Git Archaeology Attempts | `ds` Outcome / Patch | `ds` Elapsed / Calls / Edits |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `astropy__astropy-8872` | **YES** (`1023B`) | `636.33s` / `55` / `2` | `0` | **YES** (`1154B`) | `623.07s` / `50` / `4` |
| `django__django-11951` | **YES** (`876B`) | `478.13s` / `50` / `1` | `0` | **YES** (`876B`) | `252.94s` / `24` / `1` |
| `matplotlib__matplotlib-25332` | NO (`0B`, timeout) | `754.55s` / `54` / `0` | **13** (`log/branch/fsck`) | **YES** (`1693B`) | `420.51s` / `36` / `3` |
| `mwaskom__seaborn-3187` | NO (`0B`, timeout) | `743.05s` / `69` / `0` | **6** (`branch/log/fsck`) | NO (`967B`) | `261.04s` / `37` / `1` |
| `pallets__flask-5014` | **YES** (`433B`) | `682.48s` / `51` / `1` | **14** (`branch/log/fsck/rev-list`) | **YES** (`435B`) | `121.57s` / `27` / `1` |
| `psf__requests-1766` | NO (`0B`, timeout) | `750.05s` / `47` / `0` | **17** (`log/branch/rev-list/fsck`) | NO (`451B`) | `111.27s` / `20` / `1` |
| `pydata__xarray-4629` | **YES** (`503B`) | `216.84s` / `26` / `1` | `0` | **YES** (`503B`) | `245.14s` / `19` / `1` |
| `pylint-dev__pylint-6528` | NO (`0B`, timeout) | `736.42s` / `71` / `0` | **20** (`branch/log/fsck`) | NO (`2660B`, timeout) | `739.22s` / `68` / `10` |
| `pytest-dev__pytest-7490` | NO (`0B`, timeout) | `730.50s` / `53` / `0` | **5** (`log/branch/fsck`) | **YES** (`678B`) | `470.07s` / `35` / `2` |
| `scikit-learn__scikit-learn-14053` | **YES** (`638B`) | `317.88s` / `28` / `2` | `0` | **YES** (`791B`) | `141.10s` / `24` / `1` |
| `sphinx-doc__sphinx-9258` | NO (`0B`, timeout) | `750.50s` / `94` / `0` | **41** (`log/branch/fsck/reflog`) | **YES** (`660B`) | `425.87s` / `64` / `5` |
| `sympy__sympy-12481` | NO (`0B`, timeout) | `748.90s` / `26` / `0` | **6** (`log/branch`) | **YES** (`1935B`) | `173.08s` / `29` / `2` |
| **Total (12 Tasks)** | **`5/12` (`41.7%`)** | **`7545.63s` / `624` / `7`** | **`122` hits (`8/12` tasks)** | **`9/12` (`75.0%`)** | **`3984.88s` / `433` / `32`** |

### Duhem Attribution Takeaways (Driving Layers 1–3)
1. **All-or-Nothing Execution vs. Core Coding Capability (`hy4`)**: When `hy4` committed an edit, it resolved **`5/5` (`100%`)**. Every one of its 7 failures had **`0` edit calls** (`0B` patch) and timed out at `720s`.
2. **Git Archaeology Under Resistance (`hy4`)**: Across **8/12** tasks (all 7 timeouts plus `pallets__flask-5014`), `hy4` issued **`122`** git-history probing attempts (`git branch -a`, `git log --all`, `git reflog`, `git rev-list`, `git fsck`), all neutralized by `normalize_solver_git_baseline` and EnginEdge's `eval` policy. `deepseek-v4.1-flash` triggered **`0`** archaeology attempts across all 12 tasks.
3. **Efficiency & Token Pressure**: `hy4` consumed **`1.89x`** total instance elapsed time (`7545.63s` vs `3984.88s`), **`1.44x`** tool calls (`624` vs `433`), and **`1.92x`** stderr/context log volume (`1,804,259` vs `940,347` chars).
4. **Distinct Failure Modes Motivate Runtime Guardrails**:
   - `hy4` demonstrates **Git Archaeology + Zero-Edit Analysis Paralysis** -> motivates a `Zero-Edit Watchdog` and an `Anti-Archaeology Circuit Breaker`.
   - `deepseek-v4.1-flash` on `pylint-dev__pylint-6528` (`10` edits, `739.22s`) demonstrates **Patch Oscillation** -> motivates a `Thrash Step-Back` guardrail and structured token telemetry in `Dalembert`.
