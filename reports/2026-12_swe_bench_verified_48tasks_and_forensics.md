# SWE-bench Verified 48-Task Expansion & Calibrated Layer 1 Forensics Report (2026-12)

This report combines the **48-task stratified expansion** (`#005`: `swe_verified_48tasks_ds_s42`, `--stratified --seed 42 --limit 48`) with the **calibrated v2 Layer 1 forensics** (`#004`: `duhem-forensics` over `48`-task, `24`-task, `12`-task DeepSeek, and `12`-task HY4 v3 cohorts).

## 1. Cross-Cohort Summary & 4-Bucket Attribution (Calibrated v2 Forensics)

| Cohort | Model | Total | Non-Infra | RESOLVED | INFRA_FAULT | AUXILIARY_PATHOLOGY | CORE_REASONING_MISS | Pass@1 (Raw) | Clean Pass@1 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| `swe_verified_12repos_ds_s42` | `deepseek-v4.1-flash` | 12 | 11 | **9** | 1 | 1 | 1 | **75.0%** | **81.8%** |
| `swe_verified_24tasks_ds_s42` | `deepseek-v4.1-flash` | 24 | 23 | **17** | 1 | 4 | 2 | **70.8%** | **73.9%** |
| `swe_verified_48tasks_ds_s42` | `deepseek-v4.1-flash` | 48 | 47 | **32** | 1 | 8 | 7 | **66.7%** | **68.1%** |
| `swe_verified_12repos_hy4_s42_v3` | `hy4` | 12 | 12 | **5** | 0 | 7 | 0 | **41.7%** | **41.7%** |

- **48-Task Execution & Billing**: `24 resumed + 24 executed` (`15/24 = 62.5%` on tasks 25–48), `Batch Elapsed: 5624.67s`, total per-instance elapsed `20117.73s` (`419.1s`/task avg), `Cloud OSINT Violations: 0`, `CircuitBreaker: OK`, Modal `Latest Metered Cost: $1.04` (CLI `$1.01`), **`Latest Billed Cost: $0.00`**.
- **Timeout Patch Salvage Win**: `sympy__sympy-23950` (`6940B` patch) was rescued via `timeout_salvaged_pass` (`F2P=1/1`, `P2P=4/4`).

---

## 2. 48-Task Per-Repository & Pathology Breakdown (`swe_verified_48tasks_ds_s42`)

| Repository | Total | Resolved | Infra Fault | Auxiliary Pathology | Core Reasoning Miss | Pass@1 | Clean Pass@1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `pallets/flask` | 1 | 1 | 0 | 0 | 0 | **100.0%** | **100.0%** |
| `scikit-learn/scikit-learn` | 4 | 4 | 0 | 0 | 0 | **100.0%** | **100.0%** |
| `sphinx-doc/sphinx` | 4 | 4 | 0 | 0 | 0 | **100.0%** | **100.0%** |
| `sympy/sympy` | 4 | 4 | 0 | 0 | 0 | **100.0%** | **100.0%** |
| `astropy/astropy` | 5 | 4 | 0 | 0 | 1 | **80.0%** | **80.0%** |
| `matplotlib/matplotlib` | 5 | 4 | 0 | 0 | 1 | **80.0%** | **80.0%** |
| `pydata/xarray` | 5 | 4 | 0 | 0 | 1 | **80.0%** | **80.0%** |
| `psf/requests` | 5 | 3 | 1 | 0 | 1 | **60.0%** | **75.0%** |
| `pytest-dev/pytest` | 4 | 2 | 0 | 2 | 0 | **50.0%** | **50.0%** |
| `django/django` | 5 | 2 | 0 | 2 | 1 | **40.0%** | **40.0%** |
| `mwaskom/seaborn` | 2 | 0 | 0 | 1 | 1 | **0.0%** | **0.0%** |
| `pylint-dev/pylint` | 4 | 0 | 0 | 3 | 1 | **0.0%** | **0.0%** |

### 6-Pathology Pareto (`swe_verified_48tasks_ds_s42`)

| Code | Slug | Causal Rank | Primary Hits | Total Hits | Exemplar IDs |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `P3` | `tool_policy_or_mask_friction` | 1 | 6 (12.5%) | 6 (12.5%) | `django__django-13028`, `django__django-13033`, `pylint-dev__pylint-4970`, `pylint-dev__pylint-7277`, `pytest-dev__pytest-6197` |
| `P2` | `action_observation_loop` | 2 | 2 (4.2%) | 3 (6.2%) | `mwaskom__seaborn-3069`, `pylint-dev__pylint-6528`, `pytest-dev__pytest-6197` |
| `P4` | `edit_and_ast_malformation` | 3 | 0 (0.0%) | 3 (6.2%) | `django__django-13028`, `django__django-13033`, `pytest-dev__pytest-6197` |
| `P6` | `collateral_regression_overreach` | 6 | 0 (0.0%) | 2 (4.2%) | `pylint-dev__pylint-6528`, `pylint-dev__pylint-7277` |
| `P1` | `phase_funnel_stall` | 4 | 0 (0.0%) | 0 (0.0%) | - |
| `P5` | `verification_blindness` | 5 | 0 (0.0%) | 0 (0.0%) | - |

### Counterfactual Low-Hanging Fruit (`8` Salvage Candidates out of `15` Non-Infra Failures)

| Signal | Count | Instance IDs |
| :--- | ---: | :--- |
| `f2p_100pct_fixed` (bug fixed, P2P regressed) | **4** | `django__django-13028` (`P2P=272/276`), `pylint-dev__pylint-6528` (`170/171`), `pylint-dev__pylint-7277` (`120/122`), `pytest-dev__pytest-7521` (`124/125`) |
| `timeout_with_nonempty_patch` | **5** | `django__django-13033`, `matplotlib__matplotlib-22871`, `mwaskom__seaborn-3069`, `pylint-dev__pylint-6528`, `pytest-dev__pytest-6197` |
| **`salvage_candidate` (Union)** | **8** | Over **53%** (`8/15`) of non-infra DeepSeek failures either already fixed the target bug (`F2P` 100%) or timed out holding a non-empty patch |

---

## 3. Fresh Tasks #25–#48 Outcomes (`swe_verified_48tasks_ds_s42`)

| # | Instance ID | Repository | Verdict | Primary | Patch Bytes | F2P | P2P | Elapsed (s) |
| ---: | :--- | :--- | :--- | :---: | ---: | :---: | :---: | ---: |
| 25 | `django__django-13033` | `django/django` | `AUXILIARY_PATHOLOGY` | `P3` | 514 | 0/1 | 25/26 | 819.52 |
| 26 | `matplotlib__matplotlib-22871` | `matplotlib/matplotlib` | `CORE_REASONING_MISS` | `-` | 890 | 0/1 | 87/88 | 921.79 |
| 27 | `psf__requests-1142` | `psf/requests` | `RESOLVED` (`clean_pass`) | `-` | 489 | 1/1 | 5/5 | 346.61 |
| 28 | `pydata__xarray-6461` | `pydata/xarray` | `RESOLVED` (`clean_pass`) | `-` | 646 | 1/1 | 247/247 | 372.53 |
| 29 | `pylint-dev__pylint-4661` | `pylint-dev/pylint` | `CORE_REASONING_MISS` | `-` | 3259 | 0/1 | 0/0 | 403.96 |
| 30 | `pytest-dev__pytest-7521` | `pytest-dev/pytest` | `AUXILIARY_PATHOLOGY` | `P3` | 974 | **2/2** | 124/125 | 348.04 |
| 31 | `scikit-learn__scikit-learn-14629` | `scikit-learn/scikit-learn` | `RESOLVED` (`clean_pass`) | `-` | 1715 | 1/1 | 26/26 | 587.45 |
| 32 | `sphinx-doc__sphinx-7889` | `sphinx-doc/sphinx` | `RESOLVED` (`clean_pass`) | `-` | 657 | 1/1 | 5/5 | 172.63 |
| 33 | `sympy__sympy-23950` | `sympy/sympy` | `RESOLVED` (`timeout_salvaged_pass`) | `-` | 6940 | 1/1 | 4/4 | 816.53 |
| 34 | `astropy__astropy-14995` | `astropy/astropy` | `RESOLVED` (`clean_pass`) | `-` | 645 | 1/1 | 179/179 | 257.58 |
| 35 | `django__django-13028` | `django/django` | `AUXILIARY_PATHOLOGY` | `P3` | 702 | **2/2** | 272/276 | 419.74 |
| 36 | `matplotlib__matplotlib-20859` | `matplotlib/matplotlib` | `RESOLVED` (`clean_pass`) | `-` | 1457 | 1/1 | 88/88 | 369.49 |
| 37 | `psf__requests-2317` | `psf/requests` | `CORE_REASONING_MISS` | `-` | 603 | 0/8 | 0/133 | 495.64 |
| 38 | `pydata__xarray-6721` | `pydata/xarray` | `RESOLVED` (`clean_pass`) | `-` | 1024 | 1/1 | 1405/1405 | 731.14 |
| 39 | `pylint-dev__pylint-7277` | `pylint-dev/pylint` | `AUXILIARY_PATHOLOGY` | `P3` | 2172 | **1/1** | 120/122 | 496.09 |
| 40 | `pytest-dev__pytest-7571` | `pytest-dev/pytest` | `RESOLVED` (`clean_pass`) | `-` | 1310 | 1/1 | 14/14 | 283.59 |
| 41 | `scikit-learn__scikit-learn-25973` | `scikit-learn/scikit-learn` | `RESOLVED` (`clean_pass`) | `-` | 2898 | 1/1 | 72/72 | 298.80 |
| 42 | `sphinx-doc__sphinx-9281` | `sphinx-doc/sphinx` | `RESOLVED` (`clean_pass`) | `-` | 682 | 1/1 | 38/38 | 262.63 |
| 43 | `sympy__sympy-16766` | `sympy/sympy` | `RESOLVED` (`clean_pass`) | `-` | 497 | 1/1 | 7/7 | 361.23 |
| 44 | `astropy__astropy-14309` | `astropy/astropy` | `RESOLVED` (`clean_pass`) | `-` | 1490 | 1/1 | 141/141 | 315.03 |
| 45 | `django__django-10999` | `django/django` | `CORE_REASONING_MISS` | `-` | 497 | 0/2 | 10/10 | 284.63 |
| 46 | `matplotlib__matplotlib-26113` | `matplotlib/matplotlib` | `RESOLVED` (`clean_pass`) | `-` | 1225 | 1/1 | 812/812 | 346.19 |
| 47 | `psf__requests-2931` | `psf/requests` | `RESOLVED` (`clean_pass`) | `-` | 742 | 1/1 | 84/84 | 441.71 |
| 48 | `pydata__xarray-6992` | `pydata/xarray` | `CORE_REASONING_MISS` | `-` | 475 | 0/12 | 945/945 | 310.90 |

---

## 4. Calibrated Cross-Model Attribution: DeepSeek vs HY4 (12-Repo Stratified)

Running calibrated v2 `duhem-forensics compare` across `swe_verified_12repos_ds_s42` and `swe_verified_12repos_hy4_s42_v3`:

| Metric | `deepseek-v4.1-flash` (`ds-12`) | `hy4` (`hy4-12-v3`) | Delta |
| :--- | :---: | :---: | :---: |
| **Pass@1 / Clean Pass@1** | **75.0% (`9/12`) / 81.8% (`9/11`)** | **41.7% (`5/12`) / 41.7% (`5/12`)** | `-33.3pp` / `-40.2pp` |
| `INFRA_FAULT` | `1` (`psf__requests-1766`) | `0` (`sphinx-9258` false positive fixed) | `-1` |
| `AUXILIARY_PATHOLOGY` | **`1`** (`pylint-6528`: `P2` + `P6`) | **`7`** (all `7` timeouts!) | `+6` |
| `CORE_REASONING_MISS` | **`1`** (`mwaskom__seaborn-3187`) | `0` | `-1` |
| `P3` (`tool_policy_or_mask_friction`) | `0 / 0` | **`7 / 7`** (Git archaeology probes) | `+7 / +7` |
| `P1` (`phase_funnel_stall`) | `0 / 0` | **`0 / 7`** (Zero-edit `720s` stalls) | `+0 / +7` |
| `P4` (`edit_and_ast_malformation`) | `0 / 0` | `0 / 0` (False read-only hits eliminated) | `0 / 0` |

### Strategic Takeaways for Layers 2 & 3
1. **Behavioral Separation Validated**: `hy4` fails 100% via **Git Archaeology + Zero-Edit Stall (`P3 + P1`: 7/7)** rather than code incompetence (`5/5` when editing); `deepseek-v4.1-flash` exhibits **0%** zero-edit stalls (`P1=0`), `0` git-archaeology probes, and concentrates non-infra failures in **near-miss regression / edit oscillation (`8` salvage candidates)** plus **`7` clean core misses**.
2. **Immediate Probe Candidates (`duhem/probes/`)**: `pylint-dev__pylint-6528`, `pylint-dev__pylint-7277`, `django__django-13028`, `pytest-dev__pytest-7521`, `mwaskom__seaborn-3069`, `pytest-dev__pytest-6197` (high-leverage P2P regression & loop traps), alongside `astropy__astropy-13236` & `mwaskom__seaborn-3187` (pure reasoning controls).
