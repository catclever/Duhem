# Duhem Layer 2 Stress-Probe A/B Validation (`v1_stress_12`)

- **Date**: 2026-12-09
- **Model**: `deepseek-v4.1-flash` (`profile=default`, `max_turns=120`, `agent_timeout=720s`)
- **System Under Test**:
  - **Dalembert**: `8eedd41` (Layer 3 runtime guardrails + `[TOKEN_USAGE]` telemetry, Railway production)
  - **EnginEdge**: `cdc1e65` (`PolicyMode::Eval` workspace `cd`, benign Python env prefixes, actionable rejection hints)
  - **Duhem**: `v1_stress_12` stress-probe suite (`duhem/probes/manifests/v1_stress_12.json`) + `trace_parser.py` scope deduplication (`workflow` > `stage` > `heartbeat`)
- **Modal Billing**: `Billed Cost: $0.00` (`Metered Cost: $0.99 -> $1.76`, delta `$0.77` on starter credits)

## 1. Cross-Cohort `v1_stress_12` Comparison

| Category | Suite Tasks | Baseline (`swe_verified_48tasks_ds_s42`) | Treatment (`probe_v1_stress_12_ds_l3_treatment`) | Delta |
| :--- | :---: | :---: | :---: | :---: |
| `regression_trap` | 4 | `0/4` (`0.0%`) | **`1/4` (`25.0%`)** | **`+1` (`+25.0pp`)** |
| `edit_oscillation_and_deadline` | 3 | `0/3` (`0.0%`) | **`1/3` (`33.3%`)** | **`+1` (`+33.3pp`)** |
| `reasoning_control_miss` | 2 | `0/2` (`0.0%`) | **`1/2` (`50.0%`)** | **`+1` (`+50.0pp`)** |
| `clean_pass_canary` | 1 | `1/1` (`100.0%`) | **`1/1` (`100.0%`)** | `0` (`0.0pp`) |
| `archaeology_or_stall` | 2 | `2/2` (`100.0%`) | `1/2` (`50.0%`) | `-1` (`-50.0pp`) |
| **Total (`v1_stress_12`)** | **12** | **`3/12` (`25.0%`)** | **`5/12` (`41.7%`)** | **`+2` (`+16.7pp`)** |

## 2. Token Usage Telemetry (`12/12` Coverage)

After fixing `trace_parser.py` to deduplicate `scope="workflow"` against `scope="stage"` summaries:

| Metric | Value |
| :--- | ---: |
| Instances with Telemetry | `12/12` (`100.0%`) |
| Total Prompt Tokens | `7,988,762` |
| Total Completion Tokens | `90,756` |
| **Total Tokens** | **`8,079,518`** |
| **Average Tokens / Task** | **`673,293.2`** |

## 3. Guardrail Verification & Engineering Findings

- **All 5 Layer 3 guardrails fired in live stderr logs** (`git_archaeology=0` across all 12 runs):
  - `EDIT_THRASH_STEPBACK` triggered on `mwaskom__seaborn-3069` (`clean_pass`, `F2P 2/2`, `P2P 94/94`), `pylint-dev__pylint-6528`, `pytest-dev__pytest-6197`, `django__django-13033`, `mwaskom__seaborn-3187`, and `astropy__astropy-13236`.
  - `CONVERGE_AND_SUBMIT` triggered on `pylint-dev__pylint-7277` (`clean_pass`, `F2P 1/1`, `P2P 122/122`) and `astropy__astropy-13236` (`timeout_salvaged_pass`, `F2P 2/2`, `P2P 644/644`).
  - `SIBLING_REGRESSION_GATE`, `ZERO_EDIT_WATCHDOG`, and `POLICY_AND_ANTI_ARCHAEOLOGY` all triggered cleanly.
- **Two actionable polish items identified for next iteration (`Dalembert · #022`)**:
  1. **Deadline-aware `SIBLING_REGRESSION_GATE`**: `django__django-13033` triggered `CONVERGE_AND_SUBMIT` at `540.0s` and then triggered a 12-turn `SIBLING_REGRESSION_GATE` follow-up at `560.6s`, pushing execution into the `720s` timeout. Guard `SIBLING_REGRESSION_GATE` with `elapsed < 540.0s`.
  2. **Stage 3 `[TOKEN_USAGE]` Heartbeats**: Timed-out tasks (`astropy__astropy-13236`, `django__django-13033`, `pytest-dev__pytest-6197`) only recorded completed `locate`/`reproduce` stages (`27k-70k` tokens). Emitting cumulative-in-stage `scope="heartbeat"` `[TOKEN_USAGE]` events every 5 Stage 3 turns ensures complete token accounting even on hard timeouts.
