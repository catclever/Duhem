# Duhem

**Agent Behavioral Forensics, Failure Attribution & Evaluation Lab** for the [Descartes](https://github.com/catclever/Descartes) / [Dalembert](https://github.com/catclever/Dalembert) / [EnginEdge](https://github.com/catclever/EnginEdge) ecosystem.

Named after **Pierre Duhem**'s thesis on experimental attribution: an observed benchmark failure never tests core model reasoning in isolation—it jointly tests the reasoning model alongside its auxiliary harness, tool affordances, and execution dynamics. **Duhem** serves as the independent evaluation harness and behavioral microscope decoupled from the cloud agent under test (**[Dalembert](https://github.com/catclever/Dalembert)**).

## Baseline Benchmarks (SWE-bench Verified, v3 Harness)

Stratified evaluation (`--stratified --seed 42`, `profile=default`, `max_turns=120`, `agent_timeout=720s`) driving live **[Dalembert](https://github.com/catclever/Dalembert)** (`wss://dalembert-production.up.railway.app`) + **[EnginEdge](https://github.com/catclever/EnginEdge)** inside clean Modal Cloud Sandboxes:

| Model | Scope | Pass@1 (Raw) | Effective / Diagnostic Finding | Report |
| :--- | :--- | :---: | :--- | :--- |
| **`deepseek-v4.1-flash`** | 12-Repo Stratified (`12`) | **75.0% (`9/12`)** | `81.8%` Clean Pass@1 (`9/11` excl. `psf__requests-1766`); `0` git-archaeology probes | [2026-11 Baseline](reports/2026-11_swe_bench_verified_v3_baseline.md) |
| **`deepseek-v4.1-flash`** | 12-Repo × 2 Tasks (`24`) | **70.8% (`17/24`)** | `73.9%` Clean Pass@1 (`17/23`); `psf__requests-5414` passes `131/131` | [2026-11 Baseline](reports/2026-11_swe_bench_verified_v3_baseline.md) |
| **`deepseek-v4.1-flash`** | **Stratified Expansion (`48`)** | **66.7% (`32/48`)** | **`68.1%` Clean Pass@1 (`32/47`)**; `8` salvage candidates (`4` F2P-100%-fixed + `5` timeouts with patches) | [2026-12 48-Task & Forensics Report](reports/2026-12_swe_bench_verified_48tasks_and_forensics.md) |
| **`hy4`** | 12-Repo Stratified (`12`) | **41.7% (`5/12`)** | **`5/5` (`100%`)** when emitting a patch; all `7` failures flagged **`P3 + P1`** (git archaeology + zero-edit `720s` stalls) | [2026-12 Forensics Compare](reports/2026-12_swe_bench_verified_48tasks_and_forensics.md) |
| **`deepseek-v4.1-flash` + Layer 3** | **`v1_stress_12` Stress Probes (`12`)** | **41.7% (`5/12`)** | **`+16.7pp` vs Baseline (`25.0% -> 41.7%`)**; `12/12` token telemetry (`673k` avg) | [2026-12 v1_stress_12 A/B Report](reports/2026-12_v1_stress_12_ab_validation.md) |

## Ecosystem Integration

- **System Under Test**: **[Dalembert](https://github.com/catclever/Dalembert)** (Ruby Cloud Brain + 3-stage `SweBenchWorkflow` state machine deployed on Railway)
- **Edge Executor**: **[EnginEdge](https://github.com/catclever/EnginEdge)** (Rust sandboxed CLI & AST/MCP runtime mounted inside Solver Sandboxes)
- **Evaluation & Forensics**: **Duhem** runs black-box Modal Cloud solver/evaluator sandboxes against Dalembert's WebSocket hub and analyzes saved trajectories without coupling Python benchmark dependencies into Dalembert's Ruby codebase.

## Architecture & Directory Layout

```text
Duhem/
├── duhem/
│   ├── swe_bench/     # Multi-repo SWE-bench Verified specs, graders, Modal canary & batch runners
│   ├── forensics/     # Layer 1: Offline trajectory forensics & 6 behavioral pathology classifiers (`P1`-`P6`)
│   └── probes/        # Layer 2: Curated behavioral stress-probe suites
├── reports/           # Versioned benchmark baselines & behavioral attribution reports
├── tests/             # Stdlib-only offline unit test suite (zero live Modal/network dependency)
└── runs/              # Git-ignored evaluation checkpoints, patches, logs, and batch reports
```

- **Stdlib-First Offline Core**: Evaluation specs (`eval_specs.py`), output graders across all 12 `SWE-bench_Verified` Python repositories, trajectory forensics (`duhem-forensics`), and unit tests run cleanly on Python 3.9+ standard library without requiring live Modal or `pyarrow` installations.
- **Zero-Extra-Bill Modal Guardrail**: Live sandbox runners enforce `BillingCircuitBreaker` (`Billed Cost == $0.00` and `--max-budget-usd` cap) pre-run, pre-dispatch per instance, and post-run.

## Offline Unit Tests & Trajectory Forensics

From the repository root (requires only Python 3.9+ stdlib):

```bash
# Run offline unit tests
python3 -m unittest discover -s tests -v

# Run Layer 1 offline trajectory forensics over a saved cohort
python3 -m duhem.forensics.cli analyze runs/batches/swe_verified_12repos_hy4_s42_v3
python3 -m duhem.forensics.cli compare \
  runs/batches/swe_verified_12repos_ds_s42 \
  runs/batches/swe_verified_12repos_hy4_s42_v3
```

## PVE Execution & Zero-LLM Re-Evaluation (`/root/Projects/Duhem`)

Live SWE-bench Solver and Clean Evaluation containers execute on Modal Cloud Sandboxes from `/root/Projects/Duhem` (managed via `uv`):

```bash
cd /root/Projects/Duhem

# 1-task serial Modal canary
PYTHONUNBUFFERED=1 .venv/bin/python -m duhem.swe_bench.modal_canary \
  --instance-id django__django-11099 --limit 1 \
  --profile default --model hy4

# Stratified multi-repository SWE-bench Verified batch run
PYTHONUNBUFFERED=1 .venv/bin/python -m duhem.swe_bench.modal_batch \
  --batch-name swe_verified_12repos_probe_s42 \
  --stratified --seed 42 --limit 12 --concurrency 2 \
  --profile default --model deepseek-v4.1-flash \
  --max-budget-usd 3.0

# Zero-LLM targeted re-evaluation over saved patches in runs/batches/<batch_name>
PYTHONUNBUFFERED=1 .venv/bin/python -m duhem.swe_bench.modal_batch \
  --batch-name swe_verified_24tasks_ds_s42 \
  --stratified --seed 42 --limit 24 \
  --profile default --model deepseek-v4.1-flash \
  --re-eval --re-eval-instances psf__requests-5414 \
  --max-budget-usd 1.0
```
