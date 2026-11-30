# Duhem

**Agent Behavioral Forensics, Failure Attribution & Evaluation Lab** for the Descartes / Dalembert / EnginEdge ecosystem.

Named after **Pierre Duhem**'s thesis on experimental attribution: an observed benchmark failure never tests core model reasoning in isolation—it jointly tests the reasoning model alongside its auxiliary harness, tool affordances, and execution dynamics. **Duhem** separates genuine reasoning limitations from auxiliary harness and behavioral pathologies across real-world software engineering evaluations.

## Architecture & Directory Layout

```text
Duhem/
├── duhem/
│   ├── swe_bench/     # Multi-repo SWE-bench Verified specs, graders, Modal canary & batch runners
│   ├── forensics/     # Layer 1: Offline trajectory forensics & 6 behavioral pathology classifiers
│   └── probes/        # Layer 2: Curated behavioral stress-probe suites
├── tests/             # Stdlib-only offline unit test suite (zero live Modal/network dependency)
└── runs/              # Git-ignored evaluation checkpoints, patches, logs, and batch reports
```

- **Stdlib-First Offline Core**: Evaluation specs (`eval_specs.py`), output graders across all 12 `SWE-bench_Verified` Python repositories, trajectory forensics, and unit tests run cleanly on Python 3.9+ standard library without requiring live Modal or `pyarrow` installations.
- **Zero-Extra-Bill Modal Guardrail**: Live sandbox runners enforce `BillingCircuitBreaker` (`Billed Cost == $0.00` and `--max-budget-usd` cap) pre-run, pre-dispatch per instance, and post-run.

## Offline Unit Tests

From the repository root (requires only Python 3.9+ stdlib):

```bash
python3 -m unittest discover -s tests -v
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
