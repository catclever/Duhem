# Real v3 Calibration Traces (`real_traces_v3_sample`)

First-hand anonymized `summary.json` + `enginedge_stderr.log` captures from PVE v3 SWE-bench Verified batches (`#004` classifier calibration fixtures). Zero credentials or private secrets.

| Instance ID | Source Batch / Model | Observed Ground Truth | Key Calibration Anomaly Exposed in Initial v1 Forensics |
| :--- | :--- | :--- | :--- |
| `django__django-11951` | `ds-24` (`deepseek-v4.1-flash`) | `RESOLVED` (`clean_pass`, `876B`) | Clean baseline passing trace (`Turns Observed` currently `0/120` in `trace_parser`). |
| `sphinx-doc__sphinx-9258` | `hy4-v3` (`hy4`) | `0B`, `720s` timeout (`41` git archaeology probes, `0` edits) | Misclassified as `INFRA_FAULT` (`infra_ws_or_transport`) due to `--grep='pipe'` in command text; `P1` missed (`0/0`). |
| `sympy__sympy-12481` | `hy4-v3` (`hy4`) | `0B`, `720s` timeout (`6` git probes, `0` edits) | `P1` zero-edit stall missed; `Headless agent timed out after 720 seconds` (`solver_rc=1`). |
| `pylint-dev__pylint-6528` | `ds-24` (`deepseek-v4.1-flash`) | `10` edits, `720s` timeout, `F2P=4/4`, `P2P=170/171` (`P6` regression) | False `P4` from `read_file` GPL source content (`SyntaxError`); false `P2` `"17 consecutive identical calls"` across distinct `run_verification` args; `P3` minor reject overrode `P6`. |
| `astropy__astropy-13236` | `ds-24` (`deepseek-v4.1-flash`) | Clean 3-phase execution, `899B` patch, `F2P=0/2`, `P2P=644/644` | Genuine `CORE_REASONING_MISS` masked as `Primary=P3` because of minor early `cd /workspace` policy reject. |
| `psf__requests-1766` | `ds-24` (`deepseek-v4.1-flash`) | Upstream `SWE-bench#701` (`httpbin.org` external network test failure, valid `451B` patch) | Single early `>` reject masked upstream eval-infra issue under `Primary=P3`. |
