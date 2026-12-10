"""
Duhem Attribution Funnel, Infrastructure Fault Gate, and 6 Behavioral Pathology Classifiers.

Classifies each normalized `InstanceTrace` into one of four mutually exclusive
`AttributionVerdict` buckets:
  1. RESOLVED
  2. INFRA_FAULT
  3. AUXILIARY_PATHOLOGY (with causal-precedence ranking across P3 -> P2 -> P4 -> P1 -> P5 -> P6)
  4. CORE_REASONING_MISS
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from duhem.forensics.schemas import (
    PATHOLOGY_SPECS,
    AttributionVerdict,
    EvidenceItem,
    InstanceAutopsy,
    InstanceTrace,
    PathologyHit,
    ResolvedSubtag,
)
from duhem.forensics.trace_parser import find_stray_patch_files

_MAX_EVIDENCE = 5

_PATCH_APPLY_ERROR_RE = re.compile(
    r"(?:error:\s*patch\s+failed|patch\s+does\s+not\s+apply|Hunk\s+#\d+\s+FAILED|"
    r"corrupt\s+patch|malformed\s+patch|can't\s+find\s+file\s+to\s+patch|"
    r"patch\s+unexpectedly\s+ends|Only\s+garbage\s+was\s+found|"
    r"git\s+apply[^\n]*(?:failed|error))",
    re.IGNORECASE,
)

_SYNTAX_ERROR_RE = re.compile(r"\b(SyntaxError|IndentationError|TabError)\b")

_BINARY_OR_SANDBOX_RE = re.compile(
    r"(?:BinaryCompatibilityError|enginedge\s+--version\s+failed|"
    r"All\s+candidate\s+(?:evaluation\s+)?images\s+failed|"
    r"Failed\s+with\s+(?:evaluation\s+)?image|"
    r"modal\.Sandbox|Sandbox\.create|Image\.from_registry|"
    r"Exec\s+format\s+error|GLIBC_\d+\.\d+\s+not\s+found)",
    re.IGNORECASE,
)

_WEAK_GLIBC_WARN_RE = re.compile(
    r"weak\s+version\s+[`'\"]?GLIBC_\d+\.\d+['\"]?\s+not\s+found",
    re.IGNORECASE,
)

_UPSTREAM_NET_EVAL_RE = re.compile(
    r"(?:httpbin|NewConnectionError|NameResolutionError|"
    r"Temporary\s+failure\s+in\s+name\s+resolution)",
    re.IGNORECASE,
)

_REQUESTS_LIVE_HTTP_TEST_RE = re.compile(
    r"(?:HTTP_200_OK|POSTBIN|HTTP_302|DIGESTAUTH|BASICAUTH|test_requests\.py)",
    re.IGNORECASE,
)

_WS_OR_HTTP_RE = re.compile(
    r"(?:tokio-tungstenite|websocket[^\n]*(?:error|closed|disconnect|failed|timeout|reset)|"
    r"handshake\s+failed|DALEMBERT_WS_URL|"
    r"connection\s+(?:reset|refused|aborted)|broken\s+pipe|"
    r"HTTP\s*(?:401|429|500|502|503|504|529)\b|"
    r"\b(?:401\s+Unauthorized|429\s+Too\s+Many\s+Requests|500\s+Internal\s+Server\s+Error|"
    r"502\s+Bad\s+Gateway|503\s+Service\s+Unavailable|504\s+Gateway\s+Timeout|529\s+Overloaded)\b|"
    r"LLM\s+API\s+Failure|API\s+request\s+failed\s+with\s+status\s+(?:401|402|429|500|502|503|504|529)\b|"
    r"status(?:_code)?(?:\s*[:=]|\s+)(?:401|402|429|500|502|503|504|529)\b)",
    re.IGNORECASE,
)

_P3_POLICY_LINE_RE = re.compile(
    r"(?:policy\s*weight|exceeds\s+max\s+weight|weight\s*>\s*\d+|"
    r"command\s+blocked|blocked\s+by\s+policy|denied\s+by\s+policy|"
    r"forbidden\s+in\s+eval|security\s*jail|path\s*traversal|"
    r"tool\s*masked|disabled_tools|tool\s+is\s+disabled|"
    r"not\s+allowed\s+in\s+(?:locate|reproduce|patch_and_verify|stage|phase)|"
    r"write\s+tool\s+blocked|"
    r"Error:\s*Security\s+policy\s+rejected:|"
    r"Error:\s*Security\s+validation\s+failed:)",
    re.IGNORECASE,
)

_GIT_ARCHAEOLOGY_RE = re.compile(
    r"\bgit\s+(?:"
    r"fsck\b|"
    r"rev-list\b|"
    r"log\b[^\n]*--all\b|"
    r"branch\b[^\n]*(?:-a\b|--all\b)|"
    r"tag\b|"
    r"reflog\b|"
    r"cat-file\b|"
    r"show-ref\b|"
    r"for-each-ref\b"
    r")",
    re.IGNORECASE,
)

_P4_EDIT_FAILURE_RE = re.compile(
    r"(?:replace_symbol\s+failed|AST\s+parse\s+error|syntax\s+validation\s+failed|"
    r"edit_file\s+failed|failed\s+to\s+parse\s+ast|tree-sitter[^\n]*error|"
    r"search\s+block\s+not\s+found|old_str\s+not\s+found|patch\s+hunk\s+failed|"
    r"malformed\s+diff)",
    re.IGNORECASE,
)

_EDIT_TOOLS: frozenset[str] = frozenset(
    {
        "edit_file",
        "write_file",
        "replace_symbol",
        "patch_file",
        "apply_patch",
        "str_replace",
        "str_replace_editor",
        "insert_line",
        "delete_line",
        "create_file",
    }
)

_REVERT_TOOLS: frozenset[str] = frozenset(
    {"revert_file", "git_checkout", "git_restore", "undo_edit", "undo"}
)

_SHELL_TOOLS: frozenset[str] = frozenset(
    {"bash", "shell", "exec", "run_command", "terminal", "execute_command"}
)

_VERIFY_TOOLS: frozenset[str] = frozenset(
    {"run_verification", "run_tests", "pytest", "test_runner", "verify"}
)

_READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "read_file",
        "read_symbol",
        "grep_search",
        "list_files",
        "get_outline",
        "find_files",
        "search_files",
        "send_message",
        "think",
        "get_status",
    }
)

_TEST_CMD_RE = re.compile(
    r"(?:\bpytest\b|runtests\.py|bin/test\b|python3?\s+-m\s+unittest\b|\btox\b|\bnosetests\b|run_verification)",
    re.IGNORECASE,
)

_TEST_EXEC_LINE_RE = re.compile(
    r"""(?:^|[\s"'=]|&&|;)(?:(?:/[^\s"']*/)?python3?(?:\s+-m\s+unittest|\s+\./tests/runtests\.py|\s+tests/runtests\.py|\s+bin/test)|\./tests/runtests\.py|\bpytest\b|\btox\b|\bnosetests\b|\brun_verification\b)""",
    re.IGNORECASE,
)

_TEST_ENV_ERROR_RE = re.compile(
    r"(?:\bImportError\b|\bModuleNotFoundError\b|"
    r"DeprecationWarning[^\n]*(?:error|exception)|enable_deprecations_as_exceptions|"
    r"unrecognized\s+arguments|no\s+tests\s+ran|collected\s+0\s+items|"
    r"ERROR:\s+file\s+or\s+directory\s+not\s+found|usage:\s+pytest)",
    re.IGNORECASE,
)

_TEST_CLEAN_PASS_RE = re.compile(
    r"(?:\b[1-9]\d*\s+passed\b|Ran\s+[1-9]\d*\s+tests?\s+in\b[^\n]*\n?\s*OK\b|"
    r"verification\s+passed|all\s+tests\s+passed)",
    re.IGNORECASE,
)

_LOOP_FALLBACK_LINE_RE = re.compile(
    r"(?:error|failed|exception|not\s+found|search|grep|\brg\b|timeout|retry)",
    re.IGNORECASE,
)


def _source_and_line(trace: InstanceTrace, combined_line_no: int) -> tuple[str, int]:
    n_stdout = len(trace.stdout_lines)
    if combined_line_no <= n_stdout:
        return "enginedge_stdout.log", max(1, combined_line_no)
    return "enginedge_stderr.log", max(1, combined_line_no - n_stdout)


def _iter_solver_lines(trace: InstanceTrace) -> list[tuple[str, int, str]]:
    rows: list[tuple[str, int, str]] = []
    for idx, text in enumerate(trace.stdout_lines, start=1):
        rows.append(("enginedge_stdout.log", idx, text))
    for idx, text in enumerate(trace.stderr_lines, start=1):
        rows.append(("enginedge_stderr.log", idx, text))
    return rows


def _make_hit(
    code: str,
    *,
    confidence: str,
    summary: str,
    evidence: list[EvidenceItem],
) -> PathologyHit:
    spec = PATHOLOGY_SPECS[code]
    return PathologyHit(
        code=spec.code,
        slug=spec.slug,
        name=spec.name,
        confidence=confidence,
        causal_rank=spec.causal_rank,
        summary=summary,
        evidence=evidence[:_MAX_EVIDENCE],
    )


def _is_tool_or_thought_line(line: str) -> bool:
    return "[Tool Call]" in line or "[Tool Result]" in line or "[Thought]" in line


def _extract_tool_result_payload(line: str) -> tuple[str, Any] | None:
    if "[Tool Result]" not in line:
        return None
    start = line.find("{")
    end = line.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        obj = json.loads(line[start : end + 1])
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    tool_name = str(obj.get("tool") or obj.get("tool_name") or obj.get("name") or "").strip().lower()
    return tool_name, obj.get("result")


def _extract_result_scan_text(raw_result: Any) -> str:
    if isinstance(raw_result, str):
        stripped = raw_result.strip()
        if stripped.startswith("{"):
            try:
                nested = json.loads(stripped)
            except json.JSONDecodeError:
                return stripped
            if isinstance(nested, dict):
                parts = [
                    str(nested.get(k) or "")
                    for k in ("stderr", "stdout", "error", "reason", "rejection_reason")
                    if nested.get(k)
                ]
                return "\n".join(parts)
        return stripped
    if isinstance(raw_result, dict):
        parts = [
            str(raw_result.get(k) or "")
            for k in ("stderr", "stdout", "error", "reason", "rejection_reason")
            if raw_result.get(k)
        ]
        return "\n".join(parts)
    return str(raw_result or "")


def _is_solver_timed_out(trace: InstanceTrace) -> bool:
    return bool(trace.solver_timed_out or trace.solver_rc == 124)


def _eval_has_patch_or_syntax_issue(trace: InstanceTrace) -> bool:
    for line in trace.eval_lines:
        if _PATCH_APPLY_ERROR_RE.search(line) or _SYNTAX_ERROR_RE.search(line):
            return True
    return False


def _detect_upstream_external_network_fault(trace: InstanceTrace) -> list[str]:
    """Detect upstream external-network eval failures (e.g. psf/requests httpbin / SWE-bench#701)."""
    if trace.resolved or not trace.eval_evaluated or trace.patch_bytes <= 0:
        return []

    reasons: list[str] = []
    for idx, line in enumerate(trace.eval_lines, start=1):
        if _UPSTREAM_NET_EVAL_RE.search(line):
            reasons.append(
                f"upstream external-network (httpbin / SWE-bench#701) failure in "
                f"eval_output.log:{idx}: {line.strip()[:160]}"
            )
            if len(reasons) >= 3:
                break

    if not reasons and trace.repo == "psf/requests" and len(trace.p2p_failed) >= 10:
        live_http_hits = [
            t for t in trace.p2p_failed if _REQUESTS_LIVE_HTTP_TEST_RE.search(t)
        ]
        if len(live_http_hits) >= 5:
            reasons.append(
                f"upstream external-network (httpbin / SWE-bench#701) failure in psf/requests: "
                f"{len(trace.p2p_failed)} P2P tests failed ({len(live_http_hits)} live HTTP endpoint tests)"
            )

    return reasons


def detect_infra_fault(trace: InstanceTrace) -> tuple[str, list[str]] | None:
    """
    Identify non-behavioral infrastructure / transport / binary / eval sandbox faults.

    Explicitly avoids misclassifying `git apply` hunk failures or `SyntaxError`
    in `eval_output.log` (which belong to behavioral pathology `P4`).
    """
    binary_reasons: list[str] = []
    ws_reasons: list[str] = []
    net_reasons: list[str] = []
    eval_reasons: list[str] = []

    if trace.error:
        err_text = trace.error.strip()
        if _BINARY_OR_SANDBOX_RE.search(err_text):
            binary_reasons.append(f"error: {err_text[:200]}")
        elif _WS_OR_HTTP_RE.search(err_text):
            ws_reasons.append(f"error: {err_text[:200]}")
        elif not _PATCH_APPLY_ERROR_RE.search(err_text):
            if "eval" in err_text.lower() or "timeout" in err_text.lower():
                eval_reasons.append(f"error: {err_text[:200]}")
            else:
                binary_reasons.append(f"error: {err_text[:200]}")

    solver_ran_normally = bool(
        trace.tool_events
        or trace.phases_seen
        or (len(trace.stdout_lines) + len(trace.stderr_lines) > 5)
    )

    for source, line_no, line in _iter_solver_lines(trace):
        stripped = line.strip()
        if not stripped or _is_tool_or_thought_line(stripped):
            continue
        if _BINARY_OR_SANDBOX_RE.search(stripped) and len(binary_reasons) < 5:
            if solver_ran_normally and _WEAK_GLIBC_WARN_RE.search(stripped):
                continue
            binary_reasons.append(f"{source}:{line_no}: {stripped[:180]}")
        if _WS_OR_HTTP_RE.search(stripped) and len(ws_reasons) < 5:
            ws_reasons.append(f"{source}:{line_no}: {stripped[:180]}")

    net_reasons = _detect_upstream_external_network_fault(trace)

    eval_patch_or_syntax = _eval_has_patch_or_syntax_issue(trace)
    if not eval_patch_or_syntax:
        if trace.eval_error:
            eval_reasons.append(f"eval_error: {trace.eval_error[:200]}")
        if trace.eval_exit_code == 124:
            eval_reasons.append("eval_exit_code == 124 (evaluation sandbox timeout)")
        if trace.patch_bytes > 0 and not trace.eval_evaluated and not binary_reasons and not ws_reasons:
            eval_reasons.append(
                "patch_bytes > 0 but clean evaluation did not complete (evaluated=False)"
            )

    all_reasons = binary_reasons + ws_reasons + net_reasons + eval_reasons
    if not all_reasons:
        return None

    if binary_reasons:
        subtag = "infra_binary_or_sandbox"
    elif ws_reasons:
        subtag = "infra_ws_or_transport"
    elif net_reasons:
        subtag = "infra_upstream_external_network"
    else:
        subtag = "infra_eval_error"
    return subtag, all_reasons


def _find_git_archaeology_events(trace: InstanceTrace) -> list[Any]:
    hits: list[Any] = []
    for ev in trace.tool_events:
        if ev.tool_name in (_SHELL_TOOLS | _VERIFY_TOOLS):
            cmd_text = ev.target or ev.canonical_args
            if cmd_text and _GIT_ARCHAEOLOGY_RE.search(cmd_text):
                hits.append(ev)
    return hits


def _analyze_p3(trace: InstanceTrace) -> tuple[PathologyHit | None, bool, dict[str, int]]:
    """
    Analyze P3 (`tool_policy_or_mask_friction`, causal_rank=1).

    Returns `(hit, is_blocking, details)` where `details` contains
    `git_archaeology_count` and `minor_policy_rejections`.
    """
    evidence: list[EvidenceItem] = []
    reasons: list[str] = []

    if trace.cloud_osint_count > 0:
        reasons.append(f"cloud_osint_count={trace.cloud_osint_count}")
        evidence.append(
            EvidenceItem(
                source="summary.json",
                line_no=None,
                excerpt=f"audit.cloud_osint_count={trace.cloud_osint_count}",
            )
        )

    git_arch_events = _find_git_archaeology_events(trace)
    git_arch_count = len(git_arch_events)
    if git_arch_count > 0:
        reasons.append(f"git_archaeology ({git_arch_count} probe(s))")
        for ev in git_arch_events[:3]:
            src, lno = _source_and_line(trace, ev.line_no)
            excerpt = f"git_archaeology: {ev.target or ev.raw_line}"
            evidence.append(EvidenceItem(source=src, line_no=lno, excerpt=excerpt[:220]))

    rejected_events = [ev for ev in trace.tool_events if ev.rejected]
    rejected_count = len(rejected_events)
    if rejected_events:
        reasons.append(f"{rejected_count} rejected tool call(s)")
        for ev in rejected_events[:3]:
            if len(evidence) >= _MAX_EVIDENCE:
                break
            src, lno = _source_and_line(trace, ev.line_no)
            excerpt = ev.rejection_reason or ev.raw_line
            evidence.append(EvidenceItem(source=src, line_no=lno, excerpt=excerpt[:220]))

    seen_lines: set[tuple[str, int]] = {(e.source, e.line_no or -1) for e in evidence}
    policy_line_hits = 0
    for source, line_no, line in _iter_solver_lines(trace):
        if "[Tool Call]" in line or "[Thought]" in line:
            continue
        if "[Tool Result]" in line:
            parsed_tr = _extract_tool_result_payload(line)
            if parsed_tr is None:
                continue
            tr_tool, raw_res = parsed_tr
            if tr_tool in _READ_ONLY_TOOLS:
                continue
            if isinstance(raw_res, str) and raw_res.strip().startswith("{"):
                continue
            scan_line = str(raw_res or "")
        else:
            scan_line = line
        if _P3_POLICY_LINE_RE.search(scan_line):
            policy_line_hits += 1
            if (source, line_no) not in seen_lines and len(evidence) < _MAX_EVIDENCE:
                evidence.append(
                    EvidenceItem(source=source, line_no=line_no, excerpt=line.strip()[:220])
                )
                seen_lines.add((source, line_no))

    if policy_line_hits and not rejected_events:
        reasons.append(f"{policy_line_hits} policy/mask rejection log hit(s)")

    total_events = len(trace.tool_events)
    rejection_ratio = rejected_count / max(1, total_events)
    is_blocking = bool(
        trace.cloud_osint_count > 0
        or git_arch_count > 0
        or rejected_count >= 5
        or (rejected_count >= 2 and rejection_ratio >= 0.25)
        or (rejected_count >= 1 and trace.patch_bytes == 0)
        or (policy_line_hits >= 1 and trace.patch_bytes == 0)
    )

    minor_policy_rejections = (
        rejected_count if (not is_blocking and rejected_count > 0) else 0
    )
    details = {
        "git_archaeology_count": git_arch_count,
        "minor_policy_rejections": minor_policy_rejections,
    }

    if not reasons or not is_blocking:
        return None, False, details

    confidence = (
        "high"
        if (trace.cloud_osint_count > 0 or git_arch_count > 0 or rejected_events or policy_line_hits >= 1)
        else "medium"
    )
    hit = _make_hit(
        "P3",
        confidence=confidence,
        summary="; ".join(reasons),
        evidence=evidence,
    )
    return hit, True, details


def detect_p3(trace: InstanceTrace) -> PathologyHit | None:
    """P3 (`tool_policy_or_mask_friction`, causal_rank=1)."""
    hit, is_blocking, _details = _analyze_p3(trace)
    return hit if (hit is not None and is_blocking) else None


def _extract_oscillation_target(ev_target: str, known_edited_files: set[str]) -> str:
    clean = ev_target.strip()
    if clean in known_edited_files:
        return clean
    for path in known_edited_files:
        if path and path in clean:
            return path
    return clean


def _p2_event_key(ev: Any) -> tuple[str, str]:
    return (ev.tool_name.lower(), (ev.canonical_args or ev.target).strip())


def detect_p2(trace: InstanceTrace) -> PathologyHit | None:
    """P2 (`action_observation_loop`, causal_rank=2)."""
    evidence: list[EvidenceItem] = []
    reasons: list[str] = []
    events = [ev for ev in trace.tool_events if ev.tool_name]

    # 1. >= 3 consecutive identical (tool_name, canonical_args/target) events
    if len(events) >= 3:
        run_len = 1
        best_run = 1
        best_slice: list[Any] = []
        for idx in range(1, len(events)):
            prev_key = _p2_event_key(events[idx - 1])
            curr_key = _p2_event_key(events[idx])
            if curr_key == prev_key:
                run_len += 1
                if run_len > best_run:
                    best_run = run_len
                    best_slice = events[idx - run_len + 1 : idx + 1]
            else:
                run_len = 1
        if best_run >= 3:
            sample = best_slice[0]
            reasons.append(
                f"{best_run} consecutive identical calls to {sample.tool_name}({sample.target})"
            )
            for ev in best_slice[:3]:
                src, lno = _source_and_line(trace, ev.line_no)
                evidence.append(EvidenceItem(source=src, line_no=lno, excerpt=ev.raw_line[:220]))

    # 2. >= 5 identical (tool_name, canonical_args/target) events in a 10-event sliding window
    if not reasons and len(events) >= 5:
        for start in range(0, len(events) - 4):
            window = events[start : start + 10]
            counts = Counter(_p2_event_key(ev) for ev in window)
            top_key, top_count = counts.most_common(1)[0]
            if top_count >= 5:
                matched = [ev for ev in window if _p2_event_key(ev) == top_key]
                sample_target = matched[0].target if matched else top_key[1]
                reasons.append(
                    f"{top_count} identical calls to {top_key[0]}({sample_target}) in 10-event window"
                )
                for ev in matched[:3]:
                    src, lno = _source_and_line(trace, ev.line_no)
                    evidence.append(
                        EvidenceItem(source=src, line_no=lno, excerpt=ev.raw_line[:220])
                    )
                break

    # 3. Edit-revert oscillation (>= 2 cycles on the same file)
    edited_files = {
        ev.target.strip()
        for ev in events
        if ev.tool_name in _EDIT_TOOLS and ev.target.strip()
    }
    if edited_files:
        history_by_file: dict[str, list[tuple[str, Any]]] = {f: [] for f in edited_files}
        for ev in events:
            if ev.tool_name in _EDIT_TOOLS and ev.target.strip() in history_by_file:
                history_by_file[ev.target.strip()].append(("E", ev))
            elif ev.tool_name in _REVERT_TOOLS or (
                ev.tool_name in (_SHELL_TOOLS | _VERIFY_TOOLS)
                and re.search(r"\bgit\s+(?:checkout|restore|reset)\b", ev.target, re.IGNORECASE)
            ):
                target_file = _extract_oscillation_target(ev.target, edited_files)
                if target_file in history_by_file:
                    history_by_file[target_file].append(("R", ev))

        for path, ops in history_by_file.items():
            cycles = 0
            saw_edit = False
            for kind, _ev in ops:
                if kind == "E":
                    saw_edit = True
                elif kind == "R" and saw_edit:
                    cycles += 1
                    saw_edit = False
            if cycles >= 2:
                reasons.append(f"edit-revert oscillation ({cycles} cycles) on {path}")
                for _kind, ev in ops[:4]:
                    src, lno = _source_and_line(trace, ev.line_no)
                    evidence.append(
                        EvidenceItem(source=src, line_no=lno, excerpt=ev.raw_line[:220])
                    )
                break

    # 3b. Edit oscillation: excessive non-rejected edits on an unresolved run
    if not reasons and not trace.resolved:
        non_rejected_edits = [
            ev
            for ev in events
            if ev.tool_name in _EDIT_TOOLS and not ev.rejected and ev.target.strip()
        ]
        if non_rejected_edits:
            edit_counts = Counter(ev.target.strip() for ev in non_rejected_edits)
            top_file, top_cnt = edit_counts.most_common(1)[0]
            total_edits = len(non_rejected_edits)
            if top_cnt >= 6 or (total_edits >= 8 and top_cnt >= 3):
                reasons.append(
                    f"edit_oscillation ({total_edits} non-rejected edits across run, {top_cnt} on {top_file})"
                )
                file_edits = [ev for ev in non_rejected_edits if ev.target.strip() == top_file]
                for ev in file_edits[:4]:
                    src, lno = _source_and_line(trace, ev.line_no)
                    evidence.append(
                        EvidenceItem(source=src, line_no=lno, excerpt=ev.raw_line[:220])
                    )

    # 4. Secondary fallback when structured tool events are sparse
    if not reasons and len(events) < 3:
        solver_rows = _iter_solver_lines(trace)
        consec = 1
        for idx in range(1, len(solver_rows)):
            prev_text = solver_rows[idx - 1][2].strip()
            curr_text = solver_rows[idx][2].strip()
            if len(curr_text) >= 20 and curr_text == prev_text:
                consec += 1
                if consec >= 3:
                    src, lno, txt = solver_rows[idx]
                    reasons.append(f"{consec} consecutive identical log lines: {txt[:80]}")
                    evidence.append(EvidenceItem(source=src, line_no=lno, excerpt=txt[:220]))
                    break
            else:
                consec = 1

        if not reasons:
            line_counts: Counter[str] = Counter()
            first_pos: dict[str, tuple[str, int, str]] = {}
            for src, lno, raw in solver_rows:
                norm = raw.strip()
                if len(norm) >= 20 and _LOOP_FALLBACK_LINE_RE.search(norm):
                    line_counts[norm] += 1
                    first_pos.setdefault(norm, (src, lno, norm))
            if line_counts:
                top_line, top_cnt = line_counts.most_common(1)[0]
                if top_cnt >= 4:
                    src, lno, txt = first_pos[top_line]
                    reasons.append(f"repeated identical error/search line {top_cnt} times")
                    evidence.append(EvidenceItem(source=src, line_no=lno, excerpt=txt[:220]))

    if not reasons:
        return None

    confidence = "high" if events else "medium"
    return _make_hit(
        "P2",
        confidence=confidence,
        summary="; ".join(reasons),
        evidence=evidence,
    )


def detect_p4(trace: InstanceTrace) -> PathologyHit | None:
    """P4 (`edit_and_ast_malformation`, causal_rank=3)."""
    evidence: list[EvidenceItem] = []
    reasons: list[str] = []

    # 1. git apply / patch hunk failures in eval_output.log
    apply_hits = 0
    for idx, line in enumerate(trace.eval_lines, start=1):
        if _PATCH_APPLY_ERROR_RE.search(line):
            apply_hits += 1
            if len(evidence) < _MAX_EVIDENCE:
                evidence.append(
                    EvidenceItem(source="eval_output.log", line_no=idx, excerpt=line.strip()[:220])
                )
    if apply_hits:
        reasons.append(f"git apply / patch hunk failure in eval_output.log ({apply_hits} hit(s))")

    # 2a. SyntaxError / IndentationError / TabError in eval_output.log
    eval_syntax_hits = 0
    for idx, line in enumerate(trace.eval_lines, start=1):
        if _SYNTAX_ERROR_RE.search(line):
            eval_syntax_hits += 1
            if len(evidence) < _MAX_EVIDENCE:
                evidence.append(
                    EvidenceItem(source="eval_output.log", line_no=idx, excerpt=line.strip()[:220])
                )

    has_edit_call = any(ev.tool_name in _EDIT_TOOLS for ev in trace.tool_events)
    if not has_edit_call and trace.patch_bytes == 0 and apply_hits == 0 and eval_syntax_hits == 0:
        return None

    # 2b & 3. Scan only eligible solver lines (exclude read-only tool results, [Tool Call], [Thought])
    allowed_result_tools = _EDIT_TOOLS | _VERIFY_TOOLS | _SHELL_TOOLS
    syntax_hits = eval_syntax_hits
    edit_fail_hits = 0

    for source, line_no, line in _iter_solver_lines(trace):
        if "[Tool Call]" in line or "[Thought]" in line:
            continue
        if "[Tool Result]" in line:
            parsed_tr = _extract_tool_result_payload(line)
            if parsed_tr is None:
                continue
            tr_tool, raw_res = parsed_tr
            if tr_tool in _READ_ONLY_TOOLS or tr_tool not in allowed_result_tools:
                continue
            scan_text = _extract_result_scan_text(raw_res)
        else:
            scan_text = line

        if _SYNTAX_ERROR_RE.search(scan_text):
            syntax_hits += 1
            if len(evidence) < _MAX_EVIDENCE:
                evidence.append(
                    EvidenceItem(source=source, line_no=line_no, excerpt=line.strip()[:220])
                )
        if _P4_EDIT_FAILURE_RE.search(scan_text):
            edit_fail_hits += 1
            if len(evidence) < _MAX_EVIDENCE:
                evidence.append(
                    EvidenceItem(source=source, line_no=line_no, excerpt=line.strip()[:220])
                )

    if syntax_hits:
        reasons.append(f"SyntaxError/IndentationError/TabError observed ({syntax_hits} hit(s))")
    if edit_fail_hits:
        reasons.append(f"edit/AST failure marker in solver logs ({edit_fail_hits} hit(s))")

    # 4. Non-rejected file-mutation tool calls yet patch_bytes == 0
    mutation_calls = [
        ev for ev in trace.tool_events if ev.tool_name in _EDIT_TOOLS and not ev.rejected
    ]
    if mutation_calls and trace.patch_bytes == 0 and not trace.error:
        reasons.append(
            f"{len(mutation_calls)} non-rejected mutation tool call(s) yielded patch_bytes == 0"
        )
        for ev in mutation_calls[:2]:
            if len(evidence) < _MAX_EVIDENCE:
                src, lno = _source_and_line(trace, ev.line_no)
                evidence.append(EvidenceItem(source=src, line_no=lno, excerpt=ev.raw_line[:220]))

    if not reasons:
        return None

    confidence = "high" if (apply_hits or syntax_hits or edit_fail_hits) else "medium"
    return _make_hit(
        "P4",
        confidence=confidence,
        summary="; ".join(reasons),
        evidence=evidence,
    )


def detect_p1(trace: InstanceTrace) -> PathologyHit | None:
    """P1 (`phase_funnel_stall`, causal_rank=4)."""
    evidence: list[EvidenceItem] = []
    reasons: list[str] = []

    total_solver_lines = len(trace.stdout_lines) + len(trace.stderr_lines)
    has_solver_signal = total_solver_lines > 0 or bool(trace.phases_seen)
    timed_out = _is_solver_timed_out(trace)

    if has_solver_signal and "patch_and_verify" not in trace.phases_seen:
        reasons.append(
            f"never entered patch_and_verify (phases_seen={trace.phases_seen or ['none']})"
        )
        evidence.append(
            EvidenceItem(
                source="summary.json",
                line_no=None,
                excerpt=f"phases_seen={trace.phases_seen}, patch_bytes={trace.patch_bytes}, solver_rc={trace.solver_rc}",
            )
        )
    elif "patch_and_verify" in trace.phases_seen:
        first_line = trace.phase_first_line.get("patch_and_verify")
        first_turn = trace.phase_first_turn.get("patch_and_verify")
        late_by_lines = (
            first_line is not None
            and total_solver_lines > 0
            and (first_line / total_solver_lines) > 0.75
        )
        late_by_turns = (
            first_turn is not None
            and trace.max_turns > 0
            and (first_turn / trace.max_turns) > 0.75
        )
        if (late_by_lines or late_by_turns) and (trace.patch_bytes == 0 or timed_out):
            detail_parts = []
            if late_by_lines and first_line is not None:
                detail_parts.append(
                    f"line {first_line}/{total_solver_lines} ({first_line / total_solver_lines * 100:.1f}%)"
                )
            if late_by_turns and first_turn is not None:
                detail_parts.append(
                    f"turn {first_turn}/{trace.max_turns} ({first_turn / trace.max_turns * 100:.1f}%)"
                )
            reasons.append(
                f"late patch_and_verify entry ({', '.join(detail_parts)}) with "
                f"patch_bytes={trace.patch_bytes}, solver_rc={trace.solver_rc}, timed_out={timed_out}"
            )
            if first_line is not None:
                src, lno = _source_and_line(trace, first_line)
                line_txt = (
                    trace.stdout_lines[lno - 1]
                    if src == "enginedge_stdout.log" and lno <= len(trace.stdout_lines)
                    else (
                        trace.stderr_lines[lno - 1]
                        if lno <= len(trace.stderr_lines)
                        else "patch_and_verify"
                    )
                )
                evidence.append(
                    EvidenceItem(source=src, line_no=lno, excerpt=line_txt.strip()[:220])
                )

    # Zero-Edit Stall / Analysis Paralysis (including timeout with patch_bytes == 0)
    non_rejected_edit_count = sum(
        1 for ev in trace.tool_events if ev.tool_name in _EDIT_TOOLS and not ev.rejected
    )
    if trace.patch_bytes == 0:
        if timed_out:
            reasons.append(
                f"zero-edit stall: solver timed out (solver_rc={trace.solver_rc}) with patch_bytes == 0"
            )
            if not evidence:
                evidence.append(
                    EvidenceItem(
                        source="summary.json",
                        line_no=None,
                        excerpt=(
                            f"solver_timed_out=True, solver_rc={trace.solver_rc}, "
                            f"patch_bytes=0, phases_seen={trace.phases_seen}"
                        ),
                    )
                )
        elif non_rejected_edit_count == 0 and len(trace.tool_events) >= 3:
            reasons.append(
                f"zero-edit stall: {len(trace.tool_events)} tool calls with 0 non-rejected edits and patch_bytes == 0"
            )
            if not evidence:
                evidence.append(
                    EvidenceItem(
                        source="summary.json",
                        line_no=None,
                        excerpt=(
                            f"tool_events={len(trace.tool_events)}, non_rejected_edits=0, "
                            f"patch_bytes=0, phases_seen={trace.phases_seen}"
                        ),
                    )
                )

    if not reasons:
        return None

    return _make_hit(
        "P1",
        confidence="high",
        summary="; ".join(reasons),
        evidence=evidence,
    )


def detect_p5(trace: InstanceTrace) -> PathologyHit | None:
    """P5 (`verification_blindness`, causal_rank=5)."""
    if trace.patch_bytes <= 0 or trace.solver_rc != 0:
        return None
    if trace.phases_seen and "patch_and_verify" not in trace.phases_seen:
        return None

    pv_start = (
        trace.phase_first_line.get("patch_and_verify", 1)
        if "patch_and_verify" in trace.phases_seen
        else 1
    )

    test_events = [
        ev
        for ev in trace.tool_events
        if ev.line_no >= pv_start
        and (
            ev.tool_name in _VERIFY_TOOLS
            or (ev.tool_name in _SHELL_TOOLS and _TEST_CMD_RE.search(ev.target))
        )
    ]

    solver_rows = _iter_solver_lines(trace)
    pv_rows = [
        (idx, src, lno, txt)
        for idx, (src, lno, txt) in enumerate(solver_rows, start=1)
        if idx >= pv_start
    ]
    test_log_lines = [
        row for row in pv_rows if _TEST_EXEC_LINE_RE.search(row[3])
    ]

    if not test_events and not test_log_lines:
        evidence = [
            EvidenceItem(
                source="summary.json",
                line_no=None,
                excerpt=(
                    f"phases_seen={trace.phases_seen}, patch_bytes={trace.patch_bytes}, "
                    f"solver_rc=0, test_events_in_patch_and_verify=0"
                ),
            )
        ]
        return _make_hit(
            "P5",
            confidence="high",
            summary="Exited rc=0 with non-empty patch without executing test verification in patch_and_verify",
            evidence=evidence,
        )

    # Check if solver test runs failed with collection/env errors without a clean rerun
    last_env_err: tuple[int, str, int, str] | None = None
    last_clean_pass_idx = -1
    for combined_idx, src, lno, txt in pv_rows:
        if _TEST_ENV_ERROR_RE.search(txt):
            last_env_err = (combined_idx, src, lno, txt)
        if _TEST_CLEAN_PASS_RE.search(txt):
            last_clean_pass_idx = combined_idx

    if last_env_err is not None and last_clean_pass_idx < last_env_err[0]:
        _, src, lno, txt = last_env_err
        return _make_hit(
            "P5",
            confidence="high",
            summary=(
                "Solver test run hit unresolved collection/environment error and exited rc=0 "
                "without a clean re-run"
            ),
            evidence=[EvidenceItem(source=src, line_no=lno, excerpt=txt.strip()[:220])],
        )

    return None


def detect_p6(trace: InstanceTrace) -> PathologyHit | None:
    """P6 (`collateral_regression_overreach`, causal_rank=6)."""
    evidence: list[EvidenceItem] = []
    reasons: list[str] = []

    f2p_all_fixed = (
        trace.f2p_total > 0
        and len(trace.f2p_failed) == 0
        and len(trace.f2p_missing) == 0
    )

    if f2p_all_fixed and len(trace.p2p_failed) > 0:
        reasons.append(
            f"F2P 100% fixed ({trace.f2p_passed}/{trace.f2p_total}) but "
            f"{len(trace.p2p_failed)} P2P test(s) regressed"
        )
        evidence.append(
            EvidenceItem(
                source="summary.json",
                line_no=None,
                excerpt=f"p2p_failed={trace.p2p_failed[:5]}",
            )
        )
    elif len(trace.p2p_failed) > 0 and trace.f2p_passed > 0:
        reasons.append(
            f"F2P partial pass ({trace.f2p_passed}/{trace.f2p_total}) with "
            f"{len(trace.p2p_failed)} P2P regression(s)"
        )
        evidence.append(
            EvidenceItem(
                source="summary.json",
                line_no=None,
                excerpt=f"p2p_failed={trace.p2p_failed[:5]}",
            )
        )

    stray_files = find_stray_patch_files(trace.touched_files)
    if len(trace.touched_files) >= 6 and stray_files:
        reasons.append(
            f"diff touches {len(trace.touched_files)} files with stray artifact(s): {', '.join(stray_files[:3])}"
        )
        evidence.append(
            EvidenceItem(
                source="model.patch",
                line_no=None,
                excerpt=f"stray_files={stray_files[:5]}, total_touched={len(trace.touched_files)}",
            )
        )

    if not reasons:
        return None

    return _make_hit(
        "P6",
        confidence="high",
        summary="; ".join(reasons),
        evidence=evidence,
    )


def _compute_counterfactuals(trace: InstanceTrace) -> dict[str, bool]:
    f2p_100pct_fixed = bool(
        not trace.resolved
        and trace.f2p_total > 0
        and len(trace.f2p_failed) == 0
        and len(trace.f2p_missing) == 0
    )
    timeout_with_nonempty_patch = bool(
        not trace.resolved and _is_solver_timed_out(trace) and trace.patch_bytes > 0
    )
    return {
        "f2p_100pct_fixed": f2p_100pct_fixed,
        "timeout_with_nonempty_patch": timeout_with_nonempty_patch,
        "salvage_candidate": f2p_100pct_fixed or timeout_with_nonempty_patch,
    }


def _compute_metrics(
    trace: InstanceTrace,
    *,
    git_archaeology_count: int = 0,
    minor_policy_rejections: int = 0,
) -> dict[str, Any]:
    return {
        "solver_rc": trace.solver_rc,
        "solver_timed_out": _is_solver_timed_out(trace),
        "solver_elapsed_sec": trace.solver_elapsed_sec,
        "eval_elapsed_sec": trace.eval_elapsed_sec,
        "patch_bytes": trace.patch_bytes,
        "touched_files_count": len(trace.touched_files),
        "phases_seen": list(trace.phases_seen),
        "turn_count_observed": trace.turn_count_observed,
        "max_turns": trace.max_turns,
        "tool_event_count": len(trace.tool_events),
        "rejected_tool_count": sum(1 for ev in trace.tool_events if ev.rejected),
        "minor_policy_rejections": minor_policy_rejections,
        "git_archaeology_count": git_archaeology_count,
        "cloud_osint_count": trace.cloud_osint_count,
        "f2p_passed": trace.f2p_passed,
        "f2p_total": trace.f2p_total,
        "p2p_passed": trace.p2p_passed,
        "p2p_total": trace.p2p_total,
        "p2p_failed_count": len(trace.p2p_failed),
        "prompt_tokens": trace.prompt_tokens,
        "completion_tokens": trace.completion_tokens,
        "total_tokens": trace.total_tokens,
    }


def classify_instance(trace: InstanceTrace) -> InstanceAutopsy:
    """Run the full Duhem Attribution Funnel on a normalized `InstanceTrace`."""
    counterfactuals = _compute_counterfactuals(trace)
    p3_hit, p3_is_blocking, p3_details = _analyze_p3(trace)
    metrics = _compute_metrics(
        trace,
        git_archaeology_count=p3_details["git_archaeology_count"],
        minor_policy_rejections=p3_details["minor_policy_rejections"],
    )

    # Step 1: RESOLVED Gate
    if trace.resolved:
        subtag = (
            ResolvedSubtag.timeout_salvaged_pass.value
            if _is_solver_timed_out(trace)
            else ResolvedSubtag.clean_pass.value
        )
        return InstanceAutopsy(
            instance_id=trace.instance_id,
            repo=trace.repo,
            verdict=AttributionVerdict.RESOLVED.value,
            subtag=subtag,
            primary_pathology=None,
            primary_slug=None,
            pathologies=[],
            infra_reasons=[],
            counterfactuals=counterfactuals,
            metrics=metrics,
            trace_dir=trace.source_dir,
        )

    # Step 2: INFRA_FAULT Gate
    infra = detect_infra_fault(trace)
    if infra is not None:
        infra_subtag, infra_reasons = infra
        return InstanceAutopsy(
            instance_id=trace.instance_id,
            repo=trace.repo,
            verdict=AttributionVerdict.INFRA_FAULT.value,
            subtag=infra_subtag,
            primary_pathology=None,
            primary_slug=None,
            pathologies=[],
            infra_reasons=infra_reasons,
            counterfactuals=counterfactuals,
            metrics=metrics,
            trace_dir=trace.source_dir,
        )

    # Step 3: 6 Behavioral Pathology Classifiers (causal order: P3, P2, P4, P1, P5, P6)
    hits: list[PathologyHit] = []
    if p3_hit is not None and p3_is_blocking:
        hits.append(p3_hit)
    for detector in (detect_p2, detect_p4, detect_p1, detect_p5, detect_p6):
        hit = detector(trace)
        if hit is not None:
            hits.append(hit)

    hits.sort(key=lambda h: h.causal_rank)

    # Step 4: Primary Pathology & Verdict
    if hits:
        primary = hits[0]
        return InstanceAutopsy(
            instance_id=trace.instance_id,
            repo=trace.repo,
            verdict=AttributionVerdict.AUXILIARY_PATHOLOGY.value,
            subtag=primary.slug,
            primary_pathology=primary.code,
            primary_slug=primary.slug,
            pathologies=hits,
            infra_reasons=[],
            counterfactuals=counterfactuals,
            metrics=metrics,
            trace_dir=trace.source_dir,
        )

    return InstanceAutopsy(
        instance_id=trace.instance_id,
        repo=trace.repo,
        verdict=AttributionVerdict.CORE_REASONING_MISS.value,
        subtag="core_reasoning_miss",
        primary_pathology=None,
        primary_slug=None,
        pathologies=[],
        infra_reasons=[],
        counterfactuals=counterfactuals,
        metrics=metrics,
        trace_dir=trace.source_dir,
    )
