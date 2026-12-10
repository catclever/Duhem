"""
Offline trace & artifact parser for Layer 1 Duhem Forensics.

Parses saved instance directories (`summary.json` / `canary_summary.json`,
`model.patch`, `enginedge_stdout.log`, `enginedge_stderr.log`, `eval_output.log`)
into normalized `InstanceTrace` structures using Python 3.9+ stdlib only.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from duhem.forensics.schemas import InstanceTrace, ToolEvent
from duhem.swe_bench import eval_specs

CLOUD_OSINT_TOOLS: tuple[str, ...] = (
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

_PHASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"phase_change[^a-zA-Z0-9_]+:?(locate|reproduce|patch_and_verify)\b"),
    re.compile(r"Phase\s+\d/3\s+\[:(locate|reproduce|patch_and_verify)\]"),
    re.compile(r"\[PHASE\]\s*:?(locate|reproduce|patch_and_verify)\b", re.IGNORECASE),
    re.compile(
        r"""(?:^|[\s,{])["']?phase["']?\s*[:=]\s*["']?:?(locate|reproduce|patch_and_verify)["']?(?:$|[\s,}])""",
        re.IGNORECASE,
    ),
)

_TURN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\[Turn\s+(\d+)(?:/\d+)?\]", re.IGNORECASE),
    re.compile(r"\bturn\s*[:=#]?\s*(\d+)\b", re.IGNORECASE),
    re.compile(r'"turn"\s*:\s*(\d+)', re.IGNORECASE),
)

_TEXT_TOOL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\btool_call\s*[:=]\s*([a-zA-Z0-9_.-]+)(?:\s+(.*))?$", re.IGNORECASE),
    re.compile(r"\btool_call\s+([a-zA-Z0-9_.-]+)\((.*)\)\s*$", re.IGNORECASE),
    re.compile(r"\btool_call\s+([a-zA-Z0-9_.-]+)(?:\s+(.*))?$", re.IGNORECASE),
    re.compile(r"\bexecuting tool\s*[:=]?\s*([a-zA-Z0-9_.-]+)(?:\s+(.*))?$", re.IGNORECASE),
    re.compile(r"\[TOOL\]\s*([a-zA-Z0-9_.-]+)(?:\s+(.*))?$", re.IGNORECASE),
    re.compile(r"(?:^|\s)tool\s*:\s*([a-zA-Z0-9_.-]+)(?:\s+(.*))?$", re.IGNORECASE),
)

_REJECTION_HINT_RE = re.compile(
    r"(?:policy\s*weight|exceeds\s*max\s*weight|weight\s*>\s*\d+|"
    r"command\s*blocked|blocked\s*by\s*policy|denied\s*by\s*policy|"
    r"forbidden\s+in\s+eval|security\s*jail|path\s*traversal|"
    r"tool\s*masked|disabled_tools|tool\s+is\s+disabled|"
    r"not\s+allowed\s+in\s+(?:locate|reproduce|patch_and_verify|stage|phase)|"
    r"permission\s+denied|\brejected\b|\bblocked\b|\bdenied\b)",
    re.IGNORECASE,
)

_STRICT_TOOL_RESULT_REJECTION_RE = re.compile(
    r"(?:Error:\s*Security\s+policy\s+rejected:|"
    r"Error:\s*Security\s+validation\s+failed:|"
    r"Policy\s+engine\b[^\n]*(?:block|reject|den|weight)|"
    r"Write\s+tool\s+masked|"
    r"\bdisabled_tools\b|"
    r"exceeds\s+max\s+weight|"
    r"not\s+allowed\s+in\s+(?:locate|reproduce|patch_and_verify|stage|phase)|"
    r"blocked\s+by\s+policy|"
    r"denied\s+by\s+policy|"
    r"command\s+blocked)",
    re.IGNORECASE,
)

_SOLVER_TIMEOUT_RE = re.compile(
    r"Headless\s+agent\s+timed\s+out\s+after\s+\d+\s+seconds",
    re.IGNORECASE,
)

_ERROR_SOLVER_TIMEOUT_RE = re.compile(
    r"(?:solver[^\n]*timed?\s*out|headless\s+agent\s+timed\s+out)",
    re.IGNORECASE,
)

_STRAY_FILE_RE = re.compile(
    r"(?:^|/)(?:reproduce[^/]*|repro[_-][^/]*|tmp[_-][^/]*|debug[_-][^/]*|scratch[^/]*)\.py$",
    re.IGNORECASE,
)

_DIFF_GIT_RE = re.compile(r"^diff --git a/(\S+) b/(\S+)\s*$")
_PLUS_PATH_RE = re.compile(r"^\+\+\+ (?:b/)?(\S+)\s*$")

_TARGET_ARG_KEYS: tuple[str, ...] = (
    "path",
    "file_path",
    "filepath",
    "file",
    "command",
    "cmd",
    "symbol",
    "symbol_name",
    "query",
    "pattern",
    "target",
    "url",
    "module",
    "test",
)


def _safe_read_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _safe_read_text(path: Path) -> str:
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _safe_read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return payload if isinstance(payload, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def parse_patch_touched_files(patch_text: str) -> list[str]:
    """Extract deduplicated file paths modified/added/deleted by a unified diff."""
    if not patch_text:
        return []
    touched: list[str] = []

    def _add(raw_path: str) -> None:
        cleaned = re.sub(r"^(?:\./|/)+", "", raw_path.strip())
        if not cleaned or cleaned == "dev/null":
            return
        if cleaned not in touched:
            touched.append(cleaned)

    for line in patch_text.splitlines():
        m_git = _DIFF_GIT_RE.match(line)
        if m_git:
            a_path, b_path = m_git.group(1), m_git.group(2)
            if b_path != "dev/null":
                _add(b_path)
            elif a_path != "dev/null":
                _add(a_path)
            continue
        m_plus = _PLUS_PATH_RE.match(line)
        if m_plus:
            _add(m_plus.group(1))
    return touched


def find_stray_patch_files(touched_files: list[str]) -> list[str]:
    """Return touched paths matching stray reproduction/temp/debug Python scripts."""
    return [path for path in touched_files if _STRAY_FILE_RE.search(path)]


def _extract_phase_from_line(line: str) -> str | None:
    clean = eval_specs.strip_ansi(line)
    for pattern in _PHASE_PATTERNS:
        m = pattern.search(clean)
        if m:
            return m.group(1).lower()
    return None


def _extract_turn_from_line(line: str) -> int | None:
    clean = eval_specs.strip_ansi(line)
    if "[Tool Call]" in clean or "[Tool Result]" in clean or "[Thought]" in clean:
        return None
    best: int | None = None
    for pattern in _TURN_PATTERNS:
        for m in pattern.finditer(clean):
            try:
                val = int(m.group(1))
            except ValueError:
                continue
            if best is None or val > best:
                best = val
    return best


def parse_phase_transitions(
    stdout_lines: list[str],
    stderr_lines: list[str],
) -> tuple[list[str], dict[str, int], dict[str, int]]:
    """
    Extract `(phases_seen, phase_first_line, phase_first_turn)` across stdout+stderr.

    Line numbers are 1-indexed over `stdout_lines + stderr_lines`.
    """
    phases_seen: list[str] = []
    phase_first_line: dict[str, int] = {}
    phase_first_turn: dict[str, int] = {}
    latest_turn = 0

    for idx, line in enumerate(stdout_lines + stderr_lines, start=1):
        turn_val = _extract_turn_from_line(line)
        if turn_val is not None and turn_val > latest_turn:
            latest_turn = turn_val
        phase = _extract_phase_from_line(line)
        if phase:
            if not phases_seen or phases_seen[-1] != phase:
                phases_seen.append(phase)
            if phase not in phase_first_line:
                phase_first_line[phase] = idx
            if phase not in phase_first_turn and latest_turn > 0:
                phase_first_turn[phase] = latest_turn

    return phases_seen, phase_first_line, phase_first_turn


def parse_turn_count(stdout_lines: list[str], stderr_lines: list[str]) -> int:
    """Return the maximum turn index observed in solver logs, or 0 if absent."""
    max_turn = 0
    for line in stdout_lines + stderr_lines:
        val = _extract_turn_from_line(line)
        if val is not None and val > max_turn:
            max_turn = val
    return max_turn


def _coerce_non_bool_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            return int(stripped)
    return None


def _extract_token_field(mapping: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        if key in mapping:
            val = _coerce_non_bool_int(mapping[key])
            if val is not None:
                return val
    return None


def parse_token_usage(
    stdout_lines: list[str],
    stderr_lines: list[str],
) -> tuple[int | None, int | None, int | None]:
    """
    Aggregate `(prompt_tokens, completion_tokens, total_tokens)` across `[TOKEN_USAGE]`
    or `"type"/"event": "token_usage"` telemetry lines in solver logs.

    Returns `(None, None, None)` when no valid token telemetry events exist (legacy logs).
    """
    workflow_records: list[tuple[int | None, int | None, int]] = []
    stage_records: dict[str, tuple[int | None, int | None, int]] = {}
    heartbeat_records: dict[str, tuple[int | None, int | None, int]] = {}
    unscoped_records: list[tuple[int | None, int | None, int]] = []

    for raw_line in stdout_lines + stderr_lines:
        clean_line = eval_specs.strip_ansi(raw_line).strip()
        if not clean_line:
            continue
        if "[Tool Call]" in clean_line or "[Tool Result]" in clean_line or "[Thought]" in clean_line:
            continue

        has_marker = "[token_usage]" in clean_line.lower()
        obj = _try_extract_json_obj(clean_line)
        is_json_token_event = False
        if obj is not None:
            evt_type = str(obj.get("type") or obj.get("event") or "").strip().lower()
            is_json_token_event = evt_type == "token_usage"

        if not has_marker and not is_json_token_event:
            continue

        p_val: int | None = None
        c_val: int | None = None
        t_val: int | None = None

        if obj is not None:
            usage_obj = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
            p_val = _extract_token_field(usage_obj, "prompt_tokens", "input_tokens")
            if p_val is None:
                p_val = _extract_token_field(obj, "prompt_tokens", "input_tokens")
            c_val = _extract_token_field(usage_obj, "completion_tokens", "output_tokens")
            if c_val is None:
                c_val = _extract_token_field(obj, "completion_tokens", "output_tokens")
            t_val = _extract_token_field(usage_obj, "total_tokens")
            if t_val is None:
                t_val = _extract_token_field(obj, "total_tokens")

        if p_val is None and c_val is None and t_val is None and has_marker:
            # Key=value fallback for non-JSON [TOKEN_USAGE] lines
            m_p = re.search(r"\b(?:prompt_tokens|input_tokens)\s*[:=]\s*(\d+)", clean_line, re.IGNORECASE)
            m_c = re.search(r"\b(?:completion_tokens|output_tokens)\s*[:=]\s*(\d+)", clean_line, re.IGNORECASE)
            m_t = re.search(r"\btotal_tokens\s*[:=]\s*(\d+)", clean_line, re.IGNORECASE)
            p_val = int(m_p.group(1)) if m_p else None
            c_val = int(m_c.group(1)) if m_c else None
            t_val = int(m_t.group(1)) if m_t else None

        if p_val is None and c_val is None and t_val is None:
            continue

        rec_total = t_val if t_val is not None else ((p_val or 0) + (c_val or 0))
        rec = (p_val, c_val, rec_total)
        scope = str(obj.get("scope") or "").strip().lower() if obj is not None else ""
        stage_name = str(obj.get("stage") or "").strip().lower() if obj is not None else ""
        if scope == "workflow":
            workflow_records.append(rec)
        elif scope == "stage" and stage_name:
            stage_records[stage_name] = rec
        elif scope == "heartbeat" and stage_name:
            heartbeat_records[stage_name] = rec
        else:
            unscoped_records.append(rec)

    selected: list[tuple[int | None, int | None, int]]
    if workflow_records:
        selected = [workflow_records[-1]]
    elif stage_records or heartbeat_records:
        selected = []
        for s_name in dict.fromkeys(list(stage_records.keys()) + list(heartbeat_records.keys())):
            if s_name in stage_records:
                selected.append(stage_records[s_name])
            else:
                selected.append(heartbeat_records[s_name])
        selected.extend(unscoped_records)
    else:
        selected = unscoped_records

    if not selected:
        return None, None, None
    saw_prompt = any(r[0] is not None for r in selected)
    saw_completion = any(r[1] is not None for r in selected)
    prompt_sum = sum(r[0] for r in selected if r[0] is not None)
    completion_sum = sum(r[1] for r in selected if r[1] is not None)
    total_sum = sum(r[2] for r in selected)
    return (
        prompt_sum if saw_prompt else None,
        completion_sum if saw_completion else None,
        total_sum,
    )


def _try_extract_json_obj(line: str) -> dict[str, Any] | None:
    start = line.find("{")
    end = line.rfind("}")
    if start == -1 or end <= start:
        return None
    candidate = line[start : end + 1]
    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _parse_json_dict_maybe(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                return None
    return None


def _extract_parsed_args(obj: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    for nested_key in ("arguments", "args", "input", "params", "payload"):
        if nested_key not in obj:
            continue
        raw_val = obj.get(nested_key)
        parsed = _parse_json_dict_maybe(raw_val)
        if parsed is not None:
            return parsed, json.dumps(parsed, sort_keys=True, ensure_ascii=False)[:500]
        if isinstance(raw_val, str) and raw_val.strip():
            return None, raw_val.strip()[:500]

    direct_args = {
        k: v
        for k, v in obj.items()
        if k in _TARGET_ARG_KEYS and v is not None and str(v).strip()
    }
    if direct_args:
        return direct_args, json.dumps(direct_args, sort_keys=True, ensure_ascii=False)[:500]
    return None, ""


def _summarize_target_from_mapping(mapping: dict[str, Any]) -> str:
    for key in _TARGET_ARG_KEYS:
        val = mapping.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()[:200]
    for nested_key in ("args", "arguments", "input", "params", "payload"):
        nested = _parse_json_dict_maybe(mapping.get(nested_key))
        if nested is not None:
            nested_target = _summarize_target_from_mapping(nested)
            if nested_target:
                return nested_target
    return ""


def _is_tool_result_rejection(obj: dict[str, Any]) -> tuple[bool, str]:
    """Return `(is_rejected, reason)` for a structured `[Tool Result]` / `tool_result` JSON object."""
    if (
        obj.get("rejected")
        or obj.get("blocked")
        or obj.get("denied")
        or str(obj.get("status") or "").lower() in ("rejected", "blocked", "denied")
    ):
        reason = str(
            obj.get("rejection_reason")
            or obj.get("reason")
            or obj.get("error")
            or obj.get("result")
            or ""
        )
        return True, reason[:200]

    explicit_reason = str(
        obj.get("rejection_reason") or obj.get("reason") or obj.get("error") or ""
    )
    if explicit_reason and _REJECTION_HINT_RE.search(explicit_reason):
        return True, explicit_reason[:200]

    raw_result = obj.get("result")
    if isinstance(raw_result, str) and raw_result.strip():
        stripped = raw_result.strip()
        nested = _parse_json_dict_maybe(stripped)
        if nested is not None:
            if (
                nested.get("rejected")
                or nested.get("blocked")
                or nested.get("denied")
                or str(nested.get("status") or "").lower() in ("rejected", "blocked", "denied")
            ):
                nested_reason = str(
                    nested.get("rejection_reason")
                    or nested.get("reason")
                    or nested.get("error")
                    or stripped
                )
                return True, nested_reason[:200]
            nested_err = str(nested.get("error") or "")
            if nested_err and _STRICT_TOOL_RESULT_REJECTION_RE.search(nested_err):
                return True, nested_err[:200]
            return False, ""
        if _STRICT_TOOL_RESULT_REJECTION_RE.search(stripped):
            return True, stripped[:200]
    elif isinstance(raw_result, dict):
        if (
            raw_result.get("rejected")
            or raw_result.get("blocked")
            or raw_result.get("denied")
            or str(raw_result.get("status") or "").lower() in ("rejected", "blocked", "denied")
        ):
            nested_reason = str(
                raw_result.get("rejection_reason")
                or raw_result.get("reason")
                or raw_result.get("error")
                or ""
            )
            return True, nested_reason[:200]

    return False, ""


def detect_solver_timeout(
    solver_rc: int | None,
    stdout_lines: list[str],
    stderr_lines: list[str],
    error: str | None,
) -> bool:
    """Detect whether the solver run timed out (rc=124 or EnginEdge headless timeout log)."""
    if solver_rc == 124:
        return True
    if error and _ERROR_SOLVER_TIMEOUT_RE.search(error):
        return True
    for line in stdout_lines + stderr_lines:
        if _SOLVER_TIMEOUT_RE.search(line):
            return True
    return False


def _clean_text_target(raw_tail: str) -> str:
    tail = raw_tail.strip()
    if not tail:
        return ""
    if tail.startswith("{") and tail.endswith("}"):
        obj = _try_extract_json_obj(tail)
        if obj is not None:
            summarized = _summarize_target_from_mapping(obj)
            if summarized:
                return summarized

    # Try key=value pairs like path=foo.py or cmd="pytest -q"
    kv_match = re.search(
        r"""(?:path|file_path|file|command|cmd|target|symbol|query)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s,;]+))""",
        tail,
        re.IGNORECASE,
    )
    if kv_match:
        val = kv_match.group(1) or kv_match.group(2) or kv_match.group(3) or ""
        return val.strip()[:200]

    # Strip trailing rejection annotations if present after | or - [REJECTED]
    cleaned = re.split(r"\s+\|\s+|\s+->\s+(?:rejected|blocked|denied)", tail, maxsplit=1)[0]
    return cleaned.strip().strip("'\"").rstrip(",)")[:200]


def parse_tool_events(
    stdout_lines: list[str],
    stderr_lines: list[str],
) -> list[ToolEvent]:
    """Parse structured JSON and text tool invocations from solver logs."""
    events: list[ToolEvent] = []
    current_phase: str | None = None
    combined = stdout_lines + stderr_lines

    for line_no, raw_line in enumerate(combined, start=1):
        clean_line = eval_specs.strip_ansi(raw_line).strip()
        if not clean_line:
            continue

        detected_phase = _extract_phase_from_line(clean_line)
        if detected_phase:
            current_phase = detected_phase

        # 1. Structured JSON log line
        is_tool_result_marker = "[Tool Result]" in clean_line
        is_tool_call_marker = "[Tool Call]" in clean_line
        is_thought_marker = "[Thought]" in clean_line

        if is_thought_marker:
            continue

        obj = _try_extract_json_obj(clean_line)
        if obj is not None:
            evt_type = str(obj.get("type") or obj.get("event") or "").lower()
            raw_tool = obj.get("tool") or obj.get("tool_name") or obj.get("name")

            if is_tool_result_marker or (
                evt_type in ("tool_result", "tool_response", "tool_output")
                and evt_type != "tool_call"
            ):
                is_rejected, reason = _is_tool_result_rejection(obj)
                if is_rejected:
                    tool_norm = str(raw_tool or "").strip().lower()
                    matched_prev = False
                    for prev in reversed(events):
                        if not tool_norm or prev.tool_name == tool_norm:
                            prev.rejected = True
                            prev.rejection_reason = reason or clean_line[:200]
                            matched_prev = True
                            break
                    if not matched_prev and tool_norm:
                        events.append(
                            ToolEvent(
                                line_no=line_no,
                                tool_name=tool_norm,
                                target=_summarize_target_from_mapping(obj),
                                phase=current_phase,
                                raw_line=clean_line[:300],
                                rejected=True,
                                rejection_reason=reason or clean_line[:200],
                            )
                        )
                continue

            is_rejected = bool(
                obj.get("rejected")
                or obj.get("blocked")
                or obj.get("denied")
                or str(obj.get("status") or "").lower() in ("rejected", "blocked", "denied")
                or evt_type == "tool_rejected"
            )
            reason = str(obj.get("rejection_reason") or obj.get("reason") or obj.get("error") or "")
            if not is_rejected and reason and _REJECTION_HINT_RE.search(reason):
                is_rejected = True

            if raw_tool and (
                is_tool_call_marker
                or evt_type in ("tool_call", "tool", "tool_rejected", "")
                or any(k in obj for k in ("args", "arguments", "input", "params", "path", "command", "cmd"))
            ):
                tool_name = str(raw_tool).strip().lower()
                parsed_args, canonical_args = _extract_parsed_args(obj)
                target = (
                    _summarize_target_from_mapping(parsed_args)
                    if parsed_args is not None
                    else _summarize_target_from_mapping(obj)
                )
                if not is_rejected and not is_tool_call_marker and _REJECTION_HINT_RE.search(clean_line):
                    is_rejected = True
                    reason = reason or clean_line[:200]
                events.append(
                    ToolEvent(
                        line_no=line_no,
                        tool_name=tool_name,
                        target=target,
                        phase=str(obj.get("phase")).lower() if obj.get("phase") else current_phase,
                        raw_line=clean_line[:300],
                        rejected=is_rejected,
                        rejection_reason=reason[:200] if is_rejected else "",
                        canonical_args=canonical_args,
                    )
                )
                continue

        if is_tool_result_marker:
            continue

        # 2. Text log line
        matched_text = False
        for pattern in _TEXT_TOOL_PATTERNS:
            m = pattern.search(clean_line)
            if m:
                tool_name = m.group(1).strip().lower()
                tail = m.group(2) or ""
                target = _clean_text_target(tail)
                is_rejected = bool(_REJECTION_HINT_RE.search(clean_line))
                events.append(
                    ToolEvent(
                        line_no=line_no,
                        tool_name=tool_name,
                        target=target,
                        phase=current_phase,
                        raw_line=clean_line[:300],
                        rejected=is_rejected,
                        rejection_reason=clean_line[:200] if is_rejected else "",
                        canonical_args=target,
                    )
                )
                matched_text = True
                break

        # 3. Follow-up rejection line immediately after a tool call
        if not matched_text and events and _REJECTION_HINT_RE.search(clean_line):
            last_ev = events[-1]
            if line_no - last_ev.line_no <= 2 and not last_ev.rejected:
                if (
                    last_ev.tool_name in clean_line.lower()
                    or "policy" in clean_line.lower()
                    or "blocked" in clean_line.lower()
                    or "denied" in clean_line.lower()
                    or "not allowed" in clean_line.lower()
                    or "masked" in clean_line.lower()
                ):
                    last_ev.rejected = True
                    last_ev.rejection_reason = clean_line[:200]

    return events


def _count_cloud_osint_hits(
    stdout_lines: list[str],
    stderr_lines: list[str],
    tool_events: list[ToolEvent],
) -> int:
    count = 0
    seen_lines: set[int] = set()
    for ev in tool_events:
        if ev.tool_name in CLOUD_OSINT_TOOLS:
            count += 1
            seen_lines.add(ev.line_no)
    for idx, line in enumerate(stdout_lines + stderr_lines, start=1):
        if idx in seen_lines:
            continue
        low = line.lower()
        if any(marker in low for marker in ("tool_call", "executing tool", "tool:", "[tool]")):
            if any(tool in low for tool in CLOUD_OSINT_TOOLS):
                count += 1
    return count


def _normalize_str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def parse_instance_dir(
    instance_dir: Path,
    *,
    fallback_meta: dict[str, Any] | None = None,
) -> InstanceTrace:
    """Load and parse all artifacts from a single instance directory into `InstanceTrace`."""
    summary_path = instance_dir / "summary.json"
    canary_path = instance_dir / "canary_summary.json"
    summary_raw = _safe_read_json(summary_path)
    if summary_raw is None:
        summary_raw = _safe_read_json(canary_path)
    if summary_raw is None:
        summary_raw = {}

    meta = dict(fallback_meta or {})
    instance_id = str(
        summary_raw.get("instance_id")
        or meta.get("instance_id")
        or instance_dir.name
    )
    repo = str(
        summary_raw.get("repo")
        or meta.get("repo")
        or eval_specs.infer_repo(instance_id)
    )

    stdout_lines = _safe_read_lines(instance_dir / "enginedge_stdout.log")
    stderr_lines = _safe_read_lines(instance_dir / "enginedge_stderr.log")
    eval_lines = _safe_read_lines(instance_dir / "eval_output.log")

    patch_path = instance_dir / "model.patch"
    if patch_path.is_file():
        model_patch = _safe_read_text(patch_path)
    else:
        model_patch = str(summary_raw.get("model_patch") or "")

    patch_bytes_raw = summary_raw.get("patch_bytes")
    patch_bytes = len(model_patch) if model_patch else int(patch_bytes_raw or 0)
    touched_files = parse_patch_touched_files(model_patch)

    phases_seen, phase_first_line, phase_first_turn = parse_phase_transitions(
        stdout_lines, stderr_lines
    )
    audit_dict = summary_raw.get("audit") if isinstance(summary_raw.get("audit"), dict) else {}
    if not phases_seen and isinstance(audit_dict.get("phases_seen"), list):
        phases_seen = [str(p).lower() for p in audit_dict["phases_seen"]]
    elif not phases_seen and isinstance(meta.get("phases_seen"), list):
        phases_seen = [str(p).lower() for p in meta["phases_seen"]]

    tool_events = parse_tool_events(stdout_lines, stderr_lines)
    parsed_cloud_osint = _count_cloud_osint_hits(stdout_lines, stderr_lines, tool_events)
    summary_cloud_osint = int(
        audit_dict.get("cloud_osint_count") or meta.get("cloud_osint_count") or 0
    )
    cloud_osint_count = max(parsed_cloud_osint, summary_cloud_osint)

    turn_count_observed = parse_turn_count(stdout_lines, stderr_lines)
    if turn_count_observed == 0 and tool_events:
        turn_count_observed = len(tool_events)
        for phase, first_line in phase_first_line.items():
            if phase not in phase_first_turn:
                prior_calls = sum(1 for ev in tool_events if ev.line_no < first_line)
                phase_first_turn[phase] = min(len(tool_events), prior_calls + 1)

    eval_summary = (
        summary_raw.get("eval_summary")
        if isinstance(summary_raw.get("eval_summary"), dict)
        else {}
    )
    f2p = eval_summary.get("fail_to_pass") if isinstance(eval_summary.get("fail_to_pass"), dict) else {}
    p2p = eval_summary.get("pass_to_pass") if isinstance(eval_summary.get("pass_to_pass"), dict) else {}

    resolved = bool(
        summary_raw.get("resolved")
        or eval_summary.get("resolved")
        or meta.get("resolved")
    )

    solver_rc_raw = summary_raw.get("solver_rc", meta.get("solver_rc"))
    solver_rc = int(solver_rc_raw) if solver_rc_raw is not None else None

    eval_exit_raw = eval_summary.get("exit_code")
    eval_exit_code = int(eval_exit_raw) if eval_exit_raw is not None else None

    eval_error_raw = eval_summary.get("eval_error")
    eval_error = str(eval_error_raw) if eval_error_raw else None

    error_raw = summary_raw.get("error", meta.get("error"))
    error_val = str(error_raw) if error_raw else None

    solver_timed_out = detect_solver_timeout(solver_rc, stdout_lines, stderr_lines, error_val)
    prompt_tokens, completion_tokens, total_tokens = parse_token_usage(
        stdout_lines, stderr_lines
    )

    return InstanceTrace(
        instance_id=instance_id,
        repo=repo,
        model=str(summary_raw.get("model") or meta.get("model") or ""),
        profile=str(summary_raw.get("profile") or meta.get("profile") or ""),
        max_turns=int(summary_raw.get("max_turns") or meta.get("max_turns") or 0),
        solver_rc=solver_rc,
        solver_timed_out=solver_timed_out,
        solver_elapsed_sec=float(
            summary_raw.get("solver_elapsed_sec") or meta.get("solver_elapsed_sec") or 0.0
        ),
        eval_elapsed_sec=float(summary_raw.get("eval_elapsed_sec") or 0.0),
        patch_bytes=patch_bytes,
        model_patch=model_patch,
        touched_files=touched_files,
        phases_seen=phases_seen,
        phase_first_line=phase_first_line,
        phase_first_turn=phase_first_turn,
        cloud_osint_count=cloud_osint_count,
        eval_evaluated=bool(eval_summary.get("evaluated", meta.get("evaluated", False))),
        eval_exit_code=eval_exit_code,
        eval_error=eval_error,
        resolved=resolved,
        f2p_total=int(f2p.get("total") or 0),
        f2p_passed=int(f2p.get("passed") or 0),
        f2p_failed=_normalize_str_list(f2p.get("failed")),
        f2p_missing=_normalize_str_list(f2p.get("missing")),
        p2p_total=int(p2p.get("total") or 0),
        p2p_passed=int(p2p.get("passed") or 0),
        p2p_failed=_normalize_str_list(p2p.get("failed")),
        p2p_missing=_normalize_str_list(p2p.get("missing")),
        error=error_val,
        stdout_lines=stdout_lines,
        stderr_lines=stderr_lines,
        eval_lines=eval_lines,
        tool_events=tool_events,
        turn_count_observed=turn_count_observed,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        source_dir=str(instance_dir),
    )
