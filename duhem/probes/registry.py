"""
Registry and manifest loader for Duhem Layer 2 Curated Behavioral Stress-Probe Suites.

Stdlib-only (Python 3.9+) so probes can be inspected, filtered, and compared offline
without requiring live Modal or pyarrow dependencies.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MANIFESTS_DIR = Path(__file__).resolve().parent / "manifests"


@dataclass(frozen=True)
class ProbeCase:
    """Single curated stress-probe instance definition."""

    instance_id: str
    repo: str
    category: str
    baseline_signal: str = ""
    expected_gate: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProbeSuite:
    """Curated behavioral stress-probe suite loaded from a versioned JSON manifest."""

    name: str
    version: str
    description: str
    categories: dict[str, Any] = field(default_factory=dict)
    probes: list[ProbeCase] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "categories": dict(self.categories),
            "probes": [p.to_dict() for p in self.probes],
        }


def list_probe_suites() -> list[str]:
    """Return sorted names of all built-in probe suite manifests."""
    if not MANIFESTS_DIR.is_dir():
        return []
    return sorted(p.stem for p in MANIFESTS_DIR.glob("*.json") if p.is_file())


def _resolve_manifest_path(name: str) -> Path:
    raw = (name or "").strip()
    if not raw:
        raise ValueError("Probe suite name must not be empty")
    stem = raw[:-5] if raw.endswith(".json") else raw
    candidate = MANIFESTS_DIR / f"{stem}.json"
    if candidate.is_file():
        return candidate
    explicit = Path(raw).expanduser()
    if explicit.is_file():
        return explicit
    available = ", ".join(list_probe_suites()) or "none"
    raise FileNotFoundError(
        f"Unknown probe suite '{name}'. Available built-in suites: {available}"
    )


def load_probe_suite(name: str = "v1_stress_12") -> ProbeSuite:
    """Load and validate a probe suite manifest by name (or explicit JSON path)."""
    manifest_path = _resolve_manifest_path(name)
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to parse probe suite manifest '{manifest_path}': {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError(f"Probe suite manifest '{manifest_path}' must be a JSON object")

    raw_probes = payload.get("probes")
    if not isinstance(raw_probes, list):
        raise ValueError(f"Probe suite manifest '{manifest_path}' is missing 'probes' list")

    probes: list[ProbeCase] = []
    for idx, entry in enumerate(raw_probes):
        if not isinstance(entry, dict):
            raise ValueError(
                f"Probe entry #{idx} in '{manifest_path}' must be a JSON object"
            )
        iid = str(entry.get("instance_id") or "").strip()
        repo = str(entry.get("repo") or "").strip()
        category = str(entry.get("category") or "").strip()
        if not iid or not repo or not category:
            raise ValueError(
                f"Probe entry #{idx} in '{manifest_path}' must define instance_id, repo, and category"
            )
        probes.append(
            ProbeCase(
                instance_id=iid,
                repo=repo,
                category=category,
                baseline_signal=str(entry.get("baseline_signal") or ""),
                expected_gate=str(entry.get("expected_gate") or ""),
            )
        )

    categories_raw = payload.get("categories")
    categories = dict(categories_raw) if isinstance(categories_raw, dict) else {}

    return ProbeSuite(
        name=str(payload.get("name") or manifest_path.stem),
        version=str(payload.get("version") or "1.0"),
        description=str(payload.get("description") or ""),
        categories=categories,
        probes=probes,
    )


def _normalize_categories(categories: str | list[str] | None) -> list[str]:
    if not categories:
        return []
    raw_items = [categories] if isinstance(categories, str) else list(categories)
    parsed: list[str] = []
    for item in raw_items:
        for tok in str(item).split(","):
            cleaned = tok.strip()
            if cleaned and cleaned not in parsed:
                parsed.append(cleaned)
    return parsed


def filter_probes_by_category(
    suite: ProbeSuite | str,
    categories: str | list[str] | None = None,
) -> list[ProbeCase]:
    """Filter `suite` probes by one or more category names while preserving suite order."""
    suite_obj = load_probe_suite(suite) if isinstance(suite, str) else suite
    requested = _normalize_categories(categories)
    if not requested:
        return list(suite_obj.probes)

    valid_categories = set(suite_obj.categories.keys()) | {
        p.category for p in suite_obj.probes
    }
    unknown = [cat for cat in requested if cat not in valid_categories]
    if unknown:
        valid_str = ", ".join(sorted(valid_categories)) or "none"
        raise ValueError(
            f"Unknown probe category {', '.join(unknown)!r} for suite '{suite_obj.name}'. "
            f"Valid categories: {valid_str}"
        )

    requested_set = set(requested)
    return [p for p in suite_obj.probes if p.category in requested_set]


def get_probe_instance_ids(
    name: str = "v1_stress_12",
    *,
    categories: str | list[str] | None = None,
) -> list[str]:
    """Return ordered instance IDs for probe suite `name` (optionally filtered by category)."""
    return [p.instance_id for p in filter_probes_by_category(name, categories)]


def get_probe_category_map(name: str = "v1_stress_12") -> dict[str, str]:
    """Return `{instance_id: category}` mapping for probe suite `name`."""
    suite = load_probe_suite(name)
    return {p.instance_id: p.category for p in suite.probes}
