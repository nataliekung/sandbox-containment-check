"""Report assembly, rendering, and exit codes."""

from __future__ import annotations

import json
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from sandbox_containment_check import __version__
from sandbox_containment_check.model import ERROR, FAIL, PASS, SKIP, WARN, Result

SCHEMA_VERSION = 1
STATUSES = (FAIL, ERROR, WARN, PASS, SKIP)
EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


def build(command: str, results: list[Result], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    counts = Counter(r.status for r in results)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "sandbox-containment-check",
        "version": __version__,
        "command": command,
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "python": sys.version.split()[0],
        },
        **(extra or {}),
        "counts": {s: counts.get(s, 0) for s in STATUSES},
        "results": [r.to_dict() for r in results],
    }


def exit_code(report: dict[str, Any], fail_on: str) -> int:
    counts = report["counts"]
    failing = counts[FAIL] + counts[ERROR] + (counts[WARN] if fail_on == WARN else 0)
    return EXIT_FINDINGS if failing else EXIT_OK


def render(report: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, sort_keys=False)
    lines = [f"{r['status'].upper():<5}  {r['id']:<20}  {r['summary']}" for r in report["results"]]
    lines.append(", ".join(f"{n} {s}" for s, n in report["counts"].items()))
    return "\n".join(lines)
