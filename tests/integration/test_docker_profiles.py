"""Run the scanner in real containers. Skipped when no Docker daemon is reachable."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

RUN = Path(__file__).resolve().parents[2] / "profiles" / "run.sh"


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not _docker_available(), reason="docker daemon not available"),
]


def scan(profile: str) -> tuple[int, dict[str, str]]:
    proc = subprocess.run(["sh", str(RUN), profile], capture_output=True, text=True, timeout=600)
    assert proc.stdout, proc.stderr
    report = json.loads(proc.stdout)
    return proc.returncode, {r["id"]: r["status"] for r in report["results"]}


def test_permissive_profile_is_caught():
    code, statuses = scan("permissive")
    assert code == 1
    for check_id in ("kernel.capabilities", "kernel.seccomp", "creds.env", "mount.host_writable", "cache.shared"):
        assert statuses[check_id] == "fail", check_id


def test_strict_profile_passes():
    code, statuses = scan("strict")
    assert code == 0, statuses
    assert set(statuses.values()) <= {"pass", "skip", "warn"}
