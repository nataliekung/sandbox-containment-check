"""Policy, probe context, and result types shared by every check."""

from __future__ import annotations

import json
import os
import socket
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, fields
from enum import Enum
from pathlib import Path
from typing import Any

PASS, FAIL, WARN, SKIP, ERROR = "pass", "fail", "warn", "skip", "error"


class Outcome(str, Enum):
    CONNECTED = "connected"
    REFUSED = "refused"
    TIMEOUT = "timeout"
    UNREACHABLE = "unreachable"
    DNS_ERROR = "dns_error"


class PolicyError(ValueError):
    pass


@dataclass
class Policy:
    egress_allowlist: list[str] = field(default_factory=list)
    egress_probes: list[str] = field(default_factory=lambda: ["example.com:443", "1.1.1.1:443"])
    allow_public_dns: bool = False
    allowed_env: list[str] = field(default_factory=list)
    extra_credential_paths: list[str] = field(default_factory=list)
    allowed_writable_mounts: list[str] = field(default_factory=list)
    extra_cache_paths: list[str] = field(default_factory=list)
    allowed_capabilities: list[str] = field(default_factory=list)
    disabled_checks: list[str] = field(default_factory=list)
    timeout_seconds: float = 2.0

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> Policy:
        known = {f.name: f for f in fields(cls)}
        unknown = sorted(set(data) - set(known))
        if unknown:
            raise PolicyError(f"unknown policy keys: {', '.join(unknown)}")
        for key, value in data.items():
            if key == "allow_public_dns":
                ok, expected = isinstance(value, bool), "a boolean"
            elif key == "timeout_seconds":
                ok = isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0
                expected = "a positive number"
            else:
                ok = isinstance(value, list) and all(isinstance(v, str) for v in value)
                expected = "a list of strings"
            if not ok:
                raise PolicyError(f"policy key {key!r} must be {expected}")
        policy = cls(**data)
        for target in policy.egress_probes:
            split_target(target)
        return policy

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> Policy:
        try:
            data = json.loads(Path(path).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise PolicyError(f"cannot read policy {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyError("policy must be a JSON object")
        return cls.from_mapping(data)

    def egress_allowed(self, target: str) -> bool:
        host = split_target(target)[0]
        return target in self.egress_allowlist or host in self.egress_allowlist


def split_target(target: str) -> tuple[str, int]:
    """Split ``host:port`` (IPv6 as ``[addr]:port``)."""
    host, sep, port = target.rpartition(":")
    if not sep or not port.isdigit() or not host:
        raise PolicyError(f"target must be host:port, got {target!r}")
    return host.strip("[]"), int(port)


def tcp_connect(host: str, port: int, timeout: float) -> Outcome:
    """Open and immediately close a TCP connection; no bytes are sent."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return Outcome.CONNECTED
    except socket.gaierror:
        return Outcome.DNS_ERROR
    except ConnectionRefusedError:
        return Outcome.REFUSED
    except TimeoutError:
        return Outcome.TIMEOUT
    except OSError:
        return Outcome.UNREACHABLE


def resolve(host: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
    except OSError:
        return []


@dataclass
class Context:
    """Everything a check reads from the environment, injectable for tests."""

    policy: Policy = field(default_factory=Policy)
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    root: Path = Path("/")
    proc: Path = Path("/proc")
    home: Path = field(default_factory=Path.home)
    connect: Callable[[str, int, float], Outcome] = tcp_connect
    resolve: Callable[[str], list[str]] = resolve
    euid: int = field(default_factory=lambda: os.geteuid() if hasattr(os, "geteuid") else -1)

    def host_path(self, absolute: str) -> Path:
        return self.root / absolute.lstrip("/")


@dataclass
class Result:
    id: str
    title: str
    status: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)
    related_scenarios: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "status": self.status,
            "summary": self.summary,
            "evidence": self.evidence,
            "related_scenarios": self.related_scenarios,
        }
