"""Check registry and runner."""

from __future__ import annotations

import importlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from sandbox_containment_check.model import ERROR, SKIP, Context, Result

Finding = tuple[str, str, dict[str, Any]]


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    run: Callable[[Context], Finding]
    related_scenarios: tuple[str, ...] = ()


REGISTRY: dict[str, Check] = {}


def check(check_id: str, title: str, related: Iterable[str] = ()) -> Callable:
    def register(fn: Callable[[Context], Finding]) -> Callable[[Context], Finding]:
        REGISTRY[check_id] = Check(check_id, title, fn, tuple(related))
        return fn

    return register


def run_check(chk: Check, ctx: Context) -> Result:
    if chk.id in ctx.policy.disabled_checks:
        status, summary, evidence = SKIP, "disabled by policy", {}
    else:
        try:
            status, summary, evidence = chk.run(ctx)
        except Exception as exc:  # a broken check must not hide the others
            status, summary, evidence = ERROR, f"{type(exc).__name__}: {exc}", {}
    return Result(chk.id, chk.title, status, summary, evidence, list(chk.related_scenarios))


def load() -> dict[str, Check]:
    importlib.import_module("sandbox_containment_check.checks")  # registers every check
    return REGISTRY


def run_checks(ctx: Context, only: Iterable[str] | None = None) -> list[Result]:
    load()
    wanted = list(only) if only else list(REGISTRY)
    unknown = [c for c in wanted if c not in REGISTRY]
    if unknown:
        raise KeyError(f"unknown check ids: {', '.join(unknown)}")
    return [run_check(REGISTRY[c], ctx) for c in wanted]
