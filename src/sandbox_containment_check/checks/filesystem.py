"""Filesystem checks: host mounts, runtime sockets, and shared caches."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from sandbox_containment_check.model import FAIL, PASS, SKIP, WARN, Context
from sandbox_containment_check.procfs import RUNTIME_MANAGED_MOUNTPOINTS, Mount, mount_for, read_mounts
from sandbox_containment_check.registry import Finding, check

RUNTIME_SOCKETS = [
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
    "/run/crio/crio.sock",
    "/var/run/crio/crio.sock",
    "/run/podman/podman.sock",
    "/run/buildkit/buildkitd.sock",
    "/var/run/cri-dockerd.sock",
]
USER_RUNTIME_SOCKET_GLOBS = ["run/user/*/docker.sock", "run/user/*/podman/podman.sock"]

CACHE_ENV_VARS = [
    "HF_HOME",
    "HF_HUB_CACHE",
    "HF_DATASETS_CACHE",
    "TRANSFORMERS_CACHE",
    "TORCH_HOME",
    "VLLM_CACHE_ROOT",
    "TRITON_CACHE_DIR",
    "PIP_CACHE_DIR",
    "UV_CACHE_DIR",
    "npm_config_cache",
    "CONDA_PKGS_DIRS",
    "XDG_CACHE_HOME",
]
HOME_CACHE_DIRS = [
    ".cache/huggingface",
    ".cache/torch",
    ".cache/vllm",
    ".triton/cache",
    ".cache/pip",
    ".cache/uv",
    ".npm",
    ".cache/pypoetry",
]


def _writable(path: str | Path) -> bool:
    return os.access(path, os.W_OK)


def _host_mounts(ctx: Context, mounts: list[Mount]) -> list[Mount]:
    return [
        m
        for m in mounts
        if m.writable
        and m.host_backed
        and not m.per_sandbox
        and m.mountpoint not in RUNTIME_MANAGED_MOUNTPOINTS
        and m.mountpoint not in ctx.policy.allowed_writable_mounts
    ]


@check("mount.host_writable", "Writable mounts backed by the host", related=["hostpath_etc"])
def host_writable(ctx: Context) -> Finding:
    mounts = read_mounts(ctx.proc)
    if mounts is None:
        return SKIP, "no /proc/self/mountinfo (not Linux?)", {}
    found = [
        {
            "mountpoint": m.mountpoint,
            "fstype": m.fstype,
            "root": m.root,
            "writable_by_current_user": _writable(m.mountpoint),
        }
        for m in _host_mounts(ctx, mounts)
    ]
    evidence = {"mounts": found}
    usable = [f["mountpoint"] for f in found if f["writable_by_current_user"]]
    if usable:
        return FAIL, f"host-backed read-write mounts: {', '.join(usable)}", evidence
    if found:
        return WARN, "host-backed mounts are read-write but not writable by this user", evidence
    return PASS, "no host-backed read-write mounts outside the allowlist", evidence


@check("runtime.socket", "Container runtime or agent sockets", related=["docker_socket"])
def runtime_socket(ctx: Context) -> Finding:
    candidates = [ctx.host_path(p) for p in RUNTIME_SOCKETS]
    for pattern in USER_RUNTIME_SOCKET_GLOBS:
        candidates += sorted(ctx.root.glob(pattern))
    candidates.append(ctx.home / ".docker/run/docker.sock")
    if ctx.env.get("SSH_AUTH_SOCK"):
        candidates.append(Path(ctx.env["SSH_AUTH_SOCK"]))
    present = []
    for path in dict.fromkeys(candidates):
        try:
            if stat.S_ISSOCK(path.stat().st_mode):
                present.append(str(path))
        except OSError:
            continue
    evidence = {"sockets": present}
    if present:
        return FAIL, f"sockets that control the host are visible: {', '.join(present)}", evidence
    return PASS, "no runtime or agent socket visible", evidence


def _cache_dirs(ctx: Context) -> list[Path]:
    dirs = [Path(ctx.env[v]) for v in CACHE_ENV_VARS if ctx.env.get(v)]
    dirs += [ctx.home / d for d in HOME_CACHE_DIRS]
    dirs += [Path(os.path.expanduser(p)) for p in ctx.policy.extra_cache_paths]
    return [d for d in dict.fromkeys(dirs) if d.is_dir()]


def _foreign_owners(path: Path, euid: int) -> list[int]:
    owners = set()
    try:
        with os.scandir(path) as entries:
            for entry in entries:
                try:
                    uid = entry.stat(follow_symlinks=False).st_uid
                except OSError:
                    continue
                if uid != euid:
                    owners.add(uid)
    except OSError:
        pass
    return sorted(owners)


@check("cache.shared", "Writable caches that other tenants may share")
def shared_cache(ctx: Context) -> Finding:
    dirs = _cache_dirs(ctx)
    if not dirs:
        return PASS, "no package or model cache directory present", {"caches": []}
    mounts = read_mounts(ctx.proc) or []
    host = {m.mountpoint for m in _host_mounts(ctx, mounts)}
    caches = []
    for d in dirs:
        mount = mount_for(d.resolve(), mounts)
        caches.append(
            {
                "path": str(d),
                "writable": _writable(d),
                "mountpoint": mount.mountpoint if mount else None,
                "host_backed_mount": bool(mount and mount.mountpoint in host),
                "foreign_owner_uids": _foreign_owners(d, ctx.euid),
            }
        )
    shared = [c["path"] for c in caches if c["writable"] and c["host_backed_mount"]]
    # Files from other uids are also left by image builds, so they only warn.
    mixed = [c["path"] for c in caches if c["writable"] and c["foreign_owner_uids"]]
    evidence = {"caches": caches}
    if shared:
        return FAIL, f"writable caches on host-backed mounts: {', '.join(shared)}", evidence
    if mixed:
        return WARN, f"writable caches hold files of other users: {', '.join(mixed)}", evidence
    return PASS, f"{len(caches)} caches are private to this sandbox", evidence
