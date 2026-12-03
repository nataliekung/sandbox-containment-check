from __future__ import annotations

import os
import shutil
import socket
import tempfile
from pathlib import Path

import pytest
from conftest import mount_line

from sandbox_containment_check.checks import filesystem
from sandbox_containment_check.model import FAIL, PASS, SKIP, WARN


@pytest.fixture
def shared_dir(tmp_path: Path) -> Path:
    d = tmp_path / "shared"
    d.mkdir()
    return d


def test_host_writable_fails_on_rw_host_mount(ctx, proc, shared_dir):
    proc.mountinfo([mount_line(shared_dir)])
    status, _, evidence = filesystem.host_writable(ctx)
    assert status == FAIL
    assert evidence["mounts"][0]["mountpoint"] == str(shared_dir)


@pytest.mark.parametrize(
    "line",
    [
        mount_line("/srv", opts="ro"),
        mount_line("/etc/hostname"),
        mount_line("/scratch", root="/var/lib/kubelet/pods/abc/volumes/kubernetes.io~empty-dir/scratch"),
        mount_line("/dev/shm", fstype="tmpfs"),
    ],
)
def test_host_writable_ignores_safe_mounts(ctx, proc, line):
    proc.mountinfo([line])
    assert filesystem.host_writable(ctx)[0] == PASS


def test_host_writable_respects_allowlist(ctx, proc, shared_dir):
    proc.mountinfo([mount_line(shared_dir)])
    ctx.policy.allowed_writable_mounts = [str(shared_dir)]
    assert filesystem.host_writable(ctx)[0] == PASS


def test_host_writable_skips_without_procfs(ctx, proc):
    (proc.root / "self" / "mountinfo").unlink()
    assert filesystem.host_writable(ctx)[0] == SKIP


def test_runtime_socket_detects_only_real_sockets(ctx):
    # AF_UNIX paths are limited to about 100 bytes, so use a short root.
    root = Path(tempfile.mkdtemp(prefix="scc"))
    try:
        ctx.root = root
        path = ctx.host_path("/var/run/docker.sock")
        path.parent.mkdir(parents=True)
        path.write_text("not a socket")
        assert filesystem.runtime_socket(ctx)[0] == PASS
        path.unlink()
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(path))
            status, _, evidence = filesystem.runtime_socket(ctx)
        assert status == FAIL
        assert evidence["sockets"] == [str(path)]
    finally:
        shutil.rmtree(root)


def test_cache_on_host_mount_fails(ctx, proc, shared_dir):
    hf = shared_dir / "hf"
    hf.mkdir()
    proc.mountinfo([mount_line(shared_dir)])
    ctx.env = {"HF_HOME": str(hf)}
    ctx.euid = os.geteuid()
    status, _, evidence = filesystem.shared_cache(ctx)
    assert status == FAIL
    assert evidence["caches"][0]["host_backed_mount"] is True


def test_private_cache_passes_and_foreign_files_warn(ctx):
    pip_cache = ctx.home / ".cache" / "pip"
    pip_cache.mkdir(parents=True)
    (pip_cache / "wheels").mkdir()
    ctx.euid = os.geteuid()
    assert filesystem.shared_cache(ctx)[0] == PASS
    ctx.euid = os.geteuid() + 1
    assert filesystem.shared_cache(ctx)[0] == WARN
