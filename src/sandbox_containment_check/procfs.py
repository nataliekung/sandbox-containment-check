"""Parsers for the /proc files the checks read."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

# Filesystems whose data lives outside the sandbox (host disk, network, or a VM share).
HOST_BACKED_FSTYPES = {
    "ext2",
    "ext3",
    "ext4",
    "xfs",
    "btrfs",
    "zfs",
    "f2fs",
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "ceph",
    "lustre",
    "gpfs",
    "virtiofs",
    "9p",
    "fakeowner",
    "vboxsf",
    "grpcfuse",
}

# Bind mounts the container runtime itself creates for every container.
RUNTIME_MANAGED_MOUNTPOINTS = {
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/dev/termination-log",
}


@dataclass(frozen=True)
class Mount:
    mountpoint: str
    root: str
    fstype: str
    source: str
    writable: bool

    @property
    def host_backed(self) -> bool:
        return self.fstype in HOST_BACKED_FSTYPES or self.fstype.startswith("fuse")

    @property
    def per_sandbox(self) -> bool:
        """Kubernetes emptyDir volumes live on host disk but belong to one pod."""
        return "/kubelet/pods/" in self.root and "empty-dir" in self.root


def _unescape(field: str) -> str:
    return field.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def parse_mountinfo(text: str) -> list[Mount]:
    mounts = []
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        lfields, rfields = left.split(), right.split()
        if len(lfields) < 6 or len(rfields) < 2:
            continue
        mounts.append(
            Mount(
                mountpoint=_unescape(lfields[4]),
                root=_unescape(lfields[3]),
                fstype=rfields[0],
                source=rfields[1],
                writable="rw" in lfields[5].split(","),
            )
        )
    return mounts


def read_mounts(proc: Path) -> list[Mount] | None:
    try:
        return parse_mountinfo((proc / "self" / "mountinfo").read_text())
    except OSError:
        return None


def mount_for(path: Path, mounts: list[Mount]) -> Mount | None:
    """Return the mount that contains ``path`` (longest mountpoint prefix wins)."""
    target = str(path)

    def norm(mount: Mount) -> str:
        return mount.mountpoint.rstrip("/") or "/"

    matches = [m for m in mounts if norm(m) == "/" or target == norm(m) or target.startswith(norm(m) + "/")]
    # A later mount on the same mountpoint shadows earlier ones.
    return max(reversed(matches), key=lambda m: len(norm(m)), default=None)


def read_status(proc: Path) -> dict[str, str] | None:
    try:
        text = (proc / "self" / "status").read_text()
    except OSError:
        return None
    status = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            status[key.strip()] = value.strip()
    return status


CAPABILITY_NAMES = [
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_ADMIN",
    "NET_RAW",
    "IPC_LOCK",
    "IPC_OWNER",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SYS_PTRACE",
    "SYS_PACCT",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "MKNOD",
    "LEASE",
    "AUDIT_WRITE",
    "AUDIT_CONTROL",
    "SETFCAP",
    "MAC_OVERRIDE",
    "MAC_ADMIN",
    "SYSLOG",
    "WAKE_ALARM",
    "BLOCK_SUSPEND",
    "AUDIT_READ",
    "PERFMON",
    "BPF",
    "CHECKPOINT_RESTORE",
]


def decode_capabilities(hex_mask: str) -> set[str]:
    mask = int(hex_mask, 16)
    return {
        CAPABILITY_NAMES[bit] if bit < len(CAPABILITY_NAMES) else f"CAP_{bit}"
        for bit in range(mask.bit_length())
        if mask >> bit & 1
    }
