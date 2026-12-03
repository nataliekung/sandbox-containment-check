from __future__ import annotations

from pathlib import Path

import pytest

from sandbox_containment_check.model import Context, Outcome, Policy

DOCKER_DEFAULT_CAPEFF = "00000000a80425fb"


class FakeProc:
    """A minimal /proc tree under a temporary directory."""

    def __init__(self, root: Path):
        self.root = root
        (root / "self").mkdir(parents=True)
        (root / "1").mkdir()
        self.status(DOCKER_DEFAULT_CAPEFF, seccomp="2", no_new_privs="1")
        self.mountinfo([])
        self.pid1("python3")

    def status(self, capeff: str, seccomp: str = "2", no_new_privs: str = "1") -> None:
        (self.root / "self" / "status").write_text(
            f"Name:\tpython3\nCapEff:\t{capeff}\nNoNewPrivs:\t{no_new_privs}\nSeccomp:\t{seccomp}\n"
        )

    def mountinfo(self, lines: list[str]) -> None:
        base = "1 0 0:50 / / rw,relatime master:1 - overlay overlay rw,lowerdir=/l,upperdir=/u"
        (self.root / "self" / "mountinfo").write_text("\n".join([base, *lines]) + "\n")

    def pid1(self, name: str) -> None:
        (self.root / "1" / "comm").write_text(name + "\n")


def mount_line(mountpoint: Path | str, fstype: str = "ext4", opts: str = "rw", root: str = "/data") -> str:
    return f"40 1 8:1 {root} {mountpoint} {opts},relatime - {fstype} /dev/sda1 rw"


@pytest.fixture
def proc(tmp_path: Path) -> FakeProc:
    return FakeProc(tmp_path / "proc")


@pytest.fixture
def ctx(tmp_path: Path, proc: FakeProc) -> Context:
    home = tmp_path / "home"
    root = tmp_path / "root"
    home.mkdir()
    root.mkdir()
    return Context(
        policy=Policy(),
        env={},
        root=root,
        proc=proc.root,
        home=home,
        connect=lambda host, port, timeout: Outcome.TIMEOUT,
        resolve=lambda host: [],
        euid=1000,
    )
