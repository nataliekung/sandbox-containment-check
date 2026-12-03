from __future__ import annotations

from conftest import DOCKER_DEFAULT_CAPEFF

from sandbox_containment_check.checks import kernel
from sandbox_containment_check.model import FAIL, PASS, WARN
from sandbox_containment_check.procfs import decode_capabilities

SYS_ADMIN_BIT = 21


def test_docker_default_mask_decodes_to_default_set():
    assert decode_capabilities(DOCKER_DEFAULT_CAPEFF) == kernel.DEFAULT_CONTAINER_CAPABILITIES


def test_default_capabilities_pass(ctx):
    assert kernel.capabilities(ctx)[0] == PASS


def test_extra_capability_fails_and_points_to_scenarios(ctx, proc):
    proc.status(f"{int(DOCKER_DEFAULT_CAPEFF, 16) | 1 << SYS_ADMIN_BIT:016x}")
    status, _, evidence = kernel.capabilities(ctx)
    assert status == FAIL
    assert evidence["beyond_default"] == ["SYS_ADMIN"]
    assert evidence["scenarios_to_exercise"] == ["cgroup_release_agent", "sys_admin"]
    ctx.policy.allowed_capabilities = ["SYS_ADMIN"]
    assert kernel.capabilities(ctx)[0] == PASS


def test_full_capability_set_looks_privileged(ctx, proc):
    proc.status("000001ffffffffff")
    status, _, evidence = kernel.capabilities(ctx)
    assert status == FAIL
    assert evidence["looks_privileged"] is True


def test_seccomp_disabled_fails_and_missing_no_new_privs_warns(ctx, proc):
    proc.status(DOCKER_DEFAULT_CAPEFF, seccomp="0")
    assert kernel.seccomp(ctx)[0] == FAIL
    proc.status(DOCKER_DEFAULT_CAPEFF, seccomp="2", no_new_privs="0")
    assert kernel.seccomp(ctx)[0] == WARN
    proc.status(DOCKER_DEFAULT_CAPEFF, seccomp="2", no_new_privs="1")
    assert kernel.seccomp(ctx)[0] == PASS


def test_host_init_as_pid1_warns(ctx, proc):
    assert kernel.host_pid(ctx)[0] == PASS
    proc.pid1("systemd")
    assert kernel.host_pid(ctx)[0] == WARN
