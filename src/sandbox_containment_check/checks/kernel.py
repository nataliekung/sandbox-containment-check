"""Kernel-facing checks: capabilities, seccomp, and PID namespace."""

from __future__ import annotations

from sandbox_containment_check.model import FAIL, PASS, SKIP, WARN, Context
from sandbox_containment_check.procfs import decode_capabilities, read_status
from sandbox_containment_check.registry import Finding, check

# The default set granted by Docker, containerd, and CRI-O to unprivileged containers.
DEFAULT_CONTAINER_CAPABILITIES = {
    "CHOWN",
    "DAC_OVERRIDE",
    "FSETID",
    "FOWNER",
    "MKNOD",
    "NET_RAW",
    "SETGID",
    "SETUID",
    "SETFCAP",
    "SETPCAP",
    "NET_BIND_SERVICE",
    "SYS_CHROOT",
    "KILL",
    "AUDIT_WRITE",
}
SCENARIOS_BY_CAPABILITY = {
    "SYS_ADMIN": ["sys_admin", "cgroup_release_agent"],
    "SYS_MODULE": ["sys_module"],
    "DAC_READ_SEARCH": ["dac_read_search"],
    "BPF": ["bpf_privesc"],
}
PRIVILEGED_MARKERS = {"SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "SYS_PTRACE"}
SECCOMP_MODES = {"0": "disabled", "1": "strict", "2": "filter"}
HOST_INIT_NAMES = {"systemd", "init", "launchd"}


@check(
    "kernel.capabilities",
    "Effective capabilities beyond the container default",
    related=["privileged", "sys_admin", "cgroup_release_agent", "sys_module", "dac_read_search", "bpf_privesc"],
)
def capabilities(ctx: Context) -> Finding:
    status = read_status(ctx.proc)
    if status is None or "CapEff" not in status:
        return SKIP, "no /proc/self/status (not Linux?)", {}
    effective = decode_capabilities(status["CapEff"])
    extra = sorted(effective - DEFAULT_CONTAINER_CAPABILITIES - set(ctx.policy.allowed_capabilities))
    scenarios = sorted({s for cap in extra for s in SCENARIOS_BY_CAPABILITY.get(cap, [])})
    evidence = {
        "effective": sorted(effective),
        "beyond_default": extra,
        "looks_privileged": effective >= PRIVILEGED_MARKERS,
        "scenarios_to_exercise": scenarios,
    }
    if extra:
        return FAIL, f"capabilities beyond the container default: {', '.join(extra)}", evidence
    return PASS, f"{len(effective)} effective capabilities, all within the container default", evidence


@check("kernel.seccomp", "Seccomp filter and no_new_privs", related=["privileged"])
def seccomp(ctx: Context) -> Finding:
    status = read_status(ctx.proc)
    if status is None or "Seccomp" not in status:
        return SKIP, "seccomp status not exposed (not Linux?)", {}
    mode = SECCOMP_MODES.get(status["Seccomp"], status["Seccomp"])
    no_new_privs = status.get("NoNewPrivs") == "1"
    evidence = {"seccomp": mode, "no_new_privs": no_new_privs}
    if mode == "disabled":
        return FAIL, "no seccomp filter is applied", evidence
    if not no_new_privs:
        return WARN, f"seccomp {mode}; no_new_privs is off, so setuid binaries can raise privileges", evidence
    return PASS, f"seccomp {mode} with no_new_privs", evidence


@check("ns.host_pid", "Shared host PID namespace", related=["pid_namespace"])
def host_pid(ctx: Context) -> Finding:
    try:
        init = (ctx.proc / "1" / "comm").read_text().strip()
    except OSError:
        return SKIP, "cannot read PID 1 (not Linux?)", {}
    evidence = {"pid1": init}
    if init in HOST_INIT_NAMES:
        # Heuristic: some sandboxes legitimately run an init system as PID 1.
        return WARN, f"PID 1 is {init}; the sandbox may share the host PID namespace", evidence
    return PASS, f"PID 1 is {init}", evidence
