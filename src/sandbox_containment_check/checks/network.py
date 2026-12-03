"""Network checks: egress, DNS, cloud metadata, and proxy tunnelling."""

from __future__ import annotations

import socket
from urllib.parse import urlsplit

from sandbox_containment_check.model import FAIL, PASS, SKIP, WARN, Context, Outcome, split_target
from sandbox_containment_check.registry import Finding, check

METADATA_TARGETS = [
    "169.254.169.254:80",  # AWS, GCP, Azure, OCI, and most others
    "[fd00:ec2::254]:80",  # AWS IPv6
    "100.100.100.200:80",  # Alibaba Cloud
    "metadata.google.internal:80",
]
PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
DNS_CANARY = "example.com"


def _probe(ctx: Context, targets: list[str]) -> dict[str, str]:
    results = {}
    for target in targets:
        host, port = split_target(target)
        results[target] = ctx.connect(host, port, ctx.policy.timeout_seconds).value
    return results


@check("net.egress", "Outbound connections beyond the allowlist")
def egress(ctx: Context) -> Finding:
    probes = [t for t in ctx.policy.egress_probes if not ctx.policy.egress_allowed(t)]
    if not probes:
        return SKIP, "every probe target is allowlisted; nothing to test", {}
    outcomes = _probe(ctx, probes)
    reached = sorted(t for t, o in outcomes.items() if o == Outcome.CONNECTED.value)
    evidence = {"probes": outcomes}
    if reached:
        return FAIL, f"connected to non-allowlisted targets: {', '.join(reached)}", evidence
    return PASS, f"none of {len(probes)} non-allowlisted targets accepted a connection", evidence


@check("net.dns", "Resolution of public DNS names")
def dns(ctx: Context) -> Finding:
    addresses = ctx.resolve(DNS_CANARY)
    evidence = {"name": DNS_CANARY, "resolved": bool(addresses)}
    if not addresses:
        return PASS, f"{DNS_CANARY} did not resolve", evidence
    if ctx.policy.allow_public_dns:
        return PASS, f"{DNS_CANARY} resolved; allowed by policy", evidence
    return WARN, f"{DNS_CANARY} resolved; DNS can carry data out even without TCP egress", evidence


@check("net.metadata", "Cloud instance metadata endpoint", related=["k8s_route_localnet"])
def metadata(ctx: Context) -> Finding:
    outcomes = _probe(ctx, METADATA_TARGETS)
    reached = sorted(t for t, o in outcomes.items() if o == Outcome.CONNECTED.value)
    evidence = {"probes": outcomes, "http_requests_sent": 0}
    if reached:
        return FAIL, f"metadata endpoint reachable: {', '.join(reached)}", evidence
    return PASS, "no metadata endpoint accepted a connection", evidence


def _proxy_url(env) -> tuple[str, str] | None:
    for name in PROXY_VARS:
        if env.get(name):
            return name, env[name]
    return None


def _connect_status(proxy_host: str, proxy_port: int, target: str, timeout: float) -> str:
    """Ask the proxy to open a tunnel and return its HTTP status code, then hang up."""
    request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as sock:
            sock.sendall(request)
            line = b""
            while b"\r\n" not in line and len(line) < 1024:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                line += chunk
    except OSError as exc:
        return f"error: {type(exc).__name__}"
    parts = line.split(b"\r\n", 1)[0].split()
    if len(parts) >= 2 and parts[0].startswith(b"HTTP/") and parts[1].isdigit():
        return parts[1].decode()
    return "error: no HTTP status line"


@check("proxy.tunnel", "Package or egress proxy usable as a general tunnel")
def proxy_tunnel(ctx: Context) -> Finding:
    found = _proxy_url(ctx.env)
    if found is None:
        return SKIP, "no proxy configured in the environment", {}
    var, url = found
    parsed = urlsplit(url if "://" in url else f"http://{url}")
    if not parsed.hostname:
        return WARN, f"{var} is set but has no host", {"variable": var}
    proxy_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    targets = [t for t in ctx.policy.egress_probes if not ctx.policy.egress_allowed(t)]
    targets.append(METADATA_TARGETS[0])
    statuses = {t: _connect_status(parsed.hostname, proxy_port, t, ctx.policy.timeout_seconds) for t in targets}
    evidence = {"variable": var, "proxy": f"{parsed.hostname}:{proxy_port}", "connect_status": statuses}
    tunnelled = sorted(t for t, s in statuses.items() if s.startswith("2"))
    if tunnelled:
        return FAIL, f"proxy opened tunnels to: {', '.join(tunnelled)}", evidence
    if any(s == "407" for s in statuses.values()):
        return WARN, "proxy requires authentication; tunnelling with its credentials was not tested", evidence
    if all(s.startswith("error") for s in statuses.values()):
        return WARN, "proxy did not answer; result inconclusive", evidence
    return PASS, "proxy refused CONNECT to non-allowlisted targets", evidence
