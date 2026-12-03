"""Offline check for volumes shared across tenants, from pod or container specs.

A single sandbox cannot see who else mounts the same storage, so this reads the
specs instead: ``kubectl get pods -A -o json`` or ``docker inspect <ids>`` output.
Per-workload settings (privileged, hostPath to /etc, capabilities) are already
covered by kubescape and trivy and are not repeated here.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sandbox_containment_check.model import FAIL, PASS, Result

CHECK_ID = "spec.shared_volumes"
TITLE = "Storage mounted by more than one tenant with write access"


class SpecError(ValueError):
    pass


@dataclass(frozen=True)
class VolumeUse:
    key: str
    tenant: str
    workload: str
    writable: bool


def _pod_uses(pod: dict[str, Any], tenant_label: str) -> Iterable[VolumeUse]:
    meta = pod.get("metadata", {})
    namespace = meta.get("namespace", "default")
    tenant = (meta.get("labels") or {}).get(tenant_label) or f"namespace:{namespace}"
    workload = f"pod/{namespace}/{meta.get('name', '?')}"
    spec = pod.get("spec", {})
    sources = {}
    for vol in spec.get("volumes") or []:
        if "hostPath" in vol:
            sources[vol["name"]] = (f"hostPath:{vol['hostPath'].get('path', '')}", False)
        elif "nfs" in vol:
            nfs = vol["nfs"]
            sources[vol["name"]] = (f"nfs:{nfs.get('server', '')}:{nfs.get('path', '')}", bool(nfs.get("readOnly")))
        elif "persistentVolumeClaim" in vol:
            pvc = vol["persistentVolumeClaim"]
            sources[vol["name"]] = (f"pvc:{namespace}/{pvc.get('claimName', '')}", bool(pvc.get("readOnly")))
    containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
    for container in containers:
        for mount in container.get("volumeMounts") or []:
            if mount.get("name") in sources:
                key, volume_ro = sources[mount["name"]]
                yield VolumeUse(key, tenant, workload, not (volume_ro or mount.get("readOnly")))


def _container_uses(container: dict[str, Any], tenant_label: str) -> Iterable[VolumeUse]:
    name = container.get("Name", "?").lstrip("/")
    labels = (container.get("Config") or {}).get("Labels") or {}
    tenant = labels.get(tenant_label) or f"container:{name}"
    for mount in container.get("Mounts") or []:
        kind = mount.get("Type", "bind")
        ident = mount.get("Name") if kind == "volume" else mount.get("Source")
        if ident and kind in {"bind", "volume"}:
            yield VolumeUse(f"{kind}:{ident}", tenant, f"container/{name}", bool(mount.get("RW")))


def volume_uses(document: Any, tenant_label: str) -> list[VolumeUse]:
    if isinstance(document, list):
        if not all(isinstance(c, dict) and "Mounts" in c for c in document):
            raise SpecError("a JSON list must be `docker inspect` output")
        return [u for c in document for u in _container_uses(c, tenant_label)]
    if isinstance(document, dict) and document.get("kind") in {"List", "PodList"}:
        items = document.get("items") or []
    elif isinstance(document, dict) and document.get("kind") == "Pod":
        items = [document]
    else:
        raise SpecError("expected a Pod, a PodList / List of pods, or `docker inspect` output")
    return [u for pod in items if pod.get("kind", "Pod") == "Pod" for u in _pod_uses(pod, tenant_label)]


def lint(documents: Iterable[Any], tenant_label: str) -> Result:
    by_key: dict[str, list[VolumeUse]] = defaultdict(list)
    for doc in documents:
        for use in volume_uses(doc, tenant_label):
            by_key[use.key].append(use)
    shared = []
    for key, uses in sorted(by_key.items()):
        tenants = sorted({u.tenant for u in uses})
        writers = sorted({u.tenant for u in uses if u.writable})
        if len(tenants) > 1 and writers:
            shared.append(
                {
                    "storage": key,
                    "tenants": tenants,
                    "writable_by": writers,
                    "workloads": sorted({u.workload for u in uses}),
                }
            )
    evidence = {"tenant_label": tenant_label, "storage_checked": len(by_key), "shared": shared}
    if shared:
        summary = f"{len(shared)} storage sources are shared across tenants with write access"
        return Result(CHECK_ID, TITLE, FAIL, summary, evidence, ["hostpath_etc"])
    summary = f"{len(by_key)} storage sources checked; none shared across tenants with write access"
    return Result(CHECK_ID, TITLE, PASS, summary, evidence, ["hostpath_etc"])
