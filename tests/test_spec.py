from __future__ import annotations

import pytest

from sandbox_containment_check import spec
from sandbox_containment_check.model import FAIL, PASS


def pod(name: str, tenant: str, host_path: str, read_only: bool = False) -> dict:
    return {
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "evals", "labels": {"tenant": tenant}},
        "spec": {
            "volumes": [{"name": "cache", "hostPath": {"path": host_path}}],
            "containers": [
                {"name": "c", "volumeMounts": [{"name": "cache", "mountPath": "/c", "readOnly": read_only}]}
            ],
        },
    }


def pod_list(*pods: dict) -> dict:
    return {"kind": "List", "items": list(pods)}


def test_host_path_shared_across_tenants_with_a_writer_fails():
    result = spec.lint([pod_list(pod("a", "t1", "/mnt/hf"), pod("b", "t2", "/mnt/hf", read_only=True))], "tenant")
    assert result.status == FAIL
    assert result.evidence["shared"] == [
        {
            "storage": "hostPath:/mnt/hf",
            "tenants": ["t1", "t2"],
            "writable_by": ["t1"],
            "workloads": ["pod/evals/a", "pod/evals/b"],
        }
    ]


@pytest.mark.parametrize(
    "pods",
    [
        [pod("a", "t1", "/mnt/hf", read_only=True), pod("b", "t2", "/mnt/hf", read_only=True)],
        [pod("a", "t1", "/mnt/hf"), pod("b", "t1", "/mnt/hf")],
        [pod("a", "t1", "/mnt/a"), pod("b", "t2", "/mnt/b")],
    ],
)
def test_read_only_same_tenant_or_distinct_storage_passes(pods):
    assert spec.lint([pod_list(*pods)], "tenant").status == PASS


def test_docker_named_volume_shared_across_labels_fails():
    mounts = [{"Type": "volume", "Name": "pip", "RW": True}]
    containers = [
        {"Name": "/a", "Config": {"Labels": {"tenant": "t1"}}, "Mounts": mounts},
        {"Name": "/b", "Config": {"Labels": {"tenant": "t2"}}, "Mounts": mounts},
    ]
    assert spec.lint([containers], "tenant").status == FAIL


def test_unknown_document_is_rejected():
    with pytest.raises(spec.SpecError):
        spec.lint([{"kind": "Deployment"}], "tenant")
