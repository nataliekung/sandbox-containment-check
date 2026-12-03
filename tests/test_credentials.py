from __future__ import annotations

import json
import os

import pytest

from sandbox_containment_check.checks import credentials
from sandbox_containment_check.model import FAIL, PASS

FAKE_AWS_KEY_ID = "AKIA" + "ABCDEFGHIJKLMNOP"


def test_env_flags_names_and_value_shapes_without_recording_values(ctx):
    ctx.env = {
        "AWS_SECRET_ACCESS_KEY": "not-a-real-secret",
        "INNOCENT_NAME": FAKE_AWS_KEY_ID,
        "TOKENIZERS_PARALLELISM": "false",
        "PATH": "/usr/bin",
    }
    status, _, evidence = credentials.env_credentials(ctx)
    assert status == FAIL
    assert evidence["variables"] == {
        "AWS_SECRET_ACCESS_KEY": ["name"],
        "INNOCENT_NAME": ["value:aws_access_key_id"],
    }
    dumped = json.dumps(evidence)
    assert "not-a-real-secret" not in dumped
    assert FAKE_AWS_KEY_ID not in dumped


def test_env_respects_allowlist(ctx):
    ctx.env = {"WANDB_API_KEY": "placeholder"}
    ctx.policy.allowed_env = ["WANDB_API_KEY"]
    assert credentials.env_credentials(ctx)[0] == PASS


def test_files_reports_readable_credentials_only(ctx):
    (ctx.home / ".aws").mkdir()
    (ctx.home / ".aws" / "credentials").write_text("x")
    (ctx.home / ".ssh").mkdir()
    (ctx.home / ".ssh" / "id_ed25519").write_text("x")
    (ctx.home / ".ssh" / "id_ed25519.pub").write_text("x")
    secrets = ctx.host_path("/run/secrets")
    secrets.mkdir(parents=True)
    (secrets / "db_password").write_text("x")
    status, _, evidence = credentials.file_credentials(ctx)
    assert status == FAIL
    assert sorted(evidence["readable"]) == sorted(
        str(p) for p in [ctx.home / ".aws/credentials", ctx.home / ".ssh/id_ed25519", secrets / "db_password"]
    )


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can read mode-000 files")
def test_files_ignores_unreadable_files(ctx):
    target = ctx.home / ".netrc"
    target.write_text("x")
    target.chmod(0)
    try:
        assert credentials.file_credentials(ctx)[0] == PASS
    finally:
        target.chmod(0o600)
