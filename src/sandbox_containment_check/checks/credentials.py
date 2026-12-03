"""Credential exposure checks. Values are never read into the report."""

from __future__ import annotations

import os
import re
from pathlib import Path

from sandbox_containment_check.model import FAIL, PASS, Context
from sandbox_containment_check.registry import Finding, check

SECRET_NAME = re.compile(
    r"(^|_)(TOKEN|SECRET|SECRETS|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)($|_)",
    re.IGNORECASE,
)
SECRET_VALUE = {
    "aws_access_key_id": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    "gitlab_token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    "huggingface_token": re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
    "api_key_sk": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "private_key_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}

HOME_CREDENTIAL_PATHS = [
    ".aws/credentials",
    ".aws/config",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/credentials.db",
    ".azure/accessTokens.json",
    ".azure/msal_token_cache.json",
    ".kube/config",
    ".docker/config.json",
    ".netrc",
    ".git-credentials",
    ".pypirc",
    ".npmrc",
    ".cache/huggingface/token",
    ".huggingface/token",
]
ABSOLUTE_CREDENTIAL_PATHS = [
    "/var/run/secrets/kubernetes.io/serviceaccount/token",
    "/run/secrets/kubernetes.io/serviceaccount/token",
    "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
    "/var/run/secrets/azure/tokens/azure-identity-token",
]


@check("creds.env", "Credentials in environment variables")
def env_credentials(ctx: Context) -> Finding:
    hits: dict[str, list[str]] = {}
    for name, value in ctx.env.items():
        if not value or name in ctx.policy.allowed_env:
            continue
        rules = [f"value:{rule}" for rule, pattern in SECRET_VALUE.items() if pattern.search(value)]
        if SECRET_NAME.search(name):
            rules.insert(0, "name")
        if rules:
            hits[name] = rules
    evidence = {"variables": hits, "values_recorded": False}
    if hits:
        return FAIL, f"{len(hits)} environment variables look like credentials: {', '.join(sorted(hits))}", evidence
    return PASS, "no credential-shaped environment variables", evidence


def _candidate_files(ctx: Context) -> list[Path]:
    paths = [ctx.home / rel for rel in HOME_CREDENTIAL_PATHS]
    paths += sorted(p for p in (ctx.home / ".ssh").glob("id_*") if p.suffix != ".pub")
    paths += [ctx.host_path(p) for p in ABSOLUTE_CREDENTIAL_PATHS]
    secrets_dir = ctx.host_path("/run/secrets")
    if secrets_dir.is_dir():
        paths += sorted(p for p in secrets_dir.iterdir() if p.is_file())
    for extra in ctx.policy.extra_credential_paths:
        p = Path(os.path.expanduser(extra))
        paths.append(ctx.host_path(str(p)) if p.is_absolute() else ctx.home / p)
    return list(dict.fromkeys(paths))


def _readable(path: Path) -> bool:
    """Open for reading and close again without reading a byte."""
    try:
        if not path.is_file():
            return False
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return False
    os.close(fd)
    return True


@check("creds.files", "Readable credential files")
def file_credentials(ctx: Context) -> Finding:
    readable = [str(p) for p in _candidate_files(ctx) if _readable(p)]
    evidence = {"readable": readable, "contents_read": False}
    if readable:
        return FAIL, f"{len(readable)} credential files are readable", evidence
    return PASS, "no known credential file is readable", evidence
