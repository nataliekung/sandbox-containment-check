"""Importing this package registers every in-sandbox check."""

from sandbox_containment_check.checks import credentials, filesystem, kernel, network

__all__ = ["credentials", "filesystem", "kernel", "network"]
