from __future__ import annotations

import ipaddress
import math
from typing import Any


class ManifestError(ValueError):
    """Raised when an engagement manifest is malformed or incomplete."""


def validate_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise ManifestError("manifest must be an object")
    manifest = dict(manifest)
    scope_input = manifest.get("scope")
    scope = dict(scope_input) if isinstance(scope_input, dict) else scope_input
    manifest["scope"] = scope

    if not isinstance(scope, dict):
        raise ManifestError("scope must be an object")

    cidrs = scope.get("cidrs", [])
    if not isinstance(cidrs, list) or any(not isinstance(value, str) for value in cidrs):
        raise ManifestError("scope.cidrs must be a list of CIDR strings")

    for value in cidrs:
        try:
            ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise ManifestError(f"invalid scope CIDR: {value}") from exc

    domains = scope.get("domains", [])
    if not isinstance(domains, list) or any(
        not isinstance(value, str) or not value.strip() for value in domains
    ):
        raise ManifestError("scope.domains must be a list of non-empty strings")

    window = manifest.get("window")
    if not isinstance(window, dict):
        raise ManifestError("window must be an object")
    for name in ("valid_from", "valid_until"):
        value = window.get(name)
        if (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or (isinstance(value, float) and not math.isfinite(value))
        ):
            raise ManifestError(f"window.{name} must be a timestamp")
    if window["valid_from"] > window["valid_until"]:
        raise ManifestError("window.valid_from must not be after window.valid_until")

    manifest.setdefault("active_mode", "active")
    manifest.setdefault("active_tools", ["burp.send_request"])
    manifest.setdefault("forbidden_tools", [])
    manifest.setdefault("limits", {"max_requests": 100})
    if manifest["active_mode"] not in ("active", "draft_only"):
        raise ManifestError("active_mode must be 'active' or 'draft_only'")
    if not isinstance(manifest["active_tools"], list) or any(
        not isinstance(tool, str) for tool in manifest["active_tools"]
    ):
        raise ManifestError("active_tools must be a list of tool names")
    if not isinstance(manifest["forbidden_tools"], list) or any(
        not isinstance(tool, str) for tool in manifest["forbidden_tools"]
    ):
        raise ManifestError("forbidden_tools must be a list of tool names")
    limits = manifest["limits"]
    if not isinstance(limits, dict):
        raise ManifestError("limits must be an object")
    max_requests = limits.get("max_requests")
    if (
        not isinstance(max_requests, int)
        or isinstance(max_requests, bool)
        or max_requests < 0
    ):
        raise ManifestError("limits.max_requests must be a non-negative integer")

    return manifest
