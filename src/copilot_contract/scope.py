from __future__ import annotations

import ipaddress

from .destination import Destination, normalize_host


class ScopeDenied(ValueError):
    def __init__(self, detail: str):
        super().__init__(detail)
        self.code = "SCOPE_DENIED"
        self.detail = detail


def check_scope(scope: dict, destination: Destination) -> None:
    host = normalize_host(destination.host)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    cidrs = scope.get("cidrs", [])
    if address is not None:
        allowed = any(address in ipaddress.ip_network(cidr, strict=True) for cidr in cidrs)
        if not allowed:
            raise ScopeDenied(f"IP is outside engagement scope: {host}")
        return
    domains = [normalize_host(domain) for domain in scope.get("domains", [])]
    if not any(host == domain or host.endswith("." + domain) for domain in domains):
        raise ScopeDenied(f"hostname is outside engagement scope: {host}")
