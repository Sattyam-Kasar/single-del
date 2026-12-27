from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass


class DestinationRejected(ValueError):
    pass


@dataclass(frozen=True)
class Destination:
    scheme: str
    host: str
    port: int
    raw_path: str


_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")


def normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if not host or len(host) > 253:
        raise DestinationRejected("invalid destination host")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        if not _HOST_LABEL.fullmatch(host):
            raise DestinationRejected("invalid destination host")
        labels = host.split(".")
        if any(len(label) > 63 for label in labels):
            raise DestinationRejected("invalid destination host")
        return host


def parse_destination(scheme: str, request: bytes) -> Destination:
    if scheme not in ("http", "https"):
        raise DestinationRejected("unsupported destination scheme")
    try:
        text = request.decode("latin-1")
    except UnicodeDecodeError as exc:
        raise DestinationRejected("request bytes are not latin-1 decodable") from exc
    lines = text.split("\r\n", 1)
    if len(lines) != 2:
        raise DestinationRejected("request must use CRLF request line termination")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise DestinationRejected("request line must contain method, target, and version")
    method, target, version = parts
    if not re.fullmatch(r"[A-Z]+", method) or not version.startswith("HTTP/"):
        raise DestinationRejected("invalid HTTP request line")
    if not target.startswith("/"):
        raise DestinationRejected("origin-form request target required")

    headers = lines[1].split("\r\n\r\n", 1)[0].split("\r\n")
    host = None
    for line in headers:
        if ":" not in line:
            raise DestinationRejected("malformed request header")
        name, value = line.split(":", 1)
        if name.lower() == "host":
            if host is not None:
                raise DestinationRejected("duplicate Host header")
            host = value.strip()
    if host is None:
        raise DestinationRejected("Host header required")

    if host.startswith("["):
        close = host.find("]")
        if close < 0:
            raise DestinationRejected("invalid bracketed host")
        host_name = host[1:close]
        remainder = host[close + 1:]
        port_text = remainder[1:] if remainder.startswith(":") else None
    else:
        if host.count(":") > 1:
            raise DestinationRejected("IPv6 host must be bracketed")
        if ":" in host:
            host_name, port_text = host.rsplit(":", 1)
        else:
            host_name, port_text = host, None
    host_name = normalize_host(host_name)
    if port_text is not None:
        try:
            port = int(port_text)
        except ValueError as exc:
            raise DestinationRejected("invalid destination port") from exc
        if not 1 <= port <= 65535:
            raise DestinationRejected("destination port out of range")
    else:
        port = 443 if scheme == "https" else 80
    return Destination(scheme, host_name, port, target)
