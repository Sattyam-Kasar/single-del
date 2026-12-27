from __future__ import annotations

from urllib.parse import urlsplit


class LocalEndpointError(ValueError):
    pass


def validate_local_http_url(url: str, *, allow_path: bool = True) -> str:
    """Accept only loopback HTTP(S) endpoints and reject URL credential/query tricks."""
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise LocalEndpointError("endpoint must use http or https")
    if not parsed.hostname:
        raise LocalEndpointError("endpoint must include a loopback host")
    if parsed.username is not None or parsed.password is not None:
        raise LocalEndpointError("endpoint must not include URL credentials")
    if parsed.query or parsed.fragment:
        raise LocalEndpointError("endpoint must not include a query or fragment")
    if not allow_path and parsed.path not in ("", "/"):
        raise LocalEndpointError("endpoint must be a base URL without a path")

    host = parsed.hostname.lower()
    if host != "localhost":
        try:
            import ipaddress

            if not ipaddress.ip_address(host).is_loopback:
                raise LocalEndpointError("endpoint host must be loopback")
        except ValueError as exc:
            raise LocalEndpointError("endpoint host must be loopback") from exc
    try:
        parsed.port
    except ValueError as exc:
        raise LocalEndpointError("endpoint contains an invalid port") from exc
    return url
