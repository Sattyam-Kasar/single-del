from __future__ import annotations

import re
from typing import Any


_SECRET_KEYS = {
    "authorization",
    "proxy_authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "x_api_key",
    "x_auth_token",
    "access_token",
    "accesstoken",
    "refresh_token",
    "refreshtoken",
    "client_secret",
    "clientsecret",
    "private_key",
    "privatekey",
    "session",
}
_HEADER_SECRET = re.compile(
    r"(?im)^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-api-key|api-key|x-auth-token)[ \t]*:[ \t]*).*$"
)
_QUERY_SECRET = re.compile(
    r"(?i)([?&](?:access_token|refresh_token|token|key|api[_-]?key|password|"
    r"secret|session|code)=)[^&#\s]*"
)
_BEARER_SECRET = re.compile(r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]+")
_JSON_SECRET = re.compile(
    r"""(?ix)(["']?(?:authorization|proxy-authorization|cookie|set-cookie|"""
    r"""password|passwd|secret|token|access_token|refresh_token|api_key|"""
    r"""apikey|client_secret|private_key|session)["']?\s*:\s*["'])"""
    r"""[^"']*(["'])"""
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


def redact_text(value: str) -> str:
    value = _PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", value)
    value = _HEADER_SECRET.sub(r"\1[REDACTED]", value)
    value = _QUERY_SECRET.sub(r"\1[REDACTED]", value)
    value = _JSON_SECRET.sub(r"\1[REDACTED]\2", value)
    return _BEARER_SECRET.sub("Bearer [REDACTED]", value)


def redact_sensitive(value: Any, *, max_string_chars: int = 250_000) -> Any:
    """Redact credential-bearing fields recursively before persistence or model input."""
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if str(key).strip().lower().replace("-", "_") in _SECRET_KEYS:
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = redact_sensitive(
                    item, max_string_chars=max_string_chars
                )
        return redacted
    if isinstance(value, list):
        return [
            redact_sensitive(item, max_string_chars=max_string_chars)
            for item in value
        ]
    if isinstance(value, str):
        value = redact_text(value)
        if len(value) > max_string_chars:
            return value[:max_string_chars] + "\n[TRUNCATED]"
        return value
    return value
