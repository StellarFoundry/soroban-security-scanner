"""Validation of the API base URL."""

from __future__ import annotations

from urllib.parse import urlsplit

from .errors import InvalidBaseUrlError

MAX_URL_LENGTH = 2048
_UNSAFE_CHARS = frozenset(
    [chr(code) for code in range(0x00, 0x20)] + [chr(0x7F)]
)
_UNSAFE_WHITESPACE = frozenset(" \t\r\n\v\f")


def _has_unsafe_chars(value: str) -> bool:
    return any(ch in _UNSAFE_WHITESPACE or ch in _UNSAFE_CHARS for ch in value)


def _is_loopback(hostname: str) -> bool:
    host = hostname.lower()
    if host in ("localhost", "::1"):
        return True
    parts = host.split(".")
    return (
        len(parts) == 4
        and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)
        and parts[0] == "127"
    )


def validate_base_url(value: object) -> str:
    """Validate an API base URL and return its normalized form.

    Accepted: ``https`` URLs, plus plain ``http`` for loopback hosts only
    (local mock servers). Rejected: other schemes, embedded credentials, query
    strings, fragments, whitespace/control characters, backslashes, and URLs
    over 2048 characters. Error messages never include the URL, so a secret
    pasted into it by mistake cannot leak into logs.
    """
    if not isinstance(value, str):
        raise InvalidBaseUrlError("base URL must be a string")
    raw = value.strip()
    if not raw:
        raise InvalidBaseUrlError("base URL must not be empty")
    if len(raw) > MAX_URL_LENGTH:
        raise InvalidBaseUrlError("base URL is too long")
    if _has_unsafe_chars(raw):
        raise InvalidBaseUrlError(
            "base URL must not contain whitespace or control characters"
        )
    if "?" in raw or "#" in raw:
        raise InvalidBaseUrlError(
            "base URL must not contain a query string or fragment"
        )
    if "\\" in raw:
        raise InvalidBaseUrlError("base URL must not contain backslashes")

    try:
        parts = urlsplit(raw)
    except ValueError:
        raise InvalidBaseUrlError(
            "base URL is not a valid absolute URL"
        ) from None

    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise InvalidBaseUrlError("base URL must use https")

    hostname = parts.hostname
    if not hostname:
        raise InvalidBaseUrlError("base URL is not a valid absolute URL")
    if scheme == "http" and not _is_loopback(hostname):
        raise InvalidBaseUrlError(
            "base URL must use https (http is allowed only for loopback hosts)"
        )
    if parts.username is not None or parts.password is not None:
        raise InvalidBaseUrlError("base URL must not embed credentials")

    try:
        port = parts.port
    except ValueError:
        raise InvalidBaseUrlError(
            "base URL is not a valid absolute URL"
        ) from None
    if port is not None and not (1 <= port <= 65535):
        raise InvalidBaseUrlError("base URL is not a valid absolute URL")

    host = f"[{hostname}]" if ":" in hostname else hostname
    port_part = ""
    if port is not None and not (
        (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    ):
        port_part = f":{port}"

    path = parts.path.rstrip("/")
    return f"{scheme}://{host}{port_part}{path}"
