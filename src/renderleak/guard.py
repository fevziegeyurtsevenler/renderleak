"""renderleak only talks to this machine."""

from __future__ import annotations

from urllib.parse import urlsplit

LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})


class RemoteTarget(ValueError):
    pass


def is_loopback_host(host: str | None) -> bool:
    return (host or "").lower() in LOOPBACK


def check_target(url: str) -> str:
    """Return the address unchanged if it is a page on this machine, raise RemoteTarget if not.

    There is no switch to turn this off. Only the three literal names are accepted: no other
    spelling of a loopback address, no user name in the address, no control characters.
    """
    if any(ord(c) <= 32 or c == "\\" for c in url):
        raise RemoteTarget("the address contains a space, a control character or a backslash")
    try:
        parts = urlsplit(url)
        host, _port = parts.hostname, parts.port
    except ValueError as exc:
        raise RemoteTarget(f"cannot read the address: {exc}") from None
    if parts.scheme not in ("http", "https"):
        raise RemoteTarget("the address must start with http:// or https://")
    if "@" in parts.netloc:
        raise RemoteTarget("the address must not contain a user name")
    if not is_loopback_host(host):
        raise RemoteTarget(
            f"'{host}' is not this machine. renderleak only tests pages on localhost, 127.0.0.1 or [::1]; run your app locally."
        )
    return url
