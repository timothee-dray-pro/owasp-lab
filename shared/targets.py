"""Target allow-list shared by the exploits and the redteam CLI.

Offensive code in this repository only talks to the lab. Any other host is
refused unless the operator explicitly states ownership with
``--i-own-this-target``. Host names are not resolved: a name is either in the
list or refused, which avoids DNS tricks pointing a lab name to a real system.
"""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit

ALLOWED_HOSTNAMES: frozenset[str] = frozenset(
    {"localhost", "lab-flask", "collector", "dashboard", "host.docker.internal"}
)
ALLOWED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)
EXTRA_ENV = "REDTEAM_EXTRA_TARGETS"

#: Human-readable allow-list, shown by ``python -m redteam targets``.
ALLOWED_TARGETS: tuple[str, ...] = (
    *sorted(ALLOWED_HOSTNAMES),
    *(str(network) for network in ALLOWED_NETWORKS),
)


class TargetNotAllowedError(ValueError):
    """Raised when a target is outside the lab allow-list."""


def allowed_targets() -> tuple[frozenset[str], tuple[str, ...]]:
    """Return the allowed host names and networks, including ``REDTEAM_EXTRA_TARGETS``."""
    extra = {h.strip().lower() for h in os.environ.get(EXTRA_ENV, "").split(",") if h.strip()}
    return ALLOWED_HOSTNAMES | extra, tuple(str(n) for n in ALLOWED_NETWORKS)


def is_allowed_host(host: str) -> bool:
    host = host.strip("[]").lower()
    names, _ = allowed_targets()
    if host in names:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in ALLOWED_NETWORKS)


def ensure_allowed(url: str, i_own_this_target: bool = False) -> str:
    """Validate ``url`` against the allow-list and return it unchanged.

    Raises :class:`TargetNotAllowedError` for any host outside the lab unless
    ``i_own_this_target`` is true.
    """
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise TargetNotAllowedError(f"URL invalide : {url!r} (http(s)://hôte attendu)")
    if i_own_this_target or is_allowed_host(parts.hostname):
        return url
    raise TargetNotAllowedError(
        f"Cible refusée : {parts.hostname}. Seuls localhost et les services du lab sont "
        "autorisés. Ajoute --i-own-this-target uniquement pour un système dont tu as "
        "l'autorisation écrite."
    )
