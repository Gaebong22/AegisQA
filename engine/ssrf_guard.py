"""Security-by-Design SSRF & Target Allowlist Guard.

Prevents AegisQA active probing tools and MCP servers from attacking
unauthorized external hosts or cloud metadata endpoints (e.g. 169.254.169.254).
By default, ONLY loopback hosts (`127.0.0.1`, `localhost`, `::1`) are permitted
unless explicitly added to `AEGIS_ALLOW_HOSTS` in Self-Hosted mode.
"""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlparse

DEFAULT_ALLOW_HOSTS = {"127.0.0.1", "localhost", "::1"}
BLOCKED_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "100.100.100.200"}


class SSRFViolationError(ValueError):
    """Raised when a target URL violates the AegisQA SSRF allowlist policy."""


def get_allowed_hosts() -> set[str]:
    raw = os.getenv("AEGIS_ALLOW_HOSTS", "").strip()
    if not raw:
        return set(DEFAULT_ALLOW_HOSTS)
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def validate_target_url(url: str, allowed_hosts: set[str] | None = None) -> str:
    """Validate that `url` uses http/https and points strictly to an allowlisted host."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise SSRFViolationError(f"Unsupported URL scheme: {parsed.scheme!r}")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFViolationError("Target URL must include a valid hostname")

    if hostname in BLOCKED_METADATA_HOSTS:
        raise SSRFViolationError(f"Blocked cloud metadata host: {hostname}")

    # Block link-local IP ranges (e.g., 169.254.0.0/16, fe80::/10) unconditionally.
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if ip_obj.is_link_local or ip_obj.is_multicast:
            raise SSRFViolationError(f"Blocked link-local/multicast IP address: {hostname}")
    except ValueError:
        pass  # DNS hostname, checked against allowlist below

    allow = allowed_hosts if allowed_hosts is not None else get_allowed_hosts()
    if hostname not in allow:
        raise SSRFViolationError(
            f"Host {hostname!r} is not in AEGIS_ALLOW_HOSTS ({sorted(allow)}). "
            "Active probing is restricted to allowlisted sandbox/self-hosted targets."
        )

    return url.rstrip("/")
