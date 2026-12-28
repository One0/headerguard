"""Module for inspecting basic SSL/TLS certificate details."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlparse


@dataclass(frozen=True)
class TLSInfo:
    """Basic details about a server's TLS certificate.

    Attributes:
        hostname: Hostname whose certificate was checked.
        issuer: Certificate issuer name (e.g., Let's Encrypt).
        expires_at: Certificate expiration date in ISO format (UTC).
        days_remaining: Full days remaining until expiration.
        is_expired: Whether the certificate has already expired.
        error: Optional error message if certificate inspection failed.
    """

    hostname: str
    issuer: str | None = None
    expires_at: str | None = None
    days_remaining: int | None = None
    is_expired: bool = False
    error: str | None = None


def check_tls_certificate(url: str, timeout: float = 10.0) -> TLSInfo:
    """Fetches and inspects the TLS certificate for an HTTPS URL.

    Args:
        url: Target URL (must use the https:// scheme).
        timeout: Maximum time to wait for the connection in seconds.

    Returns:
        TLSInfo containing issuer, expiration date, or an error description.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname

    if parsed.scheme != "https" or not hostname:
        return TLSInfo(
            hostname=hostname or url,
            error="TLS certificate inspection is only available for HTTPS URLs.",
        )

    port = parsed.port or 443
    context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            # Passing server_hostname enables SNI (Server Name Indication).
            with context.wrap_socket(sock, server_hostname=hostname) as secure_sock:
                cert = secure_sock.getpeercert()

    except TimeoutError:
        return TLSInfo(
            hostname=hostname,
            error=f"Connection timed out after {timeout}s while checking TLS.",
        )
    except (ssl.SSLError, socket.gaierror, OSError) as exc:
        return TLSInfo(
            hostname=hostname,
            error=f"Failed to verify TLS certificate: {exc}",
        )

    if not cert:
        return TLSInfo(hostname=hostname, error="Server did not return certificate data.")

    issuer_data = dict(item[0] for item in cert.get("issuer", ()))
    issuer_name = issuer_data.get("organizationName") or issuer_data.get(
        "commonName", "Unknown issuer"
    )

    not_after_raw = cert.get("notAfter")
    if not not_after_raw:
        return TLSInfo(
            hostname=hostname,
            issuer=issuer_name,
            error="Certificate does not contain an expiration date (notAfter).",
        )

    expires_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    now_utc = datetime.now(tz=UTC)
    days_remaining = (expires_dt - now_utc).days

    return TLSInfo(
        hostname=hostname,
        issuer=issuer_name,
        expires_at=expires_dt.strftime("%Y-%m-%d"),
        days_remaining=days_remaining,
        is_expired=days_remaining < 0,
    )
