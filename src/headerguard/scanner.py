"""Network module responsible for URL validation and fetching HTTP headers."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

import httpx


class ScanError(Exception):
    """Domain exception for URL validation or network communication errors.

    Using a dedicated exception allows the CLI layer to catch expected
    failures in one place and print user-friendly error messages.
    """


@dataclass(frozen=True)
class ScanResponse:
    """Raw server response returned during a scan.

    Attributes:
        url: Final URL after following redirects.
        status_code: HTTP status code (e.g., 200, 301, 404).
        headers: Dictionary of HTTP headers (single values).
        set_cookie_headers: List of all raw Set-Cookie headers.
    """

    url: str
    status_code: int
    headers: dict[str, str]
    set_cookie_headers: list[str]


def validate_url(raw_url: str) -> str:
    """Validates and trims a URL provided by the user.

    Args:
        raw_url: Input string from the command line.

    Returns:
        Validated URL string.

    Raises:
        ScanError: If the URL uses an unsupported scheme or lacks a hostname.
    """
    cleaned = raw_url.strip()
    if not cleaned:
        raise ScanError("URL cannot be empty.")

    parsed = urlparse(cleaned)

    # Allow only http and https schemes as a basic input validation measure.
    if parsed.scheme not in {"http", "https"}:
        raise ScanError(
            f"Unsupported scheme '{parsed.scheme or 'none'}'. "
            "Use a full URL starting with http:// or https://."
        )

    if not parsed.netloc:
        raise ScanError("URL must include a valid hostname (e.g., https://example.com).")

    return cleaned


def fetch_headers(url: str, timeout: float = 10.0) -> ScanResponse:
    """Sends a GET request to the target URL and returns its response headers.

    Args:
        url: Target URL.
        timeout: Maximum time to wait for a response in seconds. Defaults to 10.0.

    Returns:
        ScanResponse with the final URL, status code, and headers.

    Raises:
        ScanError: On validation errors, timeouts, DNS errors, or connection failures.
    """
    valid_url = validate_url(url)
    request_headers = {"User-Agent": "HeaderGuard/0.1.0 (Security Header Auditor)"}

    try:
        # Using a context manager ensures the underlying connection pool is closed cleanly.
        with httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            headers=request_headers,
            verify=True,
        ) as client:
            response = client.get(valid_url)

    except httpx.TimeoutException as exc:
        raise ScanError(
            f"Request timed out after {timeout}s while connecting to {valid_url}."
        ) from exc
    except httpx.ConnectError as exc:
        raise ScanError(
            f"Failed to connect to {valid_url}. "
            "Check the hostname (DNS), network connectivity, or TLS certificate."
        ) from exc
    except httpx.RequestError as exc:
        raise ScanError(f"HTTP request failed: {exc}") from exc

    # Use get_list() to capture all Set-Cookie headers instead of overwriting duplicates.
    set_cookie_list = response.headers.get_list("set-cookie")

    return ScanResponse(
        url=str(response.url),
        status_code=response.status_code,
        headers=dict(response.headers),
        set_cookie_headers=set_cookie_list,
    )
