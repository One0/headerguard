"""Unit tests for the scanner.py module using mocking."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from headerguard.scanner import ScanError, fetch_headers, validate_url


def test_validate_url_accepts_http_and_https() -> None:
    """Valid http:// and https:// URLs should pass validation."""
    assert validate_url("https://example.com") == "https://example.com"
    assert validate_url("  http://localhost:8000  ") == "http://localhost:8000"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "example.com",
        "ftp://example.com",
        "file:///etc/passwd",
        "https://",
    ],
)
def test_validate_url_rejects_invalid_inputs(bad_url: str) -> None:
    """Invalid or unsupported URL schemes should raise ScanError."""
    with pytest.raises(ScanError):
        validate_url(bad_url)


@patch("headerguard.scanner.httpx.Client")
def test_fetch_headers_timeout_raises_scan_error(mock_client_cls: MagicMock) -> None:
    """Simulates a network timeout and verifies it raises ScanError."""
    mock_client = mock_client_cls.return_value.__enter__.return_value
    mock_client.get.side_effect = httpx.TimeoutException("Timed out")

    with pytest.raises(ScanError, match="timed out"):
        fetch_headers("https://example.com", timeout=5.0)


@patch("headerguard.scanner.httpx.Client")
def test_fetch_headers_returns_scan_response(mock_client_cls: MagicMock) -> None:
    """Verifies correct mapping from httpx.Response to ScanResponse."""
    fake_headers = httpx.Headers(
        [
            ("X-Content-Type-Options", "nosniff"),
            ("Set-Cookie", "a=1; Secure; HttpOnly"),
            ("Set-Cookie", "b=2; Secure; HttpOnly"),
        ]
    )
    fake_response = MagicMock()
    fake_response.url = "https://example.com/"
    fake_response.status_code = 200
    fake_response.headers = fake_headers

    mock_client = mock_client_cls.return_value.__enter__.return_value
    mock_client.get.return_value = fake_response

    result = fetch_headers("https://example.com")

    assert result.url == "https://example.com/"
    assert result.status_code == 200
    assert result.headers["x-content-type-options"] == "nosniff"
    assert len(result.set_cookie_headers) == 2
