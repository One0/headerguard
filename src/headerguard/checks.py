"""Module responsible for evaluating HTTP security headers.

Contains audit rules based on OWASP best practices and a scoring
mechanism that calculates a final letter grade (A-F).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field


@dataclass(frozen=True)
class HeaderResult:
    """Result of checking a single security header.

    Using `frozen=True` makes the object immutable (read-only).
    In auditing tools, this prevents accidental mutation of an
    already computed result elsewhere in the codebase.

    Attributes:
        name: Name of the inspected header (e.g., "Strict-Transport-Security").
        status: Evaluation status ("PASS", "WARN", "FAIL", or "INFO").
        score: Points awarded for this header.
        max_score: Maximum possible points for this header.
        value: Raw header value returned by the server (or None).
        message: Brief explanation of why the check matters.
    """

    name: str
    status: str
    score: int
    max_score: int
    value: str | None
    message: str


@dataclass(frozen=True)
class AuditSummary:
    """Summary of the complete header audit for a single URL.

    Attributes:
        total_score: Total points earned (0-100).
        max_score: Maximum possible score (100).
        grade: Final letter grade ("A", "B", "C", "D", or "F").
        results: List of detailed results for each inspected header.
    """

    total_score: int
    max_score: int
    grade: str
    results: list[HeaderResult] = field(default_factory=list)


def calculate_grade(score: int, max_score: int = 100) -> str:
    """Converts a numeric score into a letter grade on an A-F scale.

    Args:
        score: Earned points.
        max_score: Maximum possible points. Defaults to 100.

    Returns:
        Letter grade: "A", "B", "C", "D", or "F".
    """
    if max_score <= 0:
        return "F"

    percentage = (score / max_score) * 100

    if percentage >= 90:
        return "A"
    if percentage >= 75:
        return "B"
    if percentage >= 60:
        return "C"
    if percentage >= 40:
        return "D"
    return "F"


def _check_hsts(value: str | None) -> HeaderResult:
    """Evaluates the Strict-Transport-Security (HSTS) header."""
    max_score = 25
    name = "Strict-Transport-Security"

    if not value:
        return HeaderResult(
            name=name,
            status="FAIL",
            score=0,
            max_score=max_score,
            value=None,
            message=(
                "Missing HSTS header. Without it, a browser may connect over plain HTTP "
                "on the first visit, exposing users to SSL Stripping / Man-in-the-Middle attacks."
            ),
        )

    lower_val = value.lower()
    if "max-age=" in lower_val:
        return HeaderResult(
            name=name,
            status="PASS",
            score=max_score,
            max_score=max_score,
            value=value,
            message="HSTS header is present and enforces HTTPS connections.",
        )

    return HeaderResult(
        name=name,
        status="WARN",
        score=10,
        max_score=max_score,
        value=value,
        message="HSTS is set, but it is missing the required 'max-age' directive.",
    )


def _check_csp(value: str | None) -> HeaderResult:
    """Evaluates the Content-Security-Policy (CSP) header."""
    max_score = 25
    name = "Content-Security-Policy"

    if not value:
        return HeaderResult(
            name=name,
            status="FAIL",
            score=0,
            max_score=max_score,
            value=None,
            message=(
                "Missing CSP header. This is a primary defense against XSS (Cross-Site Scripting) "
                "and unauthorized script injection from external origins."
            ),
        )

    lower_val = value.lower()
    if "'unsafe-inline'" in lower_val or "'unsafe-eval'" in lower_val:
        return HeaderResult(
            name=name,
            status="WARN",
            score=15,
            max_score=max_score,
            value=value,
            message=(
                "CSP is present, but contains 'unsafe-inline' or 'unsafe-eval', "
                "which weakens protection against XSS attacks."
            ),
        )

    return HeaderResult(
        name=name,
        status="PASS",
        score=max_score,
        max_score=max_score,
        value=value,
        message="CSP header is configured without obvious weaknesses.",
    )


def _check_x_content_type_options(value: str | None) -> HeaderResult:
    """Evaluates the X-Content-Type-Options header."""
    max_score = 15
    name = "X-Content-Type-Options"

    if not value:
        return HeaderResult(
            name=name,
            status="FAIL",
            score=0,
            max_score=max_score,
            value=None,
            message=(
                "Missing header. Without 'nosniff', browsers may guess the MIME type "
                "(MIME sniffing) and execute disguised files as JavaScript."
            ),
        )

    if value.strip().lower() == "nosniff":
        return HeaderResult(
            name=name,
            status="PASS",
            score=max_score,
            max_score=max_score,
            value=value,
            message="'nosniff' is set – browsers will not sniff MIME types.",
        )

    return HeaderResult(
        name=name,
        status="WARN",
        score=5,
        max_score=max_score,
        value=value,
        message="Unexpected header value. The only recommended value is 'nosniff'.",
    )


def _check_x_frame_options(value: str | None) -> HeaderResult:
    """Evaluates the X-Frame-Options header."""
    max_score = 15
    name = "X-Frame-Options"

    if not value:
        return HeaderResult(
            name=name,
            status="FAIL",
            score=0,
            max_score=max_score,
            value=None,
            message=(
                "Missing header. The page may be vulnerable to Clickjacking "
                "(embedding it in an invisible <iframe> on an attacker-controlled site)."
            ),
        )

    upper_val = value.strip().upper()
    if upper_val in {"DENY", "SAMEORIGIN"}:
        return HeaderResult(
            name=name,
            status="PASS",
            score=max_score,
            max_score=max_score,
            value=value,
            message=f"Clickjacking protection is active ({upper_val}).",
        )

    return HeaderResult(
        name=name,
        status="WARN",
        score=5,
        max_score=max_score,
        value=value,
        message="Header is present, but recommended values are 'DENY' or 'SAMEORIGIN'.",
    )


def _check_referrer_policy(value: str | None) -> HeaderResult:
    """Evaluates the Referrer-Policy header."""
    max_score = 10
    name = "Referrer-Policy"

    safe_policies = {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }

    if not value:
        return HeaderResult(
            name=name,
            status="FAIL",
            score=0,
            max_score=max_score,
            value=None,
            message=(
                "Missing header. Full URLs (sometimes containing tokens in query parameters) "
                "may leak to external sites via the Referer header."
            ),
        )

    lower_val = value.strip().lower()
    if lower_val in safe_policies:
        return HeaderResult(
            name=name,
            status="PASS",
            score=max_score,
            max_score=max_score,
            value=value,
            message="A safe Referrer-Policy limits URL leakage.",
        )

    return HeaderResult(
        name=name,
        status="WARN",
        score=5,
        max_score=max_score,
        value=value,
        message=(
            f"Policy '{value}' may expose too much information. "
            "Consider 'strict-origin-when-cross-origin' or 'no-referrer'."
        ),
    )


def _check_cookies(set_cookie_headers: Sequence[str]) -> HeaderResult:
    """Checks security flags (Secure, HttpOnly) on Set-Cookie headers.

    Args:
        set_cookie_headers: List of all raw Set-Cookie headers returned by
            the server (a single header name can appear multiple times).

    Returns:
        HeaderResult evaluating the cookie security attributes.
    """
    max_score = 10
    name = "Set-Cookie (Secure/HttpOnly)"

    if not set_cookie_headers:
        return HeaderResult(
            name=name,
            status="INFO",
            score=max_score,
            max_score=max_score,
            value=None,
            message="No cookies were sent by the server (no Set-Cookie headers).",
        )

    missing_secure = 0
    missing_httponly = 0

    for cookie in set_cookie_headers:
        # Split on semicolons so attributes are inspected separately
        # instead of matching substrings inside the cookie name or value.
        parts = [part.strip().lower() for part in cookie.split(";")]
        attributes = set(parts[1:])

        if "secure" not in attributes:
            missing_secure += 1
        if "httponly" not in attributes:
            missing_httponly += 1

    if missing_secure == 0 and missing_httponly == 0:
        return HeaderResult(
            name=name,
            status="PASS",
            score=max_score,
            max_score=max_score,
            value=f"Cookies checked: {len(set_cookie_headers)}",
            message="All cookies have both Secure and HttpOnly flags set.",
        )

    issues = []
    if missing_secure > 0:
        issues.append(f"missing 'Secure' in {missing_secure}")
    if missing_httponly > 0:
        issues.append(f"missing 'HttpOnly' in {missing_httponly}")

    return HeaderResult(
        name=name,
        status="WARN",
        score=0,
        max_score=max_score,
        value=f"Cookies checked: {len(set_cookie_headers)}",
        message=(
            f"Flag issues: {', '.join(issues)}. "
            "Missing 'Secure' risks transmitting cookies over plain HTTP, while missing "
            "'HttpOnly' allows session theft via JavaScript (e.g., during an XSS attack)."
        ),
    )


def evaluate_headers(
    headers: Mapping[str, str],
    set_cookie_headers: Sequence[str] = (),
) -> AuditSummary:
    """Runs a complete audit of HTTP security headers.

    Args:
        headers: Mapping of HTTP response headers.
        set_cookie_headers: Sequence of raw Set-Cookie headers (servers may
            return multiple Set-Cookie headers in a single response).

    Returns:
        AuditSummary containing the score, letter grade (A-F), and detailed results.
    """
    # Normalize header names to lowercase since HTTP header names are case-insensitive (RFC 9110).
    normalized = {k.lower(): v for k, v in headers.items()}

    results = [
        _check_hsts(normalized.get("strict-transport-security")),
        _check_csp(normalized.get("content-security-policy")),
        _check_x_content_type_options(normalized.get("x-content-type-options")),
        _check_x_frame_options(normalized.get("x-frame-options")),
        _check_referrer_policy(normalized.get("referrer-policy")),
        _check_cookies(set_cookie_headers),
    ]

    total_score = sum(r.score for r in results)
    max_score = sum(r.max_score for r in results)
    grade = calculate_grade(total_score, max_score)

    return AuditSummary(
        total_score=total_score,
        max_score=max_score,
        grade=grade,
        results=results,
    )
