"""Unit tests for the checks.py module (no network access required)."""

from __future__ import annotations

from headerguard.checks import calculate_grade, evaluate_headers


def test_calculate_grade_boundaries() -> None:
    """Checks score boundaries for the A-F grading scale."""
    assert calculate_grade(100) == "A"
    assert calculate_grade(90) == "A"
    assert calculate_grade(89) == "B"
    assert calculate_grade(75) == "B"
    assert calculate_grade(60) == "C"
    assert calculate_grade(40) == "D"
    assert calculate_grade(39) == "F"
    assert calculate_grade(0) == "F"


def test_evaluate_headers_perfect_score() -> None:
    """A page with all recommended security headers should score 100/100 (A)."""
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
    }
    cookies = ["sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"]

    summary = evaluate_headers(headers=headers, set_cookie_headers=cookies)

    assert summary.total_score == 100
    assert summary.max_score == 100
    assert summary.grade == "A"
    assert all(result.status == "PASS" for result in summary.results)


def test_evaluate_headers_empty_returns_f() -> None:
    """Missing all headers (and no cookies) should result in grade F."""
    summary = evaluate_headers(headers={}, set_cookie_headers=[])

    # Missing Set-Cookie awards 10 points (INFO), so total is 10/100 -> F.
    assert summary.total_score == 10
    assert summary.grade == "F"


def test_evaluate_headers_is_case_insensitive() -> None:
    """HTTP header names are case-insensitive (RFC 9110)."""
    headers = {
        "strict-transport-security": "max-age=63072000",
        "x-content-type-options": "NOSNIFF",
        "x-frame-options": "sameorigin",
    }

    summary = evaluate_headers(headers=headers)
    results_by_name = {item.name: item for item in summary.results}

    assert results_by_name["Strict-Transport-Security"].status == "PASS"
    assert results_by_name["X-Content-Type-Options"].status == "PASS"
    assert results_by_name["X-Frame-Options"].status == "PASS"


def test_csp_unsafe_inline_triggers_warn() -> None:
    """Presence of 'unsafe-inline' in CSP should lower the status to WARN."""
    headers = {"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"}

    summary = evaluate_headers(headers=headers)
    csp_result = next(r for r in summary.results if r.name == "Content-Security-Policy")

    assert csp_result.status == "WARN"
    assert csp_result.score == 15


def test_cookie_name_containing_secure_is_not_false_positive() -> None:
    """A cookie named 'secure_id=1' must not be mistaken for the Secure flag."""
    cookies = ["secure_id=123; Path=/"]

    summary = evaluate_headers(headers={}, set_cookie_headers=cookies)
    cookie_result = next(r for r in summary.results if r.name == "Set-Cookie (Secure/HttpOnly)")

    assert cookie_result.status == "WARN"
    assert cookie_result.score == 0
    assert "Secure" in cookie_result.message
    assert "HttpOnly" in cookie_result.message
