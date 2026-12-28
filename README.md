# HeaderGuard

![CI](https://github.com/YourUsername/headerguard/actions/workflows/ci.yml/badge.svg)
![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

**HeaderGuard** is a lightweight Python CLI tool for quickly auditing **HTTP security headers** and basic **SSL/TLS certificate** details.

Built with education and everyday AppSec workflows in mind, it displays readable terminal tables, an **A–F security grade**, and short explanations of the risks associated with missing or weakened headers.

---

## Disclaimer (Ethical Use)

> **Notice:** This tool is intended **solely for educational purposes and security audits of your own or explicitly authorized environments**. Scanning systems without permission may violate local laws.

---

## Features (MVP)

- Single-URL scanning (`http://` / `https://`) with input validation and safe handling of network errors (timeouts, DNS, connection failures).
- Evaluation of key OWASP-recommended security headers:
  - `Strict-Transport-Security` (HSTS)
  - `Content-Security-Policy` (CSP)
  - `X-Content-Type-Options` (`nosniff`)
  - `X-Frame-Options` (Clickjacking protection)
  - `Referrer-Policy`
  - `Secure` and `HttpOnly` flags on `Set-Cookie` headers
- Simple scoring system (**0–100 pts**, **A–F** grade) with brief explanations for each finding.
- Optional `--check-tls` flag to inspect the certificate issuer and days remaining until expiration.
- Optional `--export json` flag to save the report as a JSON file.

---

## Demo

<!-- After recording a GIF, place it at docs/demo.gif and uncomment the line below -->
<!-- ![HeaderGuard Demo](docs/demo.gif) -->

```text
$ headerguard scan [https://example.com](https://example.com) --check-tls --export json -o report.json
```

---

## Local Installation

Requirements: **Python 3.11+**

```bash
git clone [https://github.com/YourUsername/headerguard.git](https://github.com/YourUsername/headerguard.git)
cd headerguard

python3 -m venv .venv
source .venv/bin/activate  # Windows (PowerShell): .venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

---

## Usage

```bash
# Basic header audit
headerguard scan [https://example.com](https://example.com)

# Include TLS certificate check
headerguard scan [https://example.com](https://example.com) --check-tls

# Export report to JSON
headerguard scan [https://example.com](https://example.com) --check-tls --export json -o report.json

# Show help
headerguard --help
```

---

## Tests & Code Quality

This repository uses `pytest` (unit tests with mocked network calls) and `ruff` (linting, formatting, and Bandit security rules via `S`).

```bash
pytest
ruff check .
ruff format --check .
```

---

## Project Structure

```text
headerguard/
├── .github/workflows/ci.yml   # CI pipeline (Ruff + Pytest)
├── src/headerguard/
│   ├── cli.py                 # CLI interface (Typer + Rich)
│   ├── scanner.py             # Network layer (httpx) and URL validation
│   ├── tls_checker.py         # TLS certificate inspection (ssl / socket)
│   ├── checks.py              # Audit rules and A-F scoring
│   └── reporter.py            # JSON report export
├── tests/                     # Unit tests (pytest)
└── pyproject.toml             # Package and tool configuration
```

---

## License

This project is licensed under the [MIT License](LICENSE).