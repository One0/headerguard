"""Module responsible for exporting audit reports to JSON."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from headerguard import __version__
from headerguard.checks import AuditSummary
from headerguard.scanner import ScanResponse
from headerguard.tls_checker import TLSInfo


def export_to_json(
    output_path: Path,
    scan_response: ScanResponse,
    summary: AuditSummary,
    tls_info: TLSInfo | None = None,
) -> Path:
    """Writes the full audit result to a JSON file.

    Args:
        output_path: Destination path for the JSON file.
        scan_response: Raw response returned by the scanner.
        summary: Evaluated security header summary.
        tls_info: Optional TLS certificate details.

    Returns:
        Path pointing to the saved report file.
    """
    report_data: dict[str, object] = {
        "tool": "HeaderGuard",
        "version": __version__,
        "scanned_at": datetime.now(tz=UTC).isoformat(),
        "target_url": scan_response.url,
        "http_status": scan_response.status_code,
        "summary": {
            "total_score": summary.total_score,
            "max_score": summary.max_score,
            "grade": summary.grade,
        },
        "headers": [asdict(result) for result in summary.results],
        "tls": asdict(tls_info) if tls_info is not None else None,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=2, ensure_ascii=False)

    return output_path
