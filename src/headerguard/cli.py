"""Command-line interface (CLI) for HeaderGuard."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from headerguard import __version__
from headerguard.checks import AuditSummary, evaluate_headers
from headerguard.reporter import export_to_json
from headerguard.scanner import ScanError, fetch_headers
from headerguard.tls_checker import TLSInfo, check_tls_certificate

app = typer.Typer(
    name="headerguard",
    help="Audit HTTP security headers and TLS certificates.",
    add_completion=False,
)
console = Console()


@app.callback()
def main() -> None:
    """HeaderGuard – CLI tool for auditing HTTP security headers and TLS certificates."""
    # Keeps subcommand routing (`headerguard scan <url>`) even with a single command.


def _status_style(status: str) -> str:
    """Returns a Rich style/color name for a check status."""
    styles = {
        "PASS": "bold green",
        "WARN": "bold yellow",
        "FAIL": "bold red",
        "INFO": "bold cyan",
    }
    return styles.get(status, "white")


def _grade_style(grade: str) -> str:
    """Returns a Rich style/color name for the final A-F grade."""
    styles = {
        "A": "bold green",
        "B": "green",
        "C": "yellow",
        "D": "dark_orange",
        "F": "bold red",
    }
    return styles.get(grade, "white")


def _render_headers_table(summary: AuditSummary) -> None:
    """Renders the security header audit results table in the terminal."""
    table = Table(
        title="HTTP Security Header Audit Results",
        show_header=True,
        header_style="bold magenta",
        show_lines=True,
    )
    table.add_column("Header", style="bold", width=28)
    table.add_column("Status", justify="center", width=8)
    table.add_column("Score", justify="center", width=8)
    table.add_column("Explanation / Recommendation")

    for item in summary.results:
        style = _status_style(item.status)
        table.add_row(
            item.name,
            f"[{style}]{item.status}[/{style}]",
            f"{item.score}/{item.max_score}",
            item.message,
        )

    console.print(table)


def _render_tls_panel(tls_info: TLSInfo) -> None:
    """Renders a panel displaying TLS certificate details."""
    if tls_info.error:
        console.print(
            Panel(
                f"[bold red]TLS Error:[/bold red] {tls_info.error}",
                title=f"TLS Certificate ({tls_info.hostname})",
                border_style="red",
            )
        )
        return

    days_text = f"{tls_info.days_remaining} days"
    if tls_info.is_expired:
        days_style = "bold red"
        days_text = f"EXPIRED ({days_text})"
    elif tls_info.days_remaining is not None and tls_info.days_remaining < 14:
        days_style = "bold yellow"
    else:
        days_style = "bold green"

    content = (
        f"[bold]Host:[/bold] {tls_info.hostname}\n"
        f"[bold]Issuer:[/bold] {tls_info.issuer}\n"
        f"[bold]Expires (UTC):[/bold] {tls_info.expires_at}\n"
        f"[bold]Remaining:[/bold] [{days_style}]{days_text}[/{days_style}]"
    )
    console.print(Panel(content, title="TLS Certificate Details", border_style="cyan"))


@app.command()
def scan(
    url: Annotated[
        str,
        typer.Argument(help="Full URL to scan (e.g., https://example.com)."),
    ],
    check_tls: Annotated[
        bool,
        typer.Option(
            "--check-tls",
            help="Inspect the SSL/TLS certificate issuer and expiration date.",
        ),
    ] = False,
    export: Annotated[
        str | None,
        typer.Option(
            "--export",
            help="Export report format (currently supported: json).",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Output path for the JSON report (default: headerguard_report.json).",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            help="Timeout for server responses in seconds.",
        ),
    ] = 10.0,
) -> None:
    """Scans a single URL for HTTP security headers."""
    if export is not None and export.lower() != "json":
        console.print(
            f"[bold red]Error:[/bold red] Unsupported export format '{export}'. "
            "Only 'json' is currently supported."
        )
        raise typer.Exit(code=1)

    console.print(f"[bold cyan]HeaderGuard v{__version__}[/bold cyan] – scanning: {url}\n")

    try:
        with console.status("[bold green]Fetching HTTP headers...[/bold green]"):
            scan_response = fetch_headers(url, timeout=timeout)
    except ScanError as exc:
        console.print(f"[bold red]Scan error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    summary = evaluate_headers(
        headers=scan_response.headers,
        set_cookie_headers=scan_response.set_cookie_headers,
    )

    grade_style = _grade_style(summary.grade)
    console.print(
        Panel(
            f"[bold]Final URL:[/bold] {scan_response.url}\n"
            f"[bold]HTTP Status:[/bold] {scan_response.status_code}\n"
            f"[bold]Score:[/bold] {summary.total_score}/{summary.max_score} pts  |  "
            f"[bold]Grade:[/bold] [{grade_style}]{summary.grade}[/{grade_style}]",
            title="Audit Summary",
            border_style="blue",
        )
    )

    _render_headers_table(summary)

    tls_info: TLSInfo | None = None
    if check_tls:
        with console.status("[bold green]Checking TLS certificate...[/bold green]"):
            tls_info = check_tls_certificate(scan_response.url, timeout=timeout)
        _render_tls_panel(tls_info)

    if export and export.lower() == "json":
        target_path = output or Path("headerguard_report.json")
        saved_path = export_to_json(target_path, scan_response, summary, tls_info)
        console.print(f"\n[bold green]Report saved to:[/bold green] {saved_path}")
