"""
QueryGuard CLI — entry point for the `queryguard` command.

Commands
--------
queryguard scan [PATH]   Scan source files for SQL injection risks
queryguard --version     Show version and exit

Exit codes
----------
0   No findings at or above the configured severity threshold
1   One or more findings detected at or above the threshold
2   Scan error (bad path, unreadable files, etc.)
"""

from __future__ import annotations

import logging
import sys
from enum import Enum
from pathlib import Path
from typing import Annotated, Optional

import typer

from queryguard import __version__
from queryguard.models.enums import Severity
from queryguard.models.scan_result import ScanResult
from queryguard.reporters import HTMLReporter, JSONReporter, TerminalReporter
from queryguard.scanner.discovery import DiscoveryConfig
from queryguard.scanner.dispatcher import ScanDispatcher

# ── App ────────────────────────────────────────────────────────────────────────

app = typer.Typer(
    name="queryguard",
    help="🛡️  QueryGuard — SQL Injection Risk Scanner & Secure Query Assistant",
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)

# ── Severity enum for CLI (lowercase strings for usability) ────────────────────

class SeverityOption(str, Enum):
    critical = "critical"
    high     = "high"
    medium   = "medium"
    low      = "low"
    info     = "info"

    def to_severity(self) -> Severity:
        return Severity(self.value.upper())


class FormatOption(str, Enum):
    terminal = "terminal"
    json     = "json"
    html     = "html"


# ── Version callback ───────────────────────────────────────────────────────────

def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"QueryGuard {__version__}")
        raise typer.Exit()


# ── Main callback ─────────────────────────────────────────────────────────────

@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = None,
) -> None:
    """🛡️ QueryGuard — SQL Injection Risk Scanner & Secure Query Assistant"""
    pass


# ── scan command ───────────────────────────────────────────────────────────────


@app.command()
def scan(
    path: Annotated[
        Path,
        typer.Argument(
            help="File or directory to scan.",
            show_default=True,
        ),
    ] = Path("."),

    format: Annotated[
        FormatOption,
        typer.Option("--format", "-f", help="Output format.", show_default=True),
    ] = FormatOption.terminal,

    output: Annotated[
        Optional[Path],
        typer.Option("--output", "-o", help="Write report to this file instead of stdout."),
    ] = None,

    severity: Annotated[
        SeverityOption,
        typer.Option(
            "--severity", "-s",
            help="Minimum severity level to report.",
            show_default=True,
        ),
    ] = SeverityOption.low,

    exit_zero: Annotated[
        bool,
        typer.Option(
            "--exit-zero",
            help="Always exit with code 0, even when findings are detected. "
                 "Useful in CI to collect results without blocking the build.",
        ),
    ] = False,

    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Enable verbose logging."),
    ] = False,

    no_colour: Annotated[
        bool,
        typer.Option("--no-colour", "--no-color", help="Disable colour output."),
    ] = False,

    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = None,
) -> None:
    """Scan source files for SQL injection risks.

    Examples:

      queryguard scan .

      queryguard scan ./src --format json --output report.json

      queryguard scan ./src --severity high --exit-zero
    """
    # ── UTF-8 Windows Console Encoding ────────────────────────────────────
    if sys.platform == "win32":
        if hasattr(sys.stdout, "reconfigure"):
            try:
                sys.stdout.reconfigure(encoding="utf-8")
            except Exception:
                pass
        if hasattr(sys.stderr, "reconfigure"):
            try:
                sys.stderr.reconfigure(encoding="utf-8")
            except Exception:
                pass

    # ── Logging ────────────────────────────────────────────────────────────
    log_level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=log_level,
        format="%(levelname)s  %(name)s: %(message)s",
        stream=sys.stderr,
    )

    # ── Validate path ──────────────────────────────────────────────────────
    scan_path = path.resolve()
    if not scan_path.exists():
        typer.echo(f"Error: path does not exist: {scan_path}", err=True)
        raise typer.Exit(code=2)

    # ── Run scan ───────────────────────────────────────────────────────────
    min_sev = severity.to_severity()
    config = DiscoveryConfig()
    dispatcher = ScanDispatcher(
        discovery_config=config,
        min_severity=min_sev,
    )

    try:
        result = dispatcher.scan(scan_path)
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"Error: scan failed — {exc}", err=True)
        raise typer.Exit(code=2) from exc

    # ── Render report ──────────────────────────────────────────────────────
    _render(result, format, output, no_colour, min_sev)

    # ── Exit code ──────────────────────────────────────────────────────────
    if exit_zero:
        raise typer.Exit(code=0)

    if result.has_findings_above(min_sev):
        raise typer.Exit(code=1)

    raise typer.Exit(code=0)


# ── Report rendering ───────────────────────────────────────────────────────────

def _render(
    result: ScanResult,
    format: FormatOption,
    output: Optional[Path],
    no_colour: bool,
    min_severity: Severity,
) -> None:
    """Dispatch rendering to the correct reporter.

    Args:
        result:       Completed scan result.
        format:       Requested output format.
        output:       Optional output file path.
        no_colour:    Disable colour for terminal reporter.
        min_severity: Used for JSON filtering.
    """
    if format == FormatOption.terminal:
        _render_terminal(result, output, no_colour)
    elif format == FormatOption.json:
        _render_json(result, output, min_severity)
    elif format == FormatOption.html:
        _render_html(result, output)


def _render_terminal(
    result: ScanResult,
    output: Optional[Path],
    no_colour: bool,
) -> None:
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            reporter = TerminalReporter(output=fh, no_colour=True)
            reporter.render(result)
    else:
        reporter = TerminalReporter(no_colour=no_colour)
        reporter.render(result)


def _render_json(
    result: ScanResult,
    output: Optional[Path],
    min_severity: Optional[Severity] = None,
) -> None:
    """Render a JSON report using JSONReporter."""
    reporter = JSONReporter(output=output)
    reporter.write(result, min_severity=min_severity)
    if output:
        typer.echo(f"JSON report written to: {output}", err=True)


def _render_html(result: ScanResult, output: Optional[Path]) -> None:
    """Render an HTML report dashboard using HTMLReporter."""
    reporter = HTMLReporter(output=output)
    reporter.write(result)
    if output:
        typer.echo(f"HTML report written to: {output}", err=True)



# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app()
