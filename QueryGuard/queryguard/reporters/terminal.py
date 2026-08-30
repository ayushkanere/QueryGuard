"""
Rich-powered terminal reporter for QueryGuard.

Produces a colour-coded, structured terminal report including:
  - Header banner
  - Security score with colour badge
  - Summary table (files, lines, findings, severity counts)
  - Per-finding panels with code snippet, recommendation, and safe example
  - Footer with tip about other report formats
"""

from __future__ import annotations

import sys
from typing import IO, Optional

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table

from queryguard.models.enums import Confidence, Severity
from queryguard.models.finding import Finding
from queryguard.models.scan_result import ScanResult

# Severity → Rich colour name
_SEVERITY_COLOURS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH:     "red",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "cyan",
    Severity.INFO:     "dim",
}

_CONFIDENCE_COLOURS = {
    Confidence.HIGH:   "green",
    Confidence.MEDIUM: "yellow",
    Confidence.LOW:    "dim",
}


def _score_colour(score: int) -> str:
    if score >= 90:
        return "bold green"
    if score >= 75:
        return "green"
    if score >= 50:
        return "yellow"
    if score >= 25:
        return "red"
    return "bold red"


class TerminalReporter:
    """Render a ScanResult to the terminal using Rich."""

    def __init__(
        self,
        output: Optional[IO] = None,
        show_suppressed: bool = False,
        no_colour: bool = False,
    ) -> None:
        """Initialise the terminal reporter.

        Args:
            output:          File-like object to write to. Defaults to stdout.
            show_suppressed: If True, include suppressed findings.
            no_colour:       Disable colour output (for CI / file output).
        """
        self._console = Console(
            file=output or sys.stdout,
            highlight=False,
            no_color=no_colour,
        )
        self._show_suppressed = show_suppressed

    def render(self, result: ScanResult) -> None:
        """Render *result* to the terminal.

        Args:
            result: The completed ScanResult to display.
        """
        con = self._console

        # ── Header ────────────────────────────────────────────────────────
        con.print()
        con.print(Rule(
            "[bold white]QueryGuard[/] [dim]— SQL Injection Risk Scanner[/]",
            style="blue"
        ))
        con.print()

        # ── Score ──────────────────────────────────────────────────────────
        score = result.security_score
        score_col = _score_colour(score)
        label = result.score_label
        con.print(
            f"  Security Score: [{score_col}]{score}/100[/]  "
            f"[dim]{label}[/]"
        )
        con.print()

        # ── Summary table ──────────────────────────────────────────────────
        table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
        table.add_column("Metric", style="dim")
        table.add_column("Value", style="bold")

        sc = result.severity_counts
        table.add_row("Files scanned",   str(result.files_scanned))
        table.add_row("Lines analysed",  f"{result.total_lines:,}")
        table.add_row("Findings",        str(result.finding_count))
        table.add_row(
            "Breakdown",
            f"[bold red]{sc.get('CRITICAL',0)} CRITICAL[/]  "
            f"[red]{sc.get('HIGH',0)} HIGH[/]  "
            f"[yellow]{sc.get('MEDIUM',0)} MEDIUM[/]  "
            f"[cyan]{sc.get('LOW',0)} LOW[/]"
        )
        con.print(table)

        if result.finding_count == 0:
            con.print(
                "  [bold green]✓ No findings detected.[/] "
                "Your code looks clean!\n"
            )
            return

        # ── Per-finding panels ─────────────────────────────────────────────
        findings = result.all_findings
        if not self._show_suppressed:
            findings = [f for f in findings if not f.suppressed]

        con.print(Rule("[dim]Findings[/]", style="dim"))
        con.print()

        for finding in findings:
            self._render_finding(finding)

        # ── Footer ─────────────────────────────────────────────────────────
        con.print(Rule(style="dim"))
        con.print(
            "[dim]Tip: use [bold]--format json[/] or [bold]--format html[/] "
            "for machine-readable / dashboard reports.[/]\n"
        )

    def _render_finding(self, finding: Finding) -> None:
        """Render a single Finding panel.

        Args:
            finding: The finding to display.
        """
        con = self._console
        sev_col = _SEVERITY_COLOURS.get(finding.severity, "white")
        conf_col = _CONFIDENCE_COLOURS.get(finding.confidence, "white")

        # Panel title: [SEVERITY] RULE_ID — Rule Name
        title = (
            f"[{sev_col}][{finding.severity.value}][/]  "
            f"[bold]{finding.rule_id}[/]  "
            f"[dim]{finding.rule_name}[/]"
        )

        # Body content
        lines: list[str] = []

        # Location
        lines.append(
            f"[dim]File:[/]  [bold]{finding.file}[/]  "
            f"[dim]Line:[/] [bold]{finding.line}[/]  "
            f"[dim]Col:[/] {finding.col}"
        )

        # Taint info
        lines.append(
            f"[dim]Taint:[/] [{conf_col}]{finding.taint_level.value}[/]  "
            f"[dim]Confidence:[/] [{conf_col}]{finding.confidence.value}[/]  "
            f"[dim]CWE:[/] {finding.cwe}"
        )

        # Taint source
        if finding.taint_source:
            lines.append(
                f"[dim]Source:[/] [yellow]{finding.taint_source}[/] "
                f"[dim](line {finding.taint_source_line})[/]"
            )

        lines.append("")

        # Code snippet
        if finding.code_snippet:
            lines.append("[dim]Code:[/]")
            lines.append(f"  [bold white on grey23] {finding.code_snippet} [/]")
            lines.append("")

        # Message
        lines.append(f"[dim]Issue:[/] {finding.message}")
        lines.append("")

        # Recommendation
        lines.append(f"[dim]Fix:[/] [green]{finding.recommendation}[/]")

        # Safe example
        if finding.safe_example:
            lines.append("")
            lines.append("[dim]Example:[/]")
            for ex_line in finding.safe_example.splitlines():
                lines.append(f"  [dim]{ex_line}[/]")

        body = "\n".join(lines)

        con.print(Panel(
            body,
            title=title,
            title_align="left",
            border_style=sev_col,
            padding=(1, 2),
        ))
        con.print()
