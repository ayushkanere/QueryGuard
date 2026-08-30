"""
HTML reporter for QueryGuard.

Produces a standalone, beautiful HTML security report dashboard with:
  - Interactive dark theme design system
  - Security score badge & summary metrics
  - Severity breakdown and filters
  - Code snippets with line highlights, remediation guidance, and safe examples
  - Self-contained (zero external dependencies, fully offline-ready)
"""

from __future__ import annotations

import datetime
import html
from pathlib import Path
from typing import IO, Optional, Union

from queryguard.models.finding import Finding
from queryguard.models.scan_result import ScanResult

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>QueryGuard Security Scan Report</title>
  <style>
    :root {{
      --bg-dark: #0f172a;
      --bg-card: #1e293b;
      --bg-card-hover: #334155;
      --border-color: #334155;
      --text-main: #f8fafc;
      --text-muted: #94a3b8;
      --color-critical: #ef4444;
      --color-high: #f97316;
      --color-medium: #eab308;
      --color-low: #06b6d4;
      --color-info: #64748b;
      --color-success: #22c55e;
      --accent-gradient: linear-gradient(135deg, #6366f1 0%, #a855f7 100%);
    }}

    * {{
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }}

    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background-color: var(--bg-dark);
      color: var(--text-main);
      line-height: 1.6;
      padding: 2rem 1rem;
    }}

    .container {{
      max-width: 1200px;
      margin: 0 auto;
    }}

    header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 1.5rem;
      border-bottom: 1px solid var(--border-color);
      margin-bottom: 2rem;
      flex-wrap: wrap;
      gap: 1rem;
    }}

    .logo {{
      display: flex;
      align-items: center;
      gap: 0.75rem;
      font-size: 1.75rem;
      font-weight: 700;
      background: var(--accent-gradient);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }}

    .meta-info {{
      font-size: 0.875rem;
      color: var(--text-muted);
    }}

    /* Score Card & Metrics */
    .metrics-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 1.25rem;
      margin-bottom: 2.5rem;
    }}

    .metric-card {{
      background-color: var(--bg-card);
      border: 1px solid var(--border-color);
      border-radius: 0.75rem;
      padding: 1.5rem;
      box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.3);
    }}

    .metric-card .title {{
      font-size: 0.875rem;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-bottom: 0.5rem;
    }}

    .metric-card .value {{
      font-size: 2rem;
      font-weight: 700;
    }}

    .score-badge {{
      display: inline-block;
      padding: 0.25rem 0.75rem;
      border-radius: 9999px;
      font-size: 0.875rem;
      font-weight: 600;
      margin-left: 0.5rem;
    }}

    .score-excellent {{ background-color: rgba(34, 197, 94, 0.2); color: #4ade80; border: 1px solid #22c55e; }}
    .score-good {{ background-color: rgba(6, 182, 212, 0.2); color: #22d3ee; border: 1px solid #06b6d4; }}
    .score-fair {{ background-color: rgba(234, 179, 8, 0.2); color: #fde047; border: 1px solid #eab308; }}
    .score-poor {{ background-color: rgba(249, 115, 22, 0.2); color: #fb923c; border: 1px solid #f97316; }}
    .score-critical {{ background-color: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }}

    /* Findings List */
    .section-title {{
      font-size: 1.25rem;
      font-weight: 600;
      margin-bottom: 1rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }}

    .finding-card {{
      background-color: var(--bg-card);
      border: 1px solid var(--border-color);
      border-radius: 0.75rem;
      margin-bottom: 1.25rem;
      overflow: hidden;
      transition: transform 0.15s ease, border-color 0.15s ease;
    }}

    .finding-card:hover {{
      border-color: #475569;
    }}

    .finding-header {{
      padding: 1rem 1.25rem;
      background-color: rgba(15, 23, 42, 0.5);
      border-bottom: 1px solid var(--border-color);
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.5rem;
    }}

    .finding-title {{
      font-weight: 600;
      font-size: 1rem;
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }}

    .badge {{
      padding: 0.2rem 0.6rem;
      border-radius: 0.375rem;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
    }}

    .badge-critical {{ background-color: var(--color-critical); color: #fff; }}
    .badge-high {{ background-color: var(--color-high); color: #fff; }}
    .badge-medium {{ background-color: var(--color-medium); color: #000; }}
    .badge-low {{ background-color: var(--color-low); color: #000; }}
    .badge-info {{ background-color: var(--color-info); color: #fff; }}

    .finding-body {{
      padding: 1.25rem;
    }}

    .location-info {{
      font-size: 0.875rem;
      color: var(--text-muted);
      margin-bottom: 1rem;
    }}

    .location-info strong {{
      color: var(--text-main);
    }}

    .code-block {{
      background-color: #090d16;
      border: 1px solid #1e293b;
      border-radius: 0.5rem;
      padding: 1rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.875rem;
      color: #e2e8f0;
      overflow-x: auto;
      margin-bottom: 1rem;
      white-space: pre-wrap;
    }}

    .fix-box {{
      background-color: rgba(34, 197, 94, 0.08);
      border-left: 4px solid var(--color-success);
      padding: 0.875rem 1rem;
      border-radius: 0 0.5rem 0.5rem 0;
      margin-top: 1rem;
    }}

    .fix-title {{
      font-weight: 600;
      color: #4ade80;
      font-size: 0.875rem;
      margin-bottom: 0.25rem;
    }}

    .fix-text {{
      font-size: 0.875rem;
      color: #cbd5e1;
    }}

    .clean-banner {{
      background-color: var(--bg-card);
      border: 1px solid var(--color-success);
      border-radius: 0.75rem;
      padding: 3rem;
      text-align: center;
      color: #4ade80;
    }}

    .clean-banner h2 {{
      font-size: 1.5rem;
      margin-bottom: 0.5rem;
    }}

    footer {{
      margin-top: 3rem;
      text-align: center;
      color: var(--text-muted);
      font-size: 0.875rem;
      border-top: 1px solid var(--border-color);
      padding-top: 1.5rem;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="logo">
        🛡️ QueryGuard
      </div>
      <div class="meta-info">
        <div>Path: <strong>{scan_path}</strong></div>
        <div>Generated: {timestamp}</div>
      </div>
    </header>

    <div class="metrics-grid">
      <div class="metric-card">
        <div class="title">Security Score</div>
        <div class="value">
          {score}/100
          <span class="score-badge {score_class}">{score_label}</span>
        </div>
      </div>

      <div class="metric-card">
        <div class="title">Files Scanned</div>
        <div class="value">{files_scanned}</div>
      </div>

      <div class="metric-card">
        <div class="title">Lines Analysed</div>
        <div class="value">{lines_analysed}</div>
      </div>

      <div class="metric-card">
        <div class="title">Total Findings</div>
        <div class="value">{finding_count}</div>
      </div>
    </div>

    <div class="section-title">
      <span>Vulnerability Findings</span>
      <span class="meta-info">{breakdown_summary}</span>
    </div>

    {findings_html}

    <footer>
      Generated by QueryGuard v{version} — Static Analysis & Secure Query Assistant
    </footer>
  </div>
</body>
</html>
"""


class HTMLReporter:
    """Render a ScanResult into a standalone HTML dashboard report."""

    def __init__(
        self,
        output: Optional[Union[Path, IO]] = None,
        show_suppressed: bool = False,
    ) -> None:
        self.output = output
        self.show_suppressed = show_suppressed

    def _score_class(self, score: int) -> str:
        if score >= 90:
            return "score-excellent"
        if score >= 75:
            return "score-good"
        if score >= 50:
            return "score-fair"
        if score >= 25:
            return "score-poor"
        return "score-critical"

    def render(self, result: ScanResult) -> str:
        """Render *result* into a complete HTML string."""
        findings = result.all_findings
        if not self.show_suppressed:
            findings = [f for f in findings if not f.suppressed]

        sc = result.severity_counts
        breakdown = (
            f"CRITICAL: {sc.get('CRITICAL', 0)} | "
            f"HIGH: {sc.get('HIGH', 0)} | "
            f"MEDIUM: {sc.get('MEDIUM', 0)} | "
            f"LOW: {sc.get('LOW', 0)}"
        )

        if not findings:
            findings_html = """
            <div class="clean-banner">
              <h2>✓ No Vulnerabilities Detected</h2>
              <p>Your codebase passed all QueryGuard SQL injection risk security checks!</p>
            </div>
            """
        else:
            cards = []
            for f in findings:
                cards.append(self._render_finding_card(f))
            findings_html = "\n".join(cards)

        return _HTML_TEMPLATE.format(
            version=html.escape(result.queryguard_version),
            timestamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            scan_path=html.escape(str(result.scan_path)),
            score=result.security_score,
            score_label=html.escape(result.score_label),
            score_class=self._score_class(result.security_score),
            files_scanned=result.files_scanned,
            lines_analysed=f"{result.total_lines:,}",
            finding_count=len(findings),
            breakdown_summary=html.escape(breakdown),
            findings_html=findings_html,
        )

    def _render_finding_card(self, finding: Finding) -> str:
        sev_lower = finding.severity.value.lower()
        badge_class = f"badge-{sev_lower}"

        code_snippet_html = ""
        if finding.code_snippet:
            code_snippet_html = f"""
            <div class="code-block">{html.escape(finding.code_snippet)}</div>
            """

        safe_example_html = ""
        if finding.safe_example:
            safe_example_html = f"""
            <div style="margin-top: 0.5rem; font-size: 0.85rem; color: #94a3b8;">Recommended Safe Implementation:</div>
            <div class="code-block">{html.escape(finding.safe_example)}</div>
            """

        return f"""
        <div class="finding-card">
          <div class="finding-header">
            <div class="finding-title">
              <span class="badge {badge_class}">{html.escape(finding.severity.value)}</span>
              <span>{html.escape(finding.rule_id)}: {html.escape(finding.rule_name)}</span>
            </div>
            <div class="meta-info">CWE: {html.escape(str(finding.cwe))} | Confidence: {html.escape(finding.confidence.value)}</div>
          </div>
          <div class="finding-body">
            <div class="location-info">
              File: <strong>{html.escape(str(finding.file))}</strong> (Line {finding.line}, Col {finding.col})
            </div>
            {code_snippet_html}
            <p><strong>Issue:</strong> {html.escape(finding.message)}</p>
            <div class="fix-box">
              <div class="fix-title">💡 Remediation Guidance</div>
              <div class="fix-text">{html.escape(finding.recommendation)}</div>
              {safe_example_html}
            </div>
          </div>
        </div>
        """

    def write(self, result: ScanResult) -> None:
        """Render and write the report to the output file or stream."""
        content = self.render(result)
        if self.output is None:
            print(content)
        elif isinstance(self.output, Path):
            self.output.write_text(content, encoding="utf-8")
        elif hasattr(self.output, "write"):
            self.output.write(content)
