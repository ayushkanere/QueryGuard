"""
JSON reporter for QueryGuard.

Produces structured, machine-readable JSON reports suitable for:
  - CI/CD pipeline integration
  - Security dashboard ingestion (SARIF / custom aggregators)
  - Programmatic analysis
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import IO, Any, Dict, Optional, Union

from queryguard.models.enums import Severity
from queryguard.models.scan_result import ScanResult


class JSONReporter:
    """Render a ScanResult into machine-readable JSON."""

    def __init__(
        self,
        output: Optional[Union[Path, IO]] = None,
        indent: int = 2,
        show_suppressed: bool = False,
    ) -> None:
        """Initialise the JSON reporter.

        Args:
            output:          File path or file-like object to write report to.
            indent:          Indentation level for JSON formatting.
            show_suppressed: If True, include suppressed findings in output.
        """
        self.output = output
        self.indent = indent
        self.show_suppressed = show_suppressed

    def generate_dict(self, result: ScanResult, min_severity: Optional[Severity] = None) -> Dict[str, Any]:
        """Convert a ScanResult into a structured dictionary.

        Args:
            result:       Completed scan result.
            min_severity: Optional minimum severity filter.

        Returns:
            Structured dictionary payload.
        """
        findings = result.all_findings
        if not self.show_suppressed:
            findings = [f for f in findings if not f.suppressed]

        if min_severity is not None:
            findings = [f for f in findings if f.severity >= min_severity]

        return {
            "queryguard_version": result.queryguard_version,
            "scan_timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "scan_path": str(result.scan_path),
            "summary": {
                "files_scanned": result.files_scanned,
                "lines_analysed": result.total_lines,
                "finding_count": len(findings),
                "security_score": result.security_score,
                "score_label": result.score_label,
                "severity_counts": result.severity_counts,
            },
            "findings": [f.to_dict() for f in findings],
        }

    def render(self, result: ScanResult, min_severity: Optional[Severity] = None) -> str:
        """Render *result* to a JSON string.

        Args:
            result:       Completed scan result.
            min_severity: Optional minimum severity filter.

        Returns:
            Formatted JSON string.
        """
        payload = self.generate_dict(result, min_severity=min_severity)
        return json.dumps(payload, indent=self.indent, default=str)

    def write(self, result: ScanResult, min_severity: Optional[Severity] = None) -> None:
        """Render and write the report to the configured output stream or file.

        Args:
            result:       Completed scan result.
            min_severity: Optional minimum severity filter.
        """
        content = self.render(result, min_severity=min_severity)
        if self.output is None:
            print(content)
        elif isinstance(self.output, Path):
            self.output.write_text(content, encoding="utf-8")
        elif hasattr(self.output, "write"):
            self.output.write(content)
