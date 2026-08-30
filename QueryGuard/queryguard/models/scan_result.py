"""
ScanResult dataclasses — aggregate output of a full QueryGuard scan.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

from queryguard.models.enums import Severity
from queryguard.models.finding import Finding


@dataclass
class FileScanResult:
    """Findings and metadata for a single scanned file.

    Attributes:
        path:          Absolute path to the file.
        findings:      All findings from this file (including suppressed).
        lines_scanned: Total number of source lines analysed.
        parse_errors:  Number of parse errors encountered.
        skipped:       True if this file was skipped entirely (parse failure).
    """

    path: Path
    findings: List[Finding] = field(default_factory=list)
    lines_scanned: int = 0
    parse_errors: int = 0
    skipped: bool = False

    @property
    def active_findings(self) -> List[Finding]:
        """Findings that have not been suppressed."""
        return [f for f in self.findings if not f.suppressed]

    @property
    def finding_count(self) -> int:
        return len(self.active_findings)


@dataclass
class ScanResult:
    """Aggregate results for an entire QueryGuard scan run.

    Attributes:
        scan_path:        The root path that was scanned.
        file_results:     Per-file results, keyed by absolute path string.
        queryguard_version: Version string of QueryGuard that produced this.
    """

    scan_path: Path
    file_results: Dict[str, FileScanResult] = field(default_factory=dict)
    queryguard_version: str = "0.1.0"

    # ── Aggregate accessors ────────────────────────────────────────────────

    @property
    def all_findings(self) -> List[Finding]:
        """All active (non-suppressed) findings across all files, severity-sorted."""
        findings: List[Finding] = []
        for fr in self.file_results.values():
            findings.extend(fr.active_findings)
        return sorted(findings, key=lambda f: f.severity_rank, reverse=True)

    @property
    def files_scanned(self) -> int:
        return len(self.file_results)

    @property
    def files_skipped(self) -> int:
        return sum(1 for fr in self.file_results.values() if fr.skipped)

    @property
    def total_lines(self) -> int:
        return sum(fr.lines_scanned for fr in self.file_results.values())

    @property
    def finding_count(self) -> int:
        return len(self.all_findings)

    @property
    def severity_counts(self) -> Dict[str, int]:
        """Count of active findings per severity level."""
        counts: Dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.all_findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def security_score(self) -> int:
        """Compute the 0–100 security score from the documented algorithm.

        Penalty per finding:
            CRITICAL × confidence_mult → 20 pts
            HIGH     × confidence_mult → 10 pts
            MEDIUM   × confidence_mult →  5 pts
            LOW      × confidence_mult →  2 pts
            INFO                       →  0 pts

        Confidence multipliers:
            HIGH   → 1.0
            MEDIUM → 0.7
            LOW    → 0.4

        Score = max(0, 100 − total_penalty)
        """
        from queryguard.models.enums import Confidence

        severity_weights = {
            Severity.CRITICAL: 20,
            Severity.HIGH: 10,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }
        confidence_mult = {
            Confidence.HIGH: 1.0,
            Confidence.MEDIUM: 0.7,
            Confidence.LOW: 0.4,
        }

        penalty = 0.0
        for finding in self.all_findings:
            weight = severity_weights.get(finding.severity, 0)
            mult = confidence_mult.get(finding.confidence, 1.0)
            penalty += weight * mult

        return max(0, round(100 - penalty))

    @property
    def score_label(self) -> str:
        """Human-readable label for the security score."""
        score = self.security_score
        if score >= 90:
            return "Excellent"
        if score >= 75:
            return "Good"
        if score >= 50:
            return "Fair"
        if score >= 25:
            return "Poor"
        return "Critical"

    def add_file_result(self, result: FileScanResult) -> None:
        """Register a file result into this scan.

        Args:
            result: The FileScanResult to add.
        """
        self.file_results[str(result.path)] = result

    def has_findings_above(self, min_severity: Severity) -> bool:
        """Return True if any active finding meets or exceeds *min_severity*.

        Args:
            min_severity: The threshold severity level.

        Returns:
            True if at least one qualifying finding exists.
        """
        return any(f.severity >= min_severity for f in self.all_findings)
