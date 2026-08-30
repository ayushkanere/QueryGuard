"""
Finding dataclass — one detected security issue.

A Finding is the final output of the analysis pipeline.  It contains
everything a reporter needs: location, severity, confidence, rule metadata,
code snippet, taint information, and a fix recommendation.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from queryguard.models.enums import (
    Confidence,
    Severity,
    SQLConstructionType,
    TaintLevel,
)


@dataclass
class Finding:
    """A single SQL-injection risk detected by QueryGuard.

    Attributes:
        rule_id:           Rule identifier, e.g. ``QG-SQL-001``.
        rule_name:         Short human-readable rule name.
        severity:          Final severity after Severity × Confidence matrix.
        confidence:        Confidence level of this finding.
        cwe:               CWE reference string, e.g. ``CWE-89``.
        file:              Absolute path to the affected source file.
        line:              1-indexed line number of the construction.
        col:               Column offset.
        construction_type: How the SQL string is built (CONCAT, FSTRING, …).
        taint_level:       Taint classification (CONFIRMED, POTENTIAL, …).
        taint_source:      Human-readable description of the taint origin.
        taint_source_line: Line number where the taint source was assigned.
        code_snippet:      The offending source line(s).
        message:           Explanation of why this is a risk.
        recommendation:    How to fix it.
        safe_example:      A safe code snippet demonstrating the fix.
        suppressed:        True if this finding was suppressed by a rule or
                           ignore configuration.
        suppression_reason: Why the finding was suppressed (if suppressed).
    """

    rule_id: str
    rule_name: str
    severity: Severity
    confidence: Confidence
    cwe: str
    file: Path
    line: int
    col: int
    construction_type: SQLConstructionType
    taint_level: TaintLevel
    message: str
    recommendation: str

    # Optional fields with defaults
    taint_source: Optional[str] = None
    taint_source_line: Optional[int] = None
    code_snippet: str = ""
    safe_example: str = ""
    suppressed: bool = False
    suppression_reason: str = ""

    @property
    def location(self) -> str:
        """Return a short ``file:line`` location string for display."""
        return f"{self.file.name}:{self.line}"

    @property
    def severity_rank(self) -> int:
        """Numeric rank for sorting (higher = more severe)."""
        _order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return _order.get(self.severity, 0)

    def to_dict(self) -> dict:
        """Serialise to a plain dict for JSON output."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "cwe": self.cwe,
            "file": str(self.file),
            "line": self.line,
            "col": self.col,
            "construction_type": self.construction_type.value,
            "taint_level": self.taint_level.value,
            "taint_source": self.taint_source,
            "taint_source_line": self.taint_source_line,
            "code_snippet": self.code_snippet,
            "message": self.message,
            "recommendation": self.recommendation,
            "safe_example": self.safe_example,
            "suppressed": self.suppressed,
            "suppression_reason": self.suppression_reason,
        }
