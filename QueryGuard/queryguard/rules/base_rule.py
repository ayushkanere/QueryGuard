"""
Abstract base class for all QueryGuard security rules.

Every rule receives a SQLConstruction and a TaintResult, decides whether
the pattern is a problem, and optionally returns a Finding.

Adding a new rule
-----------------
1. Create ``queryguard/rules/QG_SQL_NNN.py``
2. Subclass ``BaseRule``
3. Implement ``check()``
4. Register it in ``queryguard/rules/registry.py``

That's it — no other file needs touching.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from queryguard.analysis.input_tracker import TaintResult
from queryguard.analysis.sql_detector import SQLConstruction
from queryguard.models.enums import Confidence, Severity, TaintLevel
from queryguard.models.finding import Finding

# ── Severity × Confidence downgrade matrix ─────────────────────────────────────
#
# When a rule fires with HIGH severity but only MEDIUM confidence, the final
# reported severity is downgraded one level.  This is the single authoritative
# implementation of the matrix documented in the design.
#
# Matrix rows = rule severity, columns = confidence
# Value = final reported severity
_SEVERITY_MATRIX: dict[tuple[Severity, Confidence], Severity] = {
    (Severity.CRITICAL, Confidence.HIGH):   Severity.CRITICAL,
    (Severity.CRITICAL, Confidence.MEDIUM): Severity.HIGH,
    (Severity.CRITICAL, Confidence.LOW):    Severity.MEDIUM,
    (Severity.HIGH,     Confidence.HIGH):   Severity.HIGH,
    (Severity.HIGH,     Confidence.MEDIUM): Severity.HIGH,
    (Severity.HIGH,     Confidence.LOW):    Severity.MEDIUM,
    (Severity.MEDIUM,   Confidence.HIGH):   Severity.MEDIUM,
    (Severity.MEDIUM,   Confidence.MEDIUM): Severity.MEDIUM,
    (Severity.MEDIUM,   Confidence.LOW):    Severity.LOW,
    (Severity.LOW,      Confidence.HIGH):   Severity.LOW,
    (Severity.LOW,      Confidence.MEDIUM): Severity.LOW,
    (Severity.LOW,      Confidence.LOW):    Severity.INFO,
    (Severity.INFO,     Confidence.HIGH):   Severity.INFO,
    (Severity.INFO,     Confidence.MEDIUM): Severity.INFO,
    (Severity.INFO,     Confidence.LOW):    Severity.INFO,
}


def apply_severity_matrix(rule_severity: Severity, confidence: Confidence) -> Severity:
    """Return the effective severity after applying the Severity × Confidence matrix.

    Args:
        rule_severity: The severity the rule itself declares.
        confidence:    The confidence of this specific finding.

    Returns:
        The effective severity to report.
    """
    return _SEVERITY_MATRIX.get((rule_severity, confidence), rule_severity)


def taint_to_confidence(taint_level: TaintLevel) -> Confidence:
    """Map a TaintLevel to the closest Confidence value.

    Args:
        taint_level: The taint classification from FlowAnalyzer.

    Returns:
        The corresponding Confidence level.
    """
    return {
        TaintLevel.CONFIRMED: Confidence.HIGH,
        TaintLevel.POTENTIAL: Confidence.MEDIUM,
        TaintLevel.UNKNOWN:   Confidence.LOW,
        TaintLevel.CLEAN:     Confidence.LOW,
    }[taint_level]


class BaseRule(ABC):
    """Abstract base for all QueryGuard rules.

    Subclasses implement :meth:`check` and declare class-level metadata.

    Class attributes (define in every subclass):
        rule_id:      Unique rule identifier (``QG-SQL-001``).
        rule_name:    Short descriptive name.
        description:  One-sentence description of what the rule detects.
        cwe:          CWE reference (``CWE-89``).
        base_severity: The severity this rule assigns before matrix adjustment.
    """

    rule_id: str = ""
    rule_name: str = ""
    description: str = ""
    cwe: str = "CWE-89"
    base_severity: Severity = Severity.HIGH

    @abstractmethod
    def check(
        self,
        construction: SQLConstruction,
        taint_result: TaintResult,
        source_path: Path,
        code_snippet: str,
    ) -> Optional[Finding]:
        """Evaluate one SQL construction site.

        Args:
            construction:  The SQL construction site from SQLDetector.
            taint_result:  The taint classification from FlowAnalyzer.
            source_path:   Absolute path to the source file.
            code_snippet:  The offending source line(s) for the report.

        Returns:
            A :class:`~queryguard.models.finding.Finding` if this rule fires,
            or ``None`` if the pattern is not a problem for this rule.
        """
        ...

    # ── Helper ─────────────────────────────────────────────────────────────

    def _make_finding(
        self,
        construction: SQLConstruction,
        taint_result: TaintResult,
        source_path: Path,
        code_snippet: str,
        confidence: Confidence,
        message: str,
        recommendation: str,
        safe_example: str = "",
    ) -> Finding:
        """Build a Finding, applying the Severity × Confidence matrix.

        Args:
            construction:   The SQL construction site.
            taint_result:   The taint classification.
            source_path:    Path to the source file.
            code_snippet:   The offending source line.
            confidence:     Confidence for this specific occurrence.
            message:        Explanation of the risk.
            recommendation: How to fix it.
            safe_example:   Optional safe code example.

        Returns:
            A fully-populated Finding.
        """
        effective_severity = apply_severity_matrix(self.base_severity, confidence)

        taint_source = None
        taint_source_line = None
        if taint_result.tainted_vars:
            v = taint_result.tainted_vars[0]
            taint_source = v.source_type
            taint_source_line = v.line

        return Finding(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            severity=effective_severity,
            confidence=confidence,
            cwe=self.cwe,
            file=source_path,
            line=construction.line,
            col=construction.col,
            construction_type=construction.construction_type,
            taint_level=taint_result.level,
            taint_source=taint_source,
            taint_source_line=taint_source_line,
            code_snippet=code_snippet,
            message=message,
            recommendation=recommendation,
            safe_example=safe_example,
        )
