"""
Rule registry — loads all rules and dispatches them against SQL constructions.

The registry is the single orchestrator between analysis (SQLDetector +
FlowAnalyzer) and reporting (Finding objects).

Design: rules are applied in priority order. When QG-SQL-005 fires (confirmed
taint), lower-priority structural rules (001-004) are suppressed for the same
construction to avoid duplicate findings on the same line.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional

from queryguard.analysis.input_tracker import TaintResult
from queryguard.analysis.sql_detector import SQLConstruction
from queryguard.models.finding import Finding
from queryguard.rules.base_rule import BaseRule

# Import all rules
from queryguard.rules.QG_SQL_001 import SQLConcatenationRule
from queryguard.rules.QG_SQL_002 import SQLFStringRule
from queryguard.rules.QG_SQL_003 import SQLFormatRule
from queryguard.rules.QG_SQL_004 import SQLPercentFormatRule
from queryguard.rules.QG_SQL_005 import UserInputToSQLRule
from queryguard.rules.QG_SQL_006 import DynamicSQLUnknownOriginRule

logger = logging.getLogger(__name__)

# ── Rule ordering ──────────────────────────────────────────────────────────────
# Rules are checked in this order.  QG-SQL-005 (confirmed taint) runs first
# so that when it fires, we can skip the structural rules for the same site.
# QG-SQL-006 (unknown origin) runs last as a catch-all.

_ALL_RULES: List[BaseRule] = [
    UserInputToSQLRule(),         # QG-SQL-005 — highest priority (confirmed taint)
    SQLConcatenationRule(),       # QG-SQL-001
    SQLFStringRule(),             # QG-SQL-002
    SQLFormatRule(),              # QG-SQL-003
    SQLPercentFormatRule(),       # QG-SQL-004
    DynamicSQLUnknownOriginRule(), # QG-SQL-006 — catch-all
]

# IDs of "high priority" rules: when one of these fires, don't also report
# lower-priority rules for the same construction site.
_PRIORITY_RULE_IDS = frozenset({"QG-SQL-005"})


class RuleRegistry:
    """Apply registered rules to SQL construction + taint pairs.

    Usage::

        registry = RuleRegistry()
        findings = registry.apply_all(constructions, taint_results, path, parse_result)
    """

    def __init__(self, rules: Optional[List[BaseRule]] = None) -> None:
        """Initialise with a specific rule list or the default set.

        Args:
            rules: Rules to use. Defaults to all built-in rules if None.
        """
        self._rules: List[BaseRule] = rules if rules is not None else list(_ALL_RULES)

    @property
    def rule_ids(self) -> List[str]:
        """IDs of all loaded rules."""
        return [r.rule_id for r in self._rules]

    def apply_all(
        self,
        constructions: List[SQLConstruction],
        taint_results: List[TaintResult],
        source_path: Path,
        source_lines: List[str],
    ) -> List[Finding]:
        """Apply all rules to every (construction, taint_result) pair.

        Args:
            constructions:  SQL construction sites from SQLDetector.
            taint_results:  Taint classifications from FlowAnalyzer, in the
                            same order as *constructions*.
            source_path:    Absolute path to the source file.
            source_lines:   Source file lines (1-indexed via lines[line-1]).

        Returns:
            All findings produced, severity-sorted (highest first).
        """
        findings: List[Finding] = []

        for construction, taint_result in zip(constructions, taint_results):
            snippet = self._get_snippet(construction.line, source_lines)
            site_findings = self._apply_to_site(
                construction, taint_result, source_path, snippet
            )
            findings.extend(site_findings)

        # Sort: severity DESC, then line ASC
        findings.sort(key=lambda f: (-f.severity_rank, f.line))
        return findings

    # ── Private ────────────────────────────────────────────────────────────

    def _apply_to_site(
        self,
        construction: SQLConstruction,
        taint_result: TaintResult,
        source_path: Path,
        snippet: str,
    ) -> List[Finding]:
        """Apply rules to a single construction site.

        Deduplication logic: if a high-priority rule (QG-SQL-005) fires,
        skip structural rules to avoid flooding the report with duplicate
        findings on the same construction.

        Args:
            construction: A single SQL construction site.
            taint_result: Its taint classification.
            source_path:  Path to the source file.
            snippet:      The source code snippet string.

        Returns:
            Findings for this site (0 to N).
        """
        site_findings: List[Finding] = []
        priority_fired = False

        for rule in self._rules:
            try:
                finding = rule.check(
                    construction=construction,
                    taint_result=taint_result,
                    source_path=source_path,
                    code_snippet=snippet,
                )
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "Rule %s raised an unexpected error on %s:%s — %s",
                    rule.rule_id,
                    source_path.name,
                    construction.line,
                    exc,
                )
                continue

            if finding is None:
                continue

            if rule.rule_id in _PRIORITY_RULE_IDS:
                priority_fired = True
                site_findings.append(finding)
            elif not priority_fired:
                site_findings.append(finding)

        return site_findings

    @staticmethod
    def _get_snippet(lineno: int, source_lines: List[str]) -> str:
        """Return the source line at *lineno* for use in reports.

        Args:
            lineno:       1-indexed line number.
            source_lines: All source lines of the file.

        Returns:
            The stripped source line, or empty string if out of range.
        """
        if lineno < 1 or lineno > len(source_lines):
            return ""
        return source_lines[lineno - 1].rstrip("\n")
