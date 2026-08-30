"""
QG-SQL-002: SQL f-string Interpolation

Detects SQL queries constructed via Python f-strings with dynamic parts.

Vulnerable:
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)

Safe:
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from queryguard.analysis.input_tracker import TaintResult
from queryguard.analysis.sql_detector import SQLConstruction
from queryguard.models.enums import Severity, SQLConstructionType, TaintLevel
from queryguard.models.finding import Finding
from queryguard.rules.base_rule import BaseRule, taint_to_confidence


class SQLFStringRule(BaseRule):
    rule_id = "QG-SQL-002"
    rule_name = "SQL f-string Interpolation"
    description = (
        "SQL query constructed using a Python f-string with dynamic interpolation. "
        "F-strings are never parameterised queries; any interpolated variable can "
        "introduce SQL injection risk."
    )
    cwe = "CWE-89"
    base_severity = Severity.HIGH

    def check(
        self,
        construction: SQLConstruction,
        taint_result: TaintResult,
        source_path: Path,
        code_snippet: str,
    ) -> Optional[Finding]:
        if construction.construction_type != SQLConstructionType.FSTRING:
            return None

        # f-strings are inherently dynamic — never truly CLEAN
        if taint_result.level == TaintLevel.CLEAN:
            return None

        confidence = taint_to_confidence(taint_result.level)

        return self._make_finding(
            construction=construction,
            taint_result=taint_result,
            source_path=source_path,
            code_snippet=code_snippet,
            confidence=confidence,
            message=(
                "SQL query is constructed using an f-string. F-strings perform "
                "direct string interpolation and are never equivalent to database "
                "parameterised queries. Any variable interpolated into the SQL "
                "string can be manipulated by an attacker."
            ),
            recommendation=(
                "Never use f-strings to build SQL queries. Use parameterised queries "
                "with placeholders (%s, ?, :name) and pass values as separate parameters."
            ),
            safe_example=(
                '# Vulnerable:\n'
                'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n\n'
                '# Safe:\n'
                'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'
            ),
        )
