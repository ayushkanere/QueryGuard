"""
QG-SQL-001: SQL String Concatenation

Detects SQL queries built by joining strings with the + operator.

Vulnerable:
    query = "SELECT * FROM users WHERE id = " + user_id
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


class SQLConcatenationRule(BaseRule):
    rule_id = "QG-SQL-001"
    rule_name = "SQL String Concatenation"
    description = (
        "SQL query constructed using the + string concatenation operator. "
        "If any concatenated value originates from user-controlled input, "
        "the query is vulnerable to SQL injection."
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
        # Only fires on CONCAT construction type
        if construction.construction_type != SQLConstructionType.CONCAT:
            return None

        # CLEAN taint with placeholder → safe, skip
        if taint_result.level == TaintLevel.CLEAN and construction.has_placeholder:
            return None

        confidence = taint_to_confidence(taint_result.level)

        return self._make_finding(
            construction=construction,
            taint_result=taint_result,
            source_path=source_path,
            code_snippet=code_snippet,
            confidence=confidence,
            message=(
                "SQL query is built by concatenating strings with the + operator. "
                "If any part of the concatenation contains user-controlled data, "
                "an attacker can manipulate the SQL statement."
            ),
            recommendation=(
                "Replace string concatenation with a parameterised query. "
                "Pass user-supplied values as query parameters, not as part of the SQL string."
            ),
            safe_example=(
                '# Vulnerable:\n'
                'query = "SELECT * FROM users WHERE id = " + user_id\n'
                'cursor.execute(query)\n\n'
                '# Safe:\n'
                'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'
            ),
        )
