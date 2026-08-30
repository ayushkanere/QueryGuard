"""
QG-SQL-003: SQL .format() String Formatting

Detects SQL queries built using Python's str.format() method.

Vulnerable:
    query = "SELECT * FROM users WHERE name = '{}'".format(name)
    cursor.execute(query)

Safe:
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from queryguard.analysis.input_tracker import TaintResult
from queryguard.analysis.sql_detector import SQLConstruction
from queryguard.models.enums import Severity, SQLConstructionType, TaintLevel
from queryguard.models.finding import Finding
from queryguard.rules.base_rule import BaseRule, taint_to_confidence


class SQLFormatRule(BaseRule):
    rule_id = "QG-SQL-003"
    rule_name = "SQL .format() String Formatting"
    description = (
        "SQL query constructed using Python's str.format() method. "
        "Like f-strings, .format() performs string substitution at the Python "
        "level, not at the database driver level, providing no SQL injection protection."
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
        if construction.construction_type != SQLConstructionType.FORMAT:
            return None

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
                "SQL query is built using the .format() method. This substitutes "
                "values directly into the SQL string before it reaches the database, "
                "bypassing the database driver's parameterisation mechanism entirely."
            ),
            recommendation=(
                "Replace .format() with parameterised queries. "
                "The {} placeholders in .format() are NOT the same as database "
                "parameterisation placeholders."
            ),
            safe_example=(
                "# Vulnerable:\n"
                "query = \"SELECT * FROM users WHERE name = '{}'\".format(name)\n"
                "cursor.execute(query)\n\n"
                "# Safe:\n"
                "cursor.execute(\"SELECT * FROM users WHERE name = %s\", (name,))"
            ),
        )
