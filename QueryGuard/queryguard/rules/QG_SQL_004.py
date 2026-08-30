"""
QG-SQL-004: SQL % String Formatting

Detects SQL queries built using Python's % operator string formatting.

This is a very common developer confusion: Python's %s in a % format string
looks identical to a psycopg2/sqlite3 parameterisation placeholder, but they
are completely different things.

Vulnerable (Python % formatting — NOT parameterised):
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)

Also vulnerable (using %s as Python format):
    query = "SELECT * FROM users WHERE name = '%s'" % name
    cursor.execute(query)   ← name already interpolated into the string

Safe (DB driver parameterisation):
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
    #                                                 ^^
    #                    No quotes around %s — driver handles the quoting
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from queryguard.analysis.input_tracker import TaintResult
from queryguard.analysis.sql_detector import SQLConstruction
from queryguard.models.enums import Severity, SQLConstructionType, TaintLevel
from queryguard.models.finding import Finding
from queryguard.rules.base_rule import BaseRule, taint_to_confidence


class SQLPercentFormatRule(BaseRule):
    rule_id = "QG-SQL-004"
    rule_name = "SQL % String Formatting"
    description = (
        "SQL query built using Python's % string formatting operator. "
        "This is often a confusion with parameterised query placeholders — "
        "the Python % operator interpolates values into the string itself, "
        "while database placeholders pass values separately and safely."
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
        if construction.construction_type != SQLConstructionType.PERCENT:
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
                "SQL query is built using Python's % string formatting. "
                "Despite looking similar to database parameterisation placeholders, "
                "Python's %s operator inserts values directly into the string. "
                "The database never sees the original values separately — "
                "SQL injection is possible."
            ),
            recommendation=(
                "Use the database driver's parameterisation mechanism. "
                "Pass the SQL template and values as separate arguments to execute(). "
                "Do not use Python's % operator to build SQL strings."
            ),
            safe_example=(
                "# Vulnerable (Python % formatting — NOT safe):\n"
                "cursor.execute(\"SELECT * FROM t WHERE name = '%s'\" % name)\n\n"
                "# Safe (DB driver parameterisation):\n"
                "cursor.execute(\"SELECT * FROM t WHERE name = %s\", (name,))\n"
                "#  Note: no quotes around %s — the driver handles quoting"
            ),
        )
