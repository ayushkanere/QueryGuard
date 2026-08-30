"""
QG-SQL-005: Confirmed User-Input-to-SQL Data Flow

This is the CRITICAL rule — fired only when taint flow analysis can confirm
that a value from a user-controlled source (request.args, input(), etc.)
flows directly into a SQL execution call via dynamic string construction.

This rule upgrades severity to CRITICAL when taint is CONFIRMED and the
construction is directly inside a known execution sink.

Vulnerable:
    username = request.args.get("username")           # taint source
    query = "SELECT * FROM users WHERE name = '" + username + "'"  # taint flows here
    cursor.execute(query)                             # sink

Safe:
    username = request.args.get("username")
    cursor.execute("SELECT * FROM users WHERE name = %s", (username,))
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from queryguard.analysis.input_tracker import TaintResult
from queryguard.analysis.sql_detector import SQLConstruction
from queryguard.models.enums import (
    Confidence,
    Severity,
    SQLConstructionType,
    TaintLevel,
)
from queryguard.models.finding import Finding
from queryguard.rules.base_rule import BaseRule, apply_severity_matrix


class UserInputToSQLRule(BaseRule):
    rule_id = "QG-SQL-005"
    rule_name = "User-Controlled Input Flows to SQL Execution"
    description = (
        "Data flow analysis confirmed that a value from a user-controlled source "
        "reaches a SQL execution function through dynamic string construction. "
        "This is a confirmed SQL injection risk."
    )
    cwe = "CWE-89"
    base_severity = Severity.CRITICAL  # Highest — taint is CONFIRMED

    def check(
        self,
        construction: SQLConstruction,
        taint_result: TaintResult,
        source_path: Path,
        code_snippet: str,
    ) -> Optional[Finding]:
        # This rule ONLY fires on CONFIRMED taint
        if taint_result.level != TaintLevel.CONFIRMED:
            return None

        # Must be a dynamic construction (not a safe literal)
        if construction.construction_type == SQLConstructionType.LITERAL:
            return None

        # Confirmed taint = HIGH confidence
        confidence = Confidence.HIGH
        effective_severity = apply_severity_matrix(self.base_severity, confidence)

        # Build the taint chain description for the message
        taint_vars = taint_result.tainted_vars
        taint_desc = ""
        if taint_vars:
            v = taint_vars[0]
            taint_desc = (
                f" Variable '{v.name}' originates from '{v.source_type}' "
                f"(line {v.line})."
            )

        return self._make_finding(
            construction=construction,
            taint_result=taint_result,
            source_path=source_path,
            code_snippet=code_snippet,
            confidence=confidence,
            message=(
                f"User-controlled input flows directly into a SQL query via "
                f"{construction.construction_type.value.lower()} construction.{taint_desc} "
                f"An attacker can craft malicious input to manipulate the SQL statement."
            ),
            recommendation=(
                "Use parameterised queries. Never incorporate user-supplied values "
                "into SQL strings through string operations. Pass all external values "
                "as bound parameters to the database driver."
            ),
            safe_example=(
                "# Vulnerable:\n"
                "uid = request.args.get('id')\n"
                "cursor.execute('SELECT * FROM users WHERE id = ' + uid)\n\n"
                "# Safe:\n"
                "uid = request.args.get('id')\n"
                "cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))"
            ),
        )
