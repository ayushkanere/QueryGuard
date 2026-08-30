"""
QG-SQL-006: Dynamic SQL with Unverifiable Origin

Fires when dynamic SQL construction is detected but the origin of the
variables cannot be determined within the analysed scope.

This is a MEDIUM / LOW finding — it's a "potential risk" that a developer
should manually review, not a confirmed vulnerability.

Example:
    query = "SELECT * FROM users WHERE id = " + some_id
    # some_id's origin is not visible in this scope

The developer should verify: is some_id user-controlled?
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
from queryguard.rules.base_rule import BaseRule

_DYNAMIC_TYPES = frozenset({
    SQLConstructionType.CONCAT,
    SQLConstructionType.FSTRING,
    SQLConstructionType.FORMAT,
    SQLConstructionType.PERCENT,
})


class DynamicSQLUnknownOriginRule(BaseRule):
    rule_id = "QG-SQL-006"
    rule_name = "Dynamic SQL with Unverifiable Origin"
    description = (
        "Dynamic SQL construction detected, but the origin of the variables "
        "could not be determined by static analysis. Manual review is recommended."
    )
    cwe = "CWE-89"
    base_severity = Severity.MEDIUM

    def check(
        self,
        construction: SQLConstruction,
        taint_result: TaintResult,
        source_path: Path,
        code_snippet: str,
    ) -> Optional[Finding]:
        # Only fires on UNKNOWN or POTENTIAL taint (not CONFIRMED — that's QG-SQL-005)
        if taint_result.level not in (TaintLevel.UNKNOWN, TaintLevel.POTENTIAL):
            return None

        # Must be a dynamic construction type
        if construction.construction_type not in _DYNAMIC_TYPES:
            return None

        # Use LOW confidence since we can't confirm the origin
        confidence = Confidence.LOW if taint_result.level == TaintLevel.UNKNOWN else Confidence.MEDIUM

        return self._make_finding(
            construction=construction,
            taint_result=taint_result,
            source_path=source_path,
            code_snippet=code_snippet,
            confidence=confidence,
            message=(
                f"Dynamic SQL construction ({construction.construction_type.value}) detected. "
                "QueryGuard could not determine whether the values used are "
                "user-controlled. If any variable originates from external input, "
                "this code is vulnerable to SQL injection."
            ),
            recommendation=(
                "Review this code manually. If any variable here could originate "
                "from user input (request parameters, form data, CLI args, etc.), "
                "replace the dynamic construction with a parameterised query."
            ),
            safe_example=(
                "# If variables may be user-supplied, use parameterised queries:\n"
                "cursor.execute('SELECT * FROM t WHERE id = %s', (some_id,))"
            ),
        )
