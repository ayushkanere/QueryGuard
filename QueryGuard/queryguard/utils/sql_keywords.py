"""
SQL keyword lists and string-content helpers.

Keeping these centralised means every component (SQL detector, rule engine,
reporters) uses the same definition of "looks like SQL".
"""

from __future__ import annotations

import re
from typing import FrozenSet, Optional

# ── SQL keyword sets ───────────────────────────────────────────────────────────

# DML — data manipulation statements that accept WHERE clauses with user input
SQL_DML_KEYWORDS: FrozenSet[str] = frozenset({
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "REPLACE",
    "MERGE",
    "UPSERT",
})

# DDL — data definition statements; dangerous when dynamic
SQL_DDL_KEYWORDS: FrozenSet[str] = frozenset({
    "CREATE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "RENAME",
})

# Clauses that commonly appear near injection points
SQL_CLAUSE_KEYWORDS: FrozenSet[str] = frozenset({
    "FROM",
    "WHERE",
    "JOIN",
    "INNER",
    "OUTER",
    "LEFT",
    "RIGHT",
    "HAVING",
    "GROUP",
    "ORDER",
    "LIMIT",
    "OFFSET",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "INTO",
    "VALUES",
    "SET",
    "ON",
})

# Potentially dangerous execution keywords
SQL_EXEC_KEYWORDS: FrozenSet[str] = frozenset({
    "EXEC",
    "EXECUTE",
    "CALL",
    "PROCEDURE",
    "FUNCTION",
    "DECLARE",
    "CAST",
    "CONVERT",
})

# All SQL keywords combined — used for "does this string look like SQL?"
ALL_SQL_KEYWORDS: FrozenSet[str] = (
    SQL_DML_KEYWORDS | SQL_DDL_KEYWORDS | SQL_CLAUSE_KEYWORDS | SQL_EXEC_KEYWORDS
)

# High-confidence SQL keywords — if any of these appear it's almost certainly SQL
# (Contrast with "SET" or "ON" which appear in many non-SQL contexts)
HIGH_CONFIDENCE_SQL_KEYWORDS: FrozenSet[str] = frozenset({
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "UNION",
    "EXEC",
    "EXECUTE",
    "WHERE",
    "FROM",
})

# ── Compiled regex patterns ────────────────────────────────────────────────────

# Matches any SQL keyword as a whole word (case-insensitive)
_SQL_KEYWORD_PATTERN = re.compile(
    r"\b(" + "|".join(re.escape(k) for k in ALL_SQL_KEYWORDS) + r")\b",
    re.IGNORECASE,
)

# High-confidence match
_HIGH_CONF_PATTERN = re.compile(
    r"\b(" + "|".join(re.escape(k) for k in HIGH_CONFIDENCE_SQL_KEYWORDS) + r")\b",
    re.IGNORECASE,
)

# Parameterisation placeholder patterns — if these appear the query may be safe
_PARAM_PLACEHOLDER_PATTERN = re.compile(
    r"(%s|%d|%f|\?|\$\d+|:\w+|@\w+)",
    re.IGNORECASE,
)


# ── Public helpers ─────────────────────────────────────────────────────────────

def looks_like_sql(text: str) -> bool:
    """Return True if *text* contains at least one SQL keyword.

    Uses word-boundary matching so a variable named ``selected`` does not
    trigger on the ``SELECT`` keyword.

    Args:
        text: The string value to test.

    Returns:
        True if any SQL keyword is found as a whole word.
    """
    return bool(_SQL_KEYWORD_PATTERN.search(text))


def is_high_confidence_sql(text: str) -> bool:
    """Return True if *text* contains a high-confidence SQL keyword.

    High-confidence keywords are those that rarely appear in non-SQL contexts
    (e.g. SELECT, WHERE, INSERT) as opposed to ambiguous ones (SET, ON).

    Args:
        text: The string value to test.

    Returns:
        True if a high-confidence SQL keyword is found.
    """
    return bool(_HIGH_CONF_PATTERN.search(text))


def has_parameterised_placeholder(text: str) -> bool:
    """Return True if *text* contains a DB parameterisation placeholder.

    Detects common placeholder styles:
    - ``%s``, ``%d``, ``%f``  — psycopg2, MySQLdb, sqlite3
    - ``?``                   — sqlite3, ODBC
    - ``$1``, ``$2`` …        — asyncpg, psycopg3
    - ``:name``               — SQLAlchemy named params
    - ``@name``               — SQL Server / pyodbc

    Args:
        text: SQL string to test.

    Returns:
        True if at least one placeholder pattern is found.
    """
    return bool(_PARAM_PLACEHOLDER_PATTERN.search(text))


def extract_sql_keywords(text: str) -> list[str]:
    """Return all SQL keywords found in *text* (uppercased, deduplicated).

    Args:
        text: String to search.

    Returns:
        Sorted list of unique SQL keywords found.
    """
    return sorted({m.upper() for m in _SQL_KEYWORD_PATTERN.findall(text)})


def sql_confidence_from_text(text: str) -> Optional[str]:
    """Estimate how confidently *text* represents a SQL string.

    Args:
        text: String value to evaluate.

    Returns:
        ``'HIGH'``, ``'MEDIUM'``, or ``None`` (not SQL-like).
    """
    if not looks_like_sql(text):
        return None
    if is_high_confidence_sql(text):
        return "HIGH"
    return "MEDIUM"
