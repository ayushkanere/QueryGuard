"""
SQL construction detector.

Walks a Python AST and identifies every expression that:

  (a) constructs a string that looks like SQL, AND
  (b) uses a dynamic construction method (concatenation, f-string, .format(),
      or % formatting) — OR is a plain literal passed to an execution sink.

Each identified site is returned as a ``SQLConstruction`` dataclass which
the rule engine then evaluates.

Why AST instead of regex?
--------------------------
Regex on raw source text cannot distinguish:

  cursor.execute("SELECT * FROM t WHERE id = " + user_id)   # dangerous
  log.debug("SELECT query took " + str(elapsed) + "ms")     # not dangerous

The AST lets us check whether a string-like expression is actually the first
argument to a known SQL execution call — which is exactly what matters.
"""

from __future__ import annotations

import ast
import logging
from dataclasses import dataclass
from typing import List, Optional

from queryguard.models.enums import SQLConstructionType
from queryguard.utils.sql_keywords import (
    has_parameterised_placeholder,
    looks_like_sql,
    sql_confidence_from_text,
)

logger = logging.getLogger(__name__)

# ── Known DB execution sink function names ─────────────────────────────────────
#
# We match on the *attribute* name only (the part after the dot) so that
# cursor.execute(), session.execute(), db.execute(), conn.execute() etc. are all
# caught without needing to resolve the object type.
#
EXECUTION_SINK_NAMES = frozenset({
    "execute",
    "executemany",
    "executescript",
    "raw",          # Django ORM: Model.objects.raw(...)
    "raw_query",
    "from_statement",
    "text",         # SQLAlchemy text() constructor — often used unsafely
})

# Standalone function calls (not method calls) that are SQL execution sinks
EXECUTION_FUNC_NAMES = frozenset({
    "execute",
    "executescript",
})


# ── Data model ─────────────────────────────────────────────────────────────────

@dataclass
class SQLConstruction:
    """A single SQL-string construction site found in source code.

    Attributes:
        node:             The AST expression node that builds the SQL string.
        construction_type: How the string is being built (CONCAT, FSTRING, …).
        line:             Source line number (1-indexed) of the construction.
        col:              Column offset within that line.
        sql_text:         The static text we could extract (may be partial).
        is_in_sink:       True if this construction is directly inside a known
                          DB execution call.
        sink_line:        Line of the execution call (may differ from ``line``).
        sink_name:        Name of the execution function/method (e.g. 'execute').
        has_placeholder:  True if the SQL literal already contains a parameter
                          placeholder (%s, ?, $1 …) — suggests safe usage.
        sql_confidence:   'HIGH', 'MEDIUM', or None — how sure we are this is SQL.
    """

    node: ast.expr
    construction_type: SQLConstructionType
    line: int
    col: int
    sql_text: str
    is_in_sink: bool = False
    sink_line: Optional[int] = None
    sink_name: Optional[str] = None
    has_placeholder: bool = False
    sql_confidence: Optional[str] = None

    def __repr__(self) -> str:
        return (
            f"SQLConstruction(type={self.construction_type.value}, "
            f"line={self.line}, sink={self.sink_name!r})"
        )


# ── AST helpers ────────────────────────────────────────────────────────────────

def _extract_string_value(node: ast.expr) -> Optional[str]:
    """Try to extract the static string value from *node*.

    Only succeeds for plain string constants.  Returns None for anything
    dynamic (f-strings, concatenations, variables).

    Args:
        node: An AST expression node.

    Returns:
        The string value, or None if the node is not a string constant.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_joined_str_parts(node: ast.JoinedStr) -> str:
    """Extract the static text portions of an f-string node.

    Interpolated parts are replaced with a placeholder so SQL keyword
    detection still works on the surrounding text.

    Args:
        node: An ``ast.JoinedStr`` node (f-string).

    Returns:
        The reconstructed string with ``{?}`` standing in for expressions.
    """
    parts: list[str] = []
    for value in node.values:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            parts.append(value.value)
        else:
            parts.append("{?}")
    return "".join(parts)


def _extract_concat_parts(node: ast.BinOp) -> str:
    """Recursively collect static string segments from a ``+`` chain.

    Args:
        node: A ``ast.BinOp`` whose operator is ``ast.Add``.

    Returns:
        All static string literals joined together; non-literal parts omitted.
    """
    parts: list[str] = []

    def _collect(n: ast.expr) -> None:
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            _collect(n.left)
            _collect(n.right)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            parts.append(n.value)
        # Non-string nodes (variables, calls, …) contribute nothing to static text

    _collect(node)
    return " ".join(parts)


def _get_call_sql_arg(call_node: ast.Call) -> Optional[ast.expr]:
    """Return the SQL argument from an execution call node.

    For ``cursor.execute(sql)`` or ``cursor.execute(sql, params)`` the
    SQL string is the first positional argument.

    Args:
        call_node: An ``ast.Call`` node.

    Returns:
        The first positional argument node, or None if none exists.
    """
    if call_node.args:
        return call_node.args[0]
    # Support execute(sql=...) keyword form
    for kw in call_node.keywords:
        if kw.arg in ("sql", "query", "statement"):
            return kw.value
    return None


def _is_execution_sink(call_node: ast.Call) -> tuple[bool, Optional[str]]:
    """Check whether *call_node* is a known SQL execution call.

    Args:
        call_node: An ``ast.Call`` node.

    Returns:
        A tuple of (is_sink, sink_name).
    """
    func = call_node.func

    # Method call: obj.execute(...)
    if isinstance(func, ast.Attribute):
        if func.attr in EXECUTION_SINK_NAMES:
            return True, func.attr

    # Standalone function call: execute(...)
    if isinstance(func, ast.Name):
        if func.id in EXECUTION_FUNC_NAMES:
            return True, func.id

    return False, None


# ── Main detector ──────────────────────────────────────────────────────────────

class SQLDetector:
    """Walk a Python AST and collect all SQL construction sites.

    Usage::

        detector = SQLDetector()
        constructions = detector.detect(parse_result.tree)
    """

    def detect(self, tree: ast.AST) -> List[SQLConstruction]:
        """Find all SQL construction sites in *tree*.

        Args:
            tree: A parsed ``ast.Module`` (or any AST node).

        Returns:
            List of :class:`SQLConstruction` instances, in source order.
        """
        constructions: List[SQLConstruction] = []

        for node in ast.walk(tree):
            # ── Check every Call node for execution sinks ──────────────────
            if isinstance(node, ast.Call):
                is_sink, sink_name = _is_execution_sink(node)
                if is_sink:
                    sql_arg = _get_call_sql_arg(node)
                    if sql_arg is not None:
                        found = self._analyse_expression(
                            sql_arg,
                            is_in_sink=True,
                            sink_line=getattr(node, "lineno", None),
                            sink_name=sink_name,
                        )
                        constructions.extend(found)

        # ── Also capture standalone SQL constructions (assigned to variables)
        # These are detected via assignment statements — catches patterns like:
        #   query = "SELECT * FROM t WHERE id = " + user_id
        #   cursor.execute(query)          ← variable reference, handled by flow
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                constructions.extend(
                    self._analyse_assignment(node)
                )
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                constructions.extend(
                    self._analyse_expression(node.value, is_in_sink=False)
                )

        # Deduplicate by (line, col) — a node inside a sink is already captured
        seen: set[tuple[int, int]] = set()
        unique: List[SQLConstruction] = []
        for c in constructions:
            key = (c.line, c.col)
            if key not in seen:
                seen.add(key)
                unique.append(c)

        unique.sort(key=lambda c: (c.line, c.col))
        return unique

    # ── Expression analysers ───────────────────────────────────────────────

    def _analyse_expression(
        self,
        node: ast.expr,
        is_in_sink: bool,
        sink_line: Optional[int] = None,
        sink_name: Optional[str] = None,
    ) -> List[SQLConstruction]:
        """Analyse a single expression node for SQL construction patterns.

        Args:
            node:        The expression to inspect.
            is_in_sink:  Whether this node is the SQL argument to an execute call.
            sink_line:   Line number of the enclosing execute call.
            sink_name:   Name of the enclosing execute function.

        Returns:
            List of SQLConstruction instances found.
        """
        results: List[SQLConstruction] = []

        # ── Plain string literal ─────────────────────────────────────────
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
            if looks_like_sql(text):
                has_ph = has_parameterised_placeholder(text)
                results.append(SQLConstruction(
                    node=node,
                    construction_type=SQLConstructionType.LITERAL,
                    line=node.lineno,
                    col=node.col_offset,
                    sql_text=text,
                    is_in_sink=is_in_sink,
                    sink_line=sink_line,
                    sink_name=sink_name,
                    has_placeholder=has_ph,
                    sql_confidence=sql_confidence_from_text(text),
                ))

        # ── f-string ─────────────────────────────────────────────────────
        elif isinstance(node, ast.JoinedStr):
            # Only flag f-strings that have at least one dynamic part
            has_dynamic = any(
                not isinstance(v, ast.Constant) for v in node.values
            )
            if has_dynamic:
                text = _extract_joined_str_parts(node)
                if looks_like_sql(text):
                    results.append(SQLConstruction(
                        node=node,
                        construction_type=SQLConstructionType.FSTRING,
                        line=node.lineno,
                        col=node.col_offset,
                        sql_text=text,
                        is_in_sink=is_in_sink,
                        sink_line=sink_line,
                        sink_name=sink_name,
                        has_placeholder=False,  # f-strings are never parameterised
                        sql_confidence=sql_confidence_from_text(text),
                    ))

        # ── String concatenation (+ operator) ────────────────────────────
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            # Check if the static portions look like SQL
            text = _extract_concat_parts(node)
            if looks_like_sql(text):
                results.append(SQLConstruction(
                    node=node,
                    construction_type=SQLConstructionType.CONCAT,
                    line=node.lineno,
                    col=node.col_offset,
                    sql_text=text,
                    is_in_sink=is_in_sink,
                    sink_line=sink_line,
                    sink_name=sink_name,
                    has_placeholder=has_parameterised_placeholder(text),
                    sql_confidence=sql_confidence_from_text(text),
                ))

        # ── .format() call ────────────────────────────────────────────────
        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "format"
                and isinstance(node.func.value, ast.Constant)
                and isinstance(node.func.value.value, str)
            ):
                text = node.func.value.value
                if looks_like_sql(text) and (node.args or node.keywords):
                    results.append(SQLConstruction(
                        node=node,
                        construction_type=SQLConstructionType.FORMAT,
                        line=node.lineno,
                        col=node.col_offset,
                        sql_text=text,
                        is_in_sink=is_in_sink,
                        sink_line=sink_line,
                        sink_name=sink_name,
                        has_placeholder=False,  # .format() is never DB-parameterised
                        sql_confidence=sql_confidence_from_text(text),
                    ))

        # ── % formatting ─────────────────────────────────────────────────
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            left = node.left
            if isinstance(left, ast.Constant) and isinstance(left.value, str):
                text = left.value
                if looks_like_sql(text):
                    # Python % formatting is NEVER the same as DB parameterisation
                    results.append(SQLConstruction(
                        node=node,
                        construction_type=SQLConstructionType.PERCENT,
                        line=node.lineno,
                        col=node.col_offset,
                        sql_text=text,
                        is_in_sink=is_in_sink,
                        sink_line=sink_line,
                        sink_name=sink_name,
                        has_placeholder=False,
                        sql_confidence=sql_confidence_from_text(text),
                    ))

        return results

    def _analyse_assignment(self, node: ast.Assign) -> List[SQLConstruction]:
        """Analyse the right-hand side of an assignment for SQL construction.

        Only catches assignments where the value looks like SQL — avoids
        flagging every string assignment in the codebase.

        Args:
            node: An ``ast.Assign`` node.

        Returns:
            List of SQLConstruction instances.
        """
        if node.value is None:
            return []
        return self._analyse_expression(node.value, is_in_sink=False)
