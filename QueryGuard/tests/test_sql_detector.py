"""
Tests for queryguard.analysis.sql_detector and queryguard.utils.sql_keywords.

Test philosophy:
- POSITIVE tests: code that MUST be detected (real injection patterns)
- NEGATIVE tests: code that MUST NOT be detected (safe patterns)
- EDGE CASES: tricky code that could go either way
"""

from __future__ import annotations

import ast
import textwrap
from typing import List

from queryguard.analysis.sql_detector import SQLConstruction, SQLDetector
from queryguard.models.enums import SQLConstructionType
from queryguard.utils.sql_keywords import (
    has_parameterised_placeholder,
    is_high_confidence_sql,
    looks_like_sql,
)

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def parse(source: str) -> ast.Module:
    """Parse *source* into an AST module, stripping leading indentation."""
    return ast.parse(textwrap.dedent(source))


def detect(source: str) -> List[SQLConstruction]:
    """Parse *source* and run SQLDetector on the result."""
    tree = parse(source)
    return SQLDetector().detect(tree)


def types(constructions: List[SQLConstruction]) -> List[str]:
    """Return just the construction types as strings for compact assertions."""
    return [c.construction_type.value for c in constructions]


# ─────────────────────────────────────────────────────────────────────────────
# sql_keywords helpers
# ─────────────────────────────────────────────────────────────────────────────

class TestLooksSql:
    def test_select_statement(self) -> None:
        assert looks_like_sql("SELECT * FROM users") is True

    def test_insert_statement(self) -> None:
        assert looks_like_sql("INSERT INTO orders VALUES (1)") is True

    def test_update_statement(self) -> None:
        assert looks_like_sql("UPDATE users SET name = 'x'") is True

    def test_delete_statement(self) -> None:
        assert looks_like_sql("DELETE FROM sessions WHERE id = 1") is True

    def test_drop_table(self) -> None:
        assert looks_like_sql("DROP TABLE users") is True

    def test_word_boundary_no_false_positive(self) -> None:
        # "selected" contains SELECT but should NOT match
        assert looks_like_sql("The selected item was updated") is False

    def test_plain_string_no_sql(self) -> None:
        assert looks_like_sql("Hello, world!") is False

    def test_empty_string(self) -> None:
        assert looks_like_sql("") is False

    def test_lowercase_sql(self) -> None:
        assert looks_like_sql("select * from users") is True


class TestHighConfidenceSql:
    def test_select_high_confidence(self) -> None:
        assert is_high_confidence_sql("SELECT * FROM t") is True

    def test_where_high_confidence(self) -> None:
        assert is_high_confidence_sql("... WHERE id = 1") is True

    def test_ambiguous_keyword_not_high_confidence(self) -> None:
        # "ON" and "SET" are in ALL_SQL_KEYWORDS but not HIGH_CONFIDENCE
        assert is_high_confidence_sql("turn it ON") is False


class TestParameterisedPlaceholder:
    def test_percent_s(self) -> None:
        assert has_parameterised_placeholder("SELECT * FROM t WHERE id = %s") is True

    def test_question_mark(self) -> None:
        assert has_parameterised_placeholder("SELECT * FROM t WHERE id = ?") is True

    def test_dollar_placeholder(self) -> None:
        assert has_parameterised_placeholder("SELECT * FROM t WHERE id = $1") is True

    def test_named_colon(self) -> None:
        assert has_parameterised_placeholder("SELECT * FROM t WHERE id = :user_id") is True

    def test_no_placeholder(self) -> None:
        assert has_parameterised_placeholder("SELECT * FROM t WHERE id = 1") is False


# ─────────────────────────────────────────────────────────────────────────────
# POSITIVE: Construction types detected in execute() sinks
# ─────────────────────────────────────────────────────────────────────────────

class TestSinkDetection:
    def test_plain_literal_in_execute(self) -> None:
        """A static SQL literal passed to execute — LITERAL type, in sink."""
        src = """
            cursor.execute("SELECT * FROM users WHERE id = 1")
        """
        found = detect(src)
        assert len(found) == 1
        assert found[0].construction_type == SQLConstructionType.LITERAL
        assert found[0].is_in_sink is True
        assert found[0].sink_name == "execute"

    def test_concat_in_execute(self) -> None:
        """String concatenation directly in execute() — CONCAT, in sink."""
        src = """
            query = "SELECT * FROM users WHERE id = " + user_id
            cursor.execute(query)
        """
        found = detect(src)
        concat = [c for c in found if c.construction_type == SQLConstructionType.CONCAT]
        assert len(concat) >= 1

    def test_fstring_directly_in_execute(self) -> None:
        """f-string passed directly to execute() — FSTRING, in sink."""
        src = """
            cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
        """
        found = detect(src)
        assert any(c.construction_type == SQLConstructionType.FSTRING for c in found)
        fstring = next(c for c in found if c.construction_type == SQLConstructionType.FSTRING)
        assert fstring.is_in_sink is True

    def test_format_in_execute(self) -> None:
        """.format() call in execute() — FORMAT, in sink."""
        src = """
            cursor.execute("SELECT * FROM users WHERE name = '{}'".format(name))
        """
        found = detect(src)
        assert any(c.construction_type == SQLConstructionType.FORMAT for c in found)
        fmt = next(c for c in found if c.construction_type == SQLConstructionType.FORMAT)
        assert fmt.is_in_sink is True

    def test_percent_format_in_execute(self) -> None:
        """% string formatting in execute() — PERCENT, in sink."""
        src = """
            cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
        """
        found = detect(src)
        assert any(c.construction_type == SQLConstructionType.PERCENT for c in found)

    def test_executemany_detected(self) -> None:
        """executemany is also a recognised sink."""
        src = """
            cursor.executemany(f"INSERT INTO t VALUES ({v})", data)
        """
        found = detect(src)
        assert any(c.is_in_sink for c in found)

    def test_session_execute_detected(self) -> None:
        """SQLAlchemy session.execute() is recognised."""
        src = """
            session.execute(f"SELECT * FROM users WHERE id = {uid}")
        """
        found = detect(src)
        assert any(c.is_in_sink for c in found)

    def test_raw_orm_detected(self) -> None:
        """Django ORM raw() is recognised."""
        src = """
            User.objects.raw(f"SELECT * FROM auth_user WHERE id = {uid}")
        """
        found = detect(src)
        assert any(c.is_in_sink for c in found)


# ─────────────────────────────────────────────────────────────────────────────
# POSITIVE: SQL construction in variable assignments
# ─────────────────────────────────────────────────────────────────────────────

class TestAssignmentDetection:
    def test_concat_assignment(self) -> None:
        """Concatenation assigned to a variable is detected."""
        src = """
            query = "SELECT * FROM users WHERE id = " + user_id
        """
        found = detect(src)
        assert any(c.construction_type == SQLConstructionType.CONCAT for c in found)

    def test_fstring_assignment(self) -> None:
        """f-string SQL assigned to a variable is detected."""
        src = """
            query = f"SELECT * FROM users WHERE id = {user_id}"
        """
        found = detect(src)
        assert any(c.construction_type == SQLConstructionType.FSTRING for c in found)

    def test_format_assignment(self) -> None:
        """.format() assigned to a variable is detected."""
        src = """
            query = "SELECT * FROM orders WHERE user_id = {}".format(uid)
        """
        found = detect(src)
        assert any(c.construction_type == SQLConstructionType.FORMAT for c in found)

    def test_percent_assignment(self) -> None:
        """% formatting assigned to a variable is detected."""
        src = """
            query = "SELECT * FROM users WHERE name = '%s'" % name
        """
        found = detect(src)
        assert any(c.construction_type == SQLConstructionType.PERCENT for c in found)


# ─────────────────────────────────────────────────────────────────────────────
# NEGATIVE: Patterns that MUST NOT be flagged as SQL constructions
# ─────────────────────────────────────────────────────────────────────────────

class TestNegativeDetection:
    def test_plain_python_string_not_sql(self) -> None:
        """A regular string assignment is not flagged."""
        src = """
            message = "Hello, world!"
            print(message)
        """
        found = detect(src)
        assert found == []

    def test_fstring_without_sql_keywords(self) -> None:
        """An f-string with no SQL keywords is not flagged."""
        src = """
            greeting = f"Hello, {name}!"
        """
        found = detect(src)
        assert found == []

    def test_word_boundary_not_triggered(self) -> None:
        """'selected', 'inserted', 'updated' must not trigger SQL detection."""
        src = """
            status = "The selected item was updated successfully"
            log.info(f"User {uid} selected option {opt}")
        """
        found = detect(src)
        assert found == []

    def test_parameterised_literal_detected_but_marked_safe(self) -> None:
        """A SQL literal with %s placeholder is detected but has_placeholder=True."""
        src = """
            query = "SELECT * FROM users WHERE id = %s"
            cursor.execute(query, (user_id,))
        """
        found = detect(src)
        # We detect it (it IS SQL) but mark it as having a placeholder
        sql_constructions = [c for c in found if "SELECT" in c.sql_text.upper()]
        assert len(sql_constructions) >= 1
        assert all(c.has_placeholder for c in sql_constructions)

    def test_empty_file_no_detections(self) -> None:
        """Empty source produces no constructions."""
        found = detect("")
        assert found == []

    def test_non_sql_execute_call_not_flagged(self) -> None:
        """execute() called with a non-SQL argument is not flagged."""
        src = """
            thread.execute(lambda: print("hello"))
        """
        found = detect(src)
        assert found == []


# ─────────────────────────────────────────────────────────────────────────────
# EDGE CASES
# ─────────────────────────────────────────────────────────────────────────────

class TestEdgeCases:
    def test_multiline_concat_detected(self) -> None:
        """Multi-line string concatenation spanning multiple AST nodes."""
        src = """
            query = (
                "SELECT * FROM users "
                "WHERE status = 'active' AND name = '"
                + username
                + "'"
            )
        """
        found = detect(src)
        assert any(c.construction_type == SQLConstructionType.CONCAT for c in found)

    def test_static_fstring_no_dynamic_parts_not_flagged(self) -> None:
        """An f-string with zero dynamic parts is just a string literal."""
        # Note: Python optimises this to a Constant, but let's be explicit
        src = """
            query = f"SELECT * FROM users WHERE id = 1"
        """
        found = detect(src)
        # This is either a LITERAL or not detected at all — but NOT FSTRING
        # (Python compiler may fold f"..." with no expressions to a Constant)
        fstrings = [c for c in found if c.construction_type == SQLConstructionType.FSTRING]
        assert fstrings == []

    def test_line_numbers_correct(self) -> None:
        """Detected constructions must report correct line numbers."""
        src = "x = 1\nquery = f\"SELECT * FROM users WHERE id = {uid}\"\n"
        found = detect(src)
        fstring = next(
            (c for c in found if c.construction_type == SQLConstructionType.FSTRING), None
        )
        assert fstring is not None
        assert fstring.line == 2

    def test_multiple_constructions_in_one_file(self) -> None:
        """Multiple SQL constructions in one file are all detected."""
        src = """
            q1 = f"SELECT * FROM t1 WHERE a = {a}"
            q2 = "SELECT * FROM t2 WHERE b = " + b
            q3 = "SELECT * FROM t3 WHERE c = '{}'".format(c)
        """
        found = detect(src)
        found_types = types(found)
        assert "FSTRING" in found_types
        assert "CONCAT" in found_types
        assert "FORMAT" in found_types

    def test_nested_function_call_in_execute(self) -> None:
        """SQL passed through a helper function is not flagged directly."""
        src = """
            cursor.execute(build_query(user_id))
        """
        # build_query() is opaque — we can't see its return value
        # so no SQLConstruction should be produced here
        found = detect(src)
        assert found == []

    def test_sql_confidence_high_for_select(self) -> None:
        """SQL confidence is HIGH when SELECT/WHERE keywords are present."""
        src = """
            query = f"SELECT * FROM users WHERE id = {uid}"
        """
        found = detect(src)
        assert found[0].sql_confidence == "HIGH"

    def test_in_sink_false_for_assignment_only(self) -> None:
        """Constructions in assignments (not execute calls) have is_in_sink=False."""
        src = """
            query = f"SELECT * FROM users WHERE id = {uid}"
        """
        found = detect(src)
        assert all(not c.is_in_sink for c in found)

    def test_has_placeholder_false_for_fstring(self) -> None:
        """f-strings always have has_placeholder=False (they are NOT parameterised)."""
        src = """
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """
        found = detect(src)
        fstring = next(c for c in found if c.construction_type == SQLConstructionType.FSTRING)
        assert fstring.has_placeholder is False
