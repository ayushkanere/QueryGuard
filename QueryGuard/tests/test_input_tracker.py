"""
Tests for queryguard.analysis.input_tracker — InputTracker and FlowAnalyzer.

Test structure:
  TestInputTracker   — finds tainted variable assignments correctly
  TestFlowAnalyzer   — classifies SQL constructions by taint level
  TestTaintPropagation — taint flows through intermediate variables
  TestNegativeCases  — safe code is NOT incorrectly classified
"""

from __future__ import annotations

import ast
import textwrap
from typing import List

from queryguard.analysis.input_tracker import (
    FlowAnalyzer,
    InputTracker,
    TaintedVariable,
    TaintResult,
)
from queryguard.analysis.sql_detector import SQLDetector
from queryguard.models.enums import SQLConstructionType, TaintLevel

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def parse(source: str) -> ast.Module:
    return ast.parse(textwrap.dedent(source))


def track(source: str) -> List[TaintedVariable]:
    tree = parse(source)
    tracker = InputTracker()
    tracker.visit(tree)
    return tracker.tainted_variables


def full_analysis(source: str) -> List[TaintResult]:
    """Run SQLDetector + InputTracker + FlowAnalyzer on *source*."""
    tree = parse(source)
    constructions = SQLDetector().detect(tree)
    tracker = InputTracker()
    tracker.visit(tree)
    analyzer = FlowAnalyzer(tracker.tainted_variables)
    return analyzer.analyze(constructions, tree)


def taint_levels(results: List[TaintResult]) -> List[str]:
    return [r.level.value for r in results]


# ─────────────────────────────────────────────────────────────────────────────
# InputTracker — source detection
# ─────────────────────────────────────────────────────────────────────────────

class TestInputTracker:

    # ── Python built-ins ───────────────────────────────────────────────────

    def test_input_call_tainted(self) -> None:
        tainted = track('username = input("Enter username: ")')
        assert any(v.name == "username" for v in tainted)

    def test_raw_input_tainted(self) -> None:
        tainted = track('name = raw_input("Name: ")')
        assert any(v.name == "name" for v in tainted)

    # ── Flask / generic request object ─────────────────────────────────────

    def test_request_args_get(self) -> None:
        tainted = track('user_id = request.args.get("id")')
        assert any(v.name == "user_id" for v in tainted)

    def test_request_form_get(self) -> None:
        tainted = track('email = request.form.get("email")')
        assert any(v.name == "email" for v in tainted)

    def test_request_json(self) -> None:
        tainted = track("data = request.json")
        assert any(v.name == "data" for v in tainted)

    def test_request_args_subscript(self) -> None:
        tainted = track('uid = request.args["id"]')
        assert any(v.name == "uid" for v in tainted)

    def test_request_headers_get(self) -> None:
        tainted = track('token = request.headers.get("Authorization")')
        assert any(v.name == "token" for v in tainted)

    def test_request_cookies(self) -> None:
        tainted = track("session = request.cookies")
        assert any(v.name == "session" for v in tainted)

    # ── Django ─────────────────────────────────────────────────────────────

    def test_django_get(self) -> None:
        tainted = track('uid = request.GET.get("id")')
        assert any(v.name == "uid" for v in tainted)

    def test_django_post(self) -> None:
        tainted = track('name = request.POST["name"]')
        assert any(v.name == "name" for v in tainted)

    def test_django_body(self) -> None:
        tainted = track("raw = request.body")
        assert any(v.name == "raw" for v in tainted)

    # ── Environment / CLI ──────────────────────────────────────────────────

    def test_os_environ_get(self) -> None:
        tainted = track('db_pass = os.environ.get("DB_PASSWORD")')
        assert any(v.name == "db_pass" for v in tainted)

    def test_os_environ_subscript(self) -> None:
        tainted = track('secret = os.environ["SECRET_KEY"]')
        assert any(v.name == "secret" for v in tainted)

    def test_sys_argv(self) -> None:
        tainted = track("arg = sys.argv")
        assert any(v.name == "arg" for v in tainted)

    # ── Function parameter detection ───────────────────────────────────────

    def test_request_parameter_in_function(self) -> None:
        src = """
            def get_user(request):
                uid = request.args.get("id")
        """
        tainted = track(src)
        # Both the parameter 'request' and the derived 'uid' should be tainted
        names = {v.name for v in tainted}
        assert "request" in names

    def test_async_function_request_parameter(self) -> None:
        src = """
            async def get_user(request):
                uid = request.GET.get("id")
        """
        tainted = track(src)
        names = {v.name for v in tainted}
        assert "request" in names

    # ── Walrus operator ────────────────────────────────────────────────────

    def test_walrus_operator_taint(self) -> None:
        src = """
            if (uid := request.args.get("id")):
                pass
        """
        tainted = track(src)
        assert any(v.name == "uid" for v in tainted)

    # ── Annotated assignment ───────────────────────────────────────────────

    def test_annotated_assignment_taint(self) -> None:
        tainted = track('uid: str = request.args.get("id")')
        assert any(v.name == "uid" for v in tainted)

    # ── Source label ───────────────────────────────────────────────────────

    def test_source_label_populated(self) -> None:
        tainted = track('uid = request.args.get("id")')
        uid_var = next(v for v in tainted if v.name == "uid")
        assert "request" in uid_var.source_type.lower()

    def test_line_number_correct(self) -> None:
        src = "x = 1\nuid = request.args.get('id')\n"
        tainted = track(src)
        uid_var = next((v for v in tainted if v.name == "uid"), None)
        assert uid_var is not None
        assert uid_var.line == 2

    # ── Non-taint sources ──────────────────────────────────────────────────

    def test_literal_assignment_not_tainted(self) -> None:
        tainted = track("x = 42")
        assert tainted == []

    def test_function_return_not_tainted(self) -> None:
        tainted = track("x = get_config()")
        assert tainted == []

    def test_empty_file_no_taint(self) -> None:
        tainted = track("")
        assert tainted == []


# ─────────────────────────────────────────────────────────────────────────────
# FlowAnalyzer — taint level classification
# ─────────────────────────────────────────────────────────────────────────────

class TestFlowAnalyzer:

    def test_confirmed_taint_concat(self) -> None:
        """Direct user input in concat → CONFIRMED."""
        src = """
            user_id = request.args.get("id")
            query = "SELECT * FROM users WHERE id = " + user_id
        """
        results = full_analysis(src)
        concat_results = [r for r in results
                          if r.construction.construction_type == SQLConstructionType.CONCAT]
        assert any(r.level == TaintLevel.CONFIRMED for r in concat_results)

    def test_confirmed_taint_fstring(self) -> None:
        """f-string with request data → CONFIRMED."""
        src = """
            uid = request.args.get("id")
            query = f"SELECT * FROM users WHERE id = {uid}"
        """
        results = full_analysis(src)
        fstring = [r for r in results
                   if r.construction.construction_type == SQLConstructionType.FSTRING]
        assert any(r.level == TaintLevel.CONFIRMED for r in fstring)

    def test_confirmed_taint_format(self) -> None:
        """.format() with tainted variable → CONFIRMED."""
        src = """
            name = request.form.get("name")
            query = "SELECT * FROM users WHERE name = '{}'".format(name)
        """
        results = full_analysis(src)
        fmt = [r for r in results
               if r.construction.construction_type == SQLConstructionType.FORMAT]
        assert any(r.level == TaintLevel.CONFIRMED for r in fmt)

    def test_confirmed_taint_percent(self) -> None:
        """% format with tainted variable → CONFIRMED."""
        src = """
            name = input("Name: ")
            query = "SELECT * FROM users WHERE name = '%s'" % name
        """
        results = full_analysis(src)
        pct = [r for r in results
               if r.construction.construction_type == SQLConstructionType.PERCENT]
        assert any(r.level == TaintLevel.CONFIRMED for r in pct)

    def test_confirmed_taint_direct_in_execute(self) -> None:
        """Taint directly in execute() → CONFIRMED."""
        src = """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """
        results = full_analysis(src)
        assert any(r.level == TaintLevel.CONFIRMED for r in results)

    def test_potential_when_variable_origin_unknown(self) -> None:
        """Dynamic SQL with unknown-origin variable → POTENTIAL."""
        src = """
            query = "SELECT * FROM users WHERE id = " + some_variable
        """
        results = full_analysis(src)
        assert any(r.level == TaintLevel.POTENTIAL for r in results)

    def test_clean_parameterised_literal(self) -> None:
        """SQL literal with %s placeholder → CLEAN."""
        src = """
            query = "SELECT * FROM users WHERE id = %s"
            cursor.execute(query, (uid,))
        """
        results = full_analysis(src)
        clean = [r for r in results if r.level == TaintLevel.CLEAN]
        assert len(clean) >= 1

    def test_tainted_vars_populated_on_confirmed(self) -> None:
        """TaintResult.tainted_vars is populated for CONFIRMED results."""
        src = """
            uid = request.args.get("id")
            query = "SELECT * FROM users WHERE id = " + uid
        """
        results = full_analysis(src)
        confirmed = [r for r in results if r.level == TaintLevel.CONFIRMED]
        assert len(confirmed) >= 1
        assert confirmed[0].tainted_vars != []

    def test_reason_populated(self) -> None:
        """TaintResult.reason is always a non-empty string."""
        src = """
            uid = request.args.get("id")
            query = "SELECT * FROM users WHERE id = " + uid
        """
        results = full_analysis(src)
        assert all(r.reason != "" for r in results)


# ─────────────────────────────────────────────────────────────────────────────
# Taint propagation through intermediate variables
# ─────────────────────────────────────────────────────────────────────────────

class TestTaintPropagation:

    def test_propagates_through_one_hop(self) -> None:
        """Taint propagates: user_id → safe_id → SQL."""
        src = """
            user_id = request.args.get("id")
            safe_id = int(user_id)
            query = "SELECT * FROM users WHERE id = " + str(safe_id)
        """
        results = full_analysis(src)
        confirmed = [r for r in results if r.level == TaintLevel.CONFIRMED]
        assert len(confirmed) >= 1

    def test_propagates_through_string_operation(self) -> None:
        """Taint propagates through .strip()."""
        src = """
            raw = request.args.get("name")
            name = raw.strip()
            query = f"SELECT * FROM users WHERE name = '{name}'"
        """
        results = full_analysis(src)
        assert any(r.level == TaintLevel.CONFIRMED for r in results)

    def test_tuple_unpack_taint(self) -> None:
        """Taint propagates to both variables in tuple unpacking."""
        src = """
            a, b = request.args.get("a"), request.args.get("b")
            query = f"SELECT * FROM t WHERE x = {a}"
        """
        results = full_analysis(src)
        assert any(r.level == TaintLevel.CONFIRMED for r in results)


# ─────────────────────────────────────────────────────────────────────────────
# Negative cases — safe code must NOT be flagged as CONFIRMED taint
# ─────────────────────────────────────────────────────────────────────────────

class TestNegativeCases:

    def test_parameterised_query_is_clean(self) -> None:
        src = """
            uid = request.args.get("id")
            cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
        """
        results = full_analysis(src)
        # The execute() argument is a LITERAL with placeholder → CLEAN
        clean = [r for r in results if r.level == TaintLevel.CLEAN]
        assert len(clean) >= 1

    def test_constant_sql_not_confirmed(self) -> None:
        src = """
            cursor.execute("SELECT * FROM users WHERE id = 1")
        """
        results = full_analysis(src)
        # Static literal — no dynamic parts, so CLEAN
        assert not any(r.level == TaintLevel.CONFIRMED for r in results)

    def test_no_taint_sources_no_confirmed(self) -> None:
        src = """
            query = f"SELECT * FROM users WHERE id = {some_id}"
        """
        results = full_analysis(src)
        # some_id is not a known taint source → POTENTIAL at most, not CONFIRMED
        assert not any(r.level == TaintLevel.CONFIRMED for r in results)

    def test_empty_source_no_results(self) -> None:
        results = full_analysis("")
        assert results == []
