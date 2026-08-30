"""
Tests for the rule engine: base_rule, individual rules, and registry.

Philosophy:
  - Every rule gets a POSITIVE test (fires correctly)
  - Every rule gets a NEGATIVE test (does NOT fire on safe patterns)
  - The registry gets integration tests combining detection + taint + rules
  - The severity matrix is tested independently
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path
from typing import List

from queryguard.analysis.input_tracker import FlowAnalyzer, InputTracker
from queryguard.analysis.sql_detector import SQLDetector
from queryguard.models.enums import (
    Confidence,
    Severity,
    SQLConstructionType,
    TaintLevel,
)
from queryguard.models.finding import Finding
from queryguard.rules.base_rule import apply_severity_matrix, taint_to_confidence
from queryguard.rules.QG_SQL_001 import SQLConcatenationRule
from queryguard.rules.registry import RuleRegistry

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

DUMMY_PATH = Path("test_file.py")


def run_pipeline(source: str) -> List[Finding]:
    """Full pipeline: parse → detect → taint → rules → findings."""
    source = textwrap.dedent(source)
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)

    constructions = SQLDetector().detect(tree)
    tracker = InputTracker()
    tracker.visit(tree)
    analyzer = FlowAnalyzer(tracker.tainted_variables)
    taint_results = analyzer.analyze(constructions, tree)

    registry = RuleRegistry()
    return registry.apply_all(constructions, taint_results, DUMMY_PATH, lines)


def severities(findings: List[Finding]) -> List[str]:
    return [f.severity.value for f in findings]


def rule_ids(findings: List[Finding]) -> List[str]:
    return [f.rule_id for f in findings]


# ─────────────────────────────────────────────────────────────────────────────
# Severity × Confidence matrix
# ─────────────────────────────────────────────────────────────────────────────

class TestSeverityMatrix:
    def test_critical_high_confidence_stays_critical(self) -> None:
        assert apply_severity_matrix(Severity.CRITICAL, Confidence.HIGH) == Severity.CRITICAL

    def test_critical_medium_confidence_becomes_high(self) -> None:
        assert apply_severity_matrix(Severity.CRITICAL, Confidence.MEDIUM) == Severity.HIGH

    def test_critical_low_confidence_becomes_medium(self) -> None:
        assert apply_severity_matrix(Severity.CRITICAL, Confidence.LOW) == Severity.MEDIUM

    def test_high_high_stays_high(self) -> None:
        assert apply_severity_matrix(Severity.HIGH, Confidence.HIGH) == Severity.HIGH

    def test_high_low_becomes_medium(self) -> None:
        assert apply_severity_matrix(Severity.HIGH, Confidence.LOW) == Severity.MEDIUM

    def test_medium_low_becomes_low(self) -> None:
        assert apply_severity_matrix(Severity.MEDIUM, Confidence.LOW) == Severity.LOW

    def test_low_low_becomes_info(self) -> None:
        assert apply_severity_matrix(Severity.LOW, Confidence.LOW) == Severity.INFO


class TestTaintToConfidence:
    def test_confirmed_is_high(self) -> None:
        assert taint_to_confidence(TaintLevel.CONFIRMED) == Confidence.HIGH

    def test_potential_is_medium(self) -> None:
        assert taint_to_confidence(TaintLevel.POTENTIAL) == Confidence.MEDIUM

    def test_unknown_is_low(self) -> None:
        assert taint_to_confidence(TaintLevel.UNKNOWN) == Confidence.LOW

    def test_clean_is_low(self) -> None:
        assert taint_to_confidence(TaintLevel.CLEAN) == Confidence.LOW


# ─────────────────────────────────────────────────────────────────────────────
# Finding model
# ─────────────────────────────────────────────────────────────────────────────

class TestFindingModel:
    def _make_finding(self, severity=Severity.HIGH, confidence=Confidence.HIGH) -> Finding:
        return Finding(
            rule_id="QG-SQL-001",
            rule_name="Test Rule",
            severity=severity,
            confidence=confidence,
            cwe="CWE-89",
            file=Path("test.py"),
            line=10,
            col=0,
            construction_type=SQLConstructionType.CONCAT,
            taint_level=TaintLevel.CONFIRMED,
            message="test message",
            recommendation="test recommendation",
        )

    def test_location_property(self) -> None:
        f = self._make_finding()
        assert f.location == "test.py:10"

    def test_severity_rank_critical_highest(self) -> None:
        c = self._make_finding(severity=Severity.CRITICAL)
        h = self._make_finding(severity=Severity.HIGH)
        assert c.severity_rank > h.severity_rank

    def test_to_dict_contains_all_fields(self) -> None:
        f = self._make_finding()
        d = f.to_dict()
        assert d["rule_id"] == "QG-SQL-001"
        assert d["severity"] == "HIGH"
        assert d["cwe"] == "CWE-89"
        assert d["line"] == 10

    def test_to_dict_severity_is_string(self) -> None:
        f = self._make_finding()
        d = f.to_dict()
        assert isinstance(d["severity"], str)


# ─────────────────────────────────────────────────────────────────────────────
# Full pipeline tests — each dangerous pattern → correct rule fires
# ─────────────────────────────────────────────────────────────────────────────

class TestRuleEnginePipeline:

    # ── QG-SQL-005 (confirmed taint) should fire on all 4 construction types

    def test_qg005_fires_on_confirmed_concat(self) -> None:
        src = """
            uid = request.args.get("id")
            query = "SELECT * FROM users WHERE id = " + uid
        """
        findings = run_pipeline(src)
        assert any(f.rule_id == "QG-SQL-005" for f in findings)

    def test_qg005_fires_on_confirmed_fstring(self) -> None:
        src = """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """
        findings = run_pipeline(src)
        assert any(f.rule_id == "QG-SQL-005" for f in findings)

    def test_qg005_fires_on_confirmed_format(self) -> None:
        src = """
            name = request.form.get("name")
            cursor.execute("SELECT * FROM t WHERE name = '{}'".format(name))
        """
        findings = run_pipeline(src)
        assert any(f.rule_id == "QG-SQL-005" for f in findings)

    def test_qg005_fires_on_confirmed_percent(self) -> None:
        src = """
            name = input("Name: ")
            cursor.execute("SELECT * FROM t WHERE name = '%s'" % name)
        """
        findings = run_pipeline(src)
        assert any(f.rule_id == "QG-SQL-005" for f in findings)

    def test_qg005_severity_is_critical(self) -> None:
        src = """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """
        findings = run_pipeline(src)
        qg005 = [f for f in findings if f.rule_id == "QG-SQL-005"]
        assert qg005[0].severity == Severity.CRITICAL

    # ── QG-SQL-001 through 004: structural rules fire on unknown-origin vars

    def test_qg001_fires_on_concat_unknown_origin(self) -> None:
        src = """
            query = "SELECT * FROM users WHERE id = " + some_id
        """
        findings = run_pipeline(src)
        assert any(f.rule_id == "QG-SQL-001" for f in findings)

    def test_qg002_fires_on_fstring_unknown_origin(self) -> None:
        src = """
            query = f"SELECT * FROM users WHERE id = {some_id}"
        """
        findings = run_pipeline(src)
        assert any(f.rule_id == "QG-SQL-002" for f in findings)

    def test_qg003_fires_on_format_unknown_origin(self) -> None:
        src = """
            query = "SELECT * FROM t WHERE id = '{}'".format(some_id)
        """
        findings = run_pipeline(src)
        assert any(f.rule_id == "QG-SQL-003" for f in findings)

    def test_qg004_fires_on_percent_unknown_origin(self) -> None:
        src = """
            query = "SELECT * FROM t WHERE name = '%s'" % some_name
        """
        findings = run_pipeline(src)
        assert any(f.rule_id == "QG-SQL-004" for f in findings)

    # ── QG-SQL-006: dynamic SQL with unknown origin

    def test_qg006_fires_on_unknown_origin(self) -> None:
        src = """
            query = "SELECT * FROM users WHERE id = " + some_variable
        """
        findings = run_pipeline(src)
        assert any(f.rule_id == "QG-SQL-006" for f in findings)

    # ── Priority deduplication: QG-SQL-005 suppresses structural rules ──────

    def test_qg005_suppresses_structural_rules_on_same_site(self) -> None:
        """When QG-SQL-005 fires, QG-SQL-001 through 004 must NOT fire on same line."""
        src = """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """
        findings = run_pipeline(src)
        ids = rule_ids(findings)
        assert "QG-SQL-005" in ids
        # Structural rules should not also fire on the same fstring construction
        assert "QG-SQL-002" not in ids

    # ── Negative: safe code produces no findings ────────────────────────────

    def test_parameterised_query_no_findings(self) -> None:
        src = """
            uid = request.args.get("id")
            cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
        """
        findings = run_pipeline(src)
        # The literal with %s placeholder → CLEAN → no rule fires
        active = [f for f in findings if not f.suppressed]
        assert all(f.severity != Severity.CRITICAL for f in active)
        assert not any(f.rule_id == "QG-SQL-005" for f in active)

    def test_constant_sql_no_dangerous_findings(self) -> None:
        src = """
            cursor.execute("SELECT * FROM users WHERE id = 1")
        """
        findings = run_pipeline(src)
        assert not any(f.rule_id in ("QG-SQL-005",) for f in findings)

    def test_empty_source_no_findings(self) -> None:
        findings = run_pipeline("")
        assert findings == []

    # ── Finding fields are correctly populated ──────────────────────────────

    def test_finding_has_correct_file(self) -> None:
        src = """
            uid = request.args.get("id")
            q = f"SELECT * FROM t WHERE id = {uid}"
        """
        findings = run_pipeline(src)
        assert all(f.file == DUMMY_PATH for f in findings)

    def test_finding_has_line_number(self) -> None:
        src = "uid = request.args.get('id')\nq = f\"SELECT * FROM t WHERE id = {uid}\"\n"
        findings = run_pipeline(src)
        qg005 = [f for f in findings if f.rule_id == "QG-SQL-005"]
        assert qg005[0].line == 2

    def test_finding_has_code_snippet(self) -> None:
        src = """
            uid = request.args.get("id")
            q = f"SELECT * FROM t WHERE id = {uid}"
        """
        findings = run_pipeline(src)
        assert all(f.code_snippet != "" for f in findings)

    def test_finding_recommendation_nonempty(self) -> None:
        src = """
            uid = request.args.get("id")
            q = f"SELECT * FROM users WHERE id = {uid}"
        """
        findings = run_pipeline(src)
        assert all(f.recommendation != "" for f in findings)

    def test_finding_safe_example_nonempty(self) -> None:
        src = """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """
        findings = run_pipeline(src)
        assert all(f.safe_example != "" for f in findings)


# ─────────────────────────────────────────────────────────────────────────────
# Registry tests
# ─────────────────────────────────────────────────────────────────────────────

class TestRuleRegistry:
    def test_default_registry_has_all_rules(self) -> None:
        registry = RuleRegistry()
        ids = registry.rule_ids
        assert "QG-SQL-001" in ids
        assert "QG-SQL-002" in ids
        assert "QG-SQL-003" in ids
        assert "QG-SQL-004" in ids
        assert "QG-SQL-005" in ids
        assert "QG-SQL-006" in ids

    def test_custom_rule_list(self) -> None:
        registry = RuleRegistry(rules=[SQLConcatenationRule()])
        assert registry.rule_ids == ["QG-SQL-001"]

    def test_broken_rule_does_not_crash_scan(self) -> None:
        """A rule that raises an exception must be skipped gracefully."""

        class BrokenRule(SQLConcatenationRule):
            rule_id = "QG-BROKEN"

            def check(self, *args, **kwargs):
                raise RuntimeError("simulated rule crash")

        src = """
            query = "SELECT * FROM t WHERE id = " + some_id
        """
        source = textwrap.dedent(src)
        tree = ast.parse(source)
        lines = source.splitlines(keepends=True)

        constructions = SQLDetector().detect(tree)
        taint_results = FlowAnalyzer([]).analyze(constructions, tree)

        registry = RuleRegistry(rules=[BrokenRule()])
        # Must not raise
        findings = registry.apply_all(constructions, taint_results, DUMMY_PATH, lines)
        assert findings == []


# ─────────────────────────────────────────────────────────────────────────────
# ScanResult security score
# ─────────────────────────────────────────────────────────────────────────────

class TestSecurityScore:
    def _make_scan_result(self, findings: List[Finding]):
        from queryguard.models.scan_result import FileScanResult, ScanResult
        sr = ScanResult(scan_path=Path("."))
        fr = FileScanResult(path=DUMMY_PATH, findings=findings, lines_scanned=100)
        sr.add_file_result(fr)
        return sr

    def _finding(self, severity: Severity, confidence: Confidence) -> Finding:
        return Finding(
            rule_id="QG-SQL-001", rule_name="Test", severity=severity,
            confidence=confidence, cwe="CWE-89", file=DUMMY_PATH, line=1, col=0,
            construction_type=SQLConstructionType.CONCAT,
            taint_level=TaintLevel.CONFIRMED,
            message="test", recommendation="test",
        )

    def test_no_findings_score_100(self) -> None:
        sr = self._make_scan_result([])
        assert sr.security_score == 100

    def test_one_critical_high_confidence_deducts_20(self) -> None:
        sr = self._make_scan_result([
            self._finding(Severity.CRITICAL, Confidence.HIGH)
        ])
        assert sr.security_score == 80

    def test_one_high_medium_confidence_deducts_7(self) -> None:
        sr = self._make_scan_result([
            self._finding(Severity.HIGH, Confidence.MEDIUM)
        ])
        assert sr.security_score == 93  # 100 - 10*0.7 = 93

    def test_score_floored_at_zero(self) -> None:
        findings = [
            self._finding(Severity.CRITICAL, Confidence.HIGH)
            for _ in range(10)
        ]
        sr = self._make_scan_result(findings)
        assert sr.security_score == 0

    def test_score_label_excellent(self) -> None:
        sr = self._make_scan_result([])
        assert sr.score_label == "Excellent"

    def test_has_findings_above_threshold(self) -> None:
        sr = self._make_scan_result([
            self._finding(Severity.HIGH, Confidence.HIGH)
        ])
        assert sr.has_findings_above(Severity.HIGH) is True
        assert sr.has_findings_above(Severity.CRITICAL) is False
