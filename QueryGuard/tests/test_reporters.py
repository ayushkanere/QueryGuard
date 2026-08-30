"""
Tests for QueryGuard Reporters (TerminalReporter, JSONReporter, HTMLReporter).
"""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest

from queryguard.models.enums import (
    Confidence,
    Severity,
    SQLConstructionType,
    TaintLevel,
)
from queryguard.models.finding import Finding
from queryguard.models.scan_result import ScanResult
from queryguard.reporters.html_reporter import HTMLReporter
from queryguard.reporters.json_reporter import JSONReporter
from queryguard.reporters.terminal import TerminalReporter


@pytest.fixture
def sample_finding() -> Finding:
    return Finding(
        rule_id="QG_SQL_001",
        rule_name="Unsafe SQL String Concatenation",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-89",
        file=Path("app.py"),
        line=12,
        col=4,
        construction_type=SQLConstructionType.CONCAT,
        taint_level=TaintLevel.CONFIRMED,
        message="SQL query constructed via string concatenation with external input.",
        recommendation="Use parameterised queries.",
        code_snippet="cursor.execute('SELECT * FROM users WHERE id = ' + uid)",
        safe_example="cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))",
        taint_source="request.args.get('id')",
        taint_source_line=10,
    )


@pytest.fixture
def sample_scan_result(sample_finding: Finding) -> ScanResult:
    from queryguard.models.scan_result import FileScanResult
    result = ScanResult(scan_path=Path("."))
    file_res = FileScanResult(
        path=Path("app.py"),
        findings=[sample_finding],
        lines_scanned=150,
    )
    result.file_results[str(file_res.path)] = file_res
    return result


class TestTerminalReporter:
    def test_terminal_reporter_renders_without_error(self, sample_scan_result: ScanResult) -> None:
        buf = StringIO()
        reporter = TerminalReporter(output=buf, no_colour=True)
        reporter.render(sample_scan_result)
        out = buf.getvalue()
        assert "QueryGuard" in out
        assert "Security Score" in out
        assert "QG_SQL_001" in out

    def test_terminal_reporter_clean_scan(self) -> None:
        buf = StringIO()
        reporter = TerminalReporter(output=buf, no_colour=True)
        empty_result = ScanResult(scan_path=Path("."))
        reporter.render(empty_result)
        out = buf.getvalue()
        assert "No findings detected" in out


class TestJSONReporter:
    def test_json_reporter_render_dict(self, sample_scan_result: ScanResult) -> None:
        reporter = JSONReporter()
        data = reporter.generate_dict(sample_scan_result)
        assert data["queryguard_version"] == "0.1.0"
        assert data["summary"]["files_scanned"] == 1
        assert len(data["findings"]) == 1
        assert data["findings"][0]["rule_id"] == "QG_SQL_001"

    def test_json_reporter_write_to_file(self, sample_scan_result: ScanResult, tmp_path: Path) -> None:
        out_file = tmp_path / "report.json"
        reporter = JSONReporter(output=out_file)
        reporter.write(sample_scan_result)
        assert out_file.exists()
        parsed = json.loads(out_file.read_text(encoding="utf-8"))
        assert parsed["summary"]["finding_count"] == 1

    def test_json_reporter_min_severity_filter(self, sample_scan_result: ScanResult) -> None:
        reporter = JSONReporter()
        # Filter for CRITICAL, sample_finding is HIGH -> should be filtered out
        data = reporter.generate_dict(sample_scan_result, min_severity=Severity.CRITICAL)
        assert len(data["findings"]) == 0


class TestHTMLReporter:
    def test_html_reporter_renders_html_string(self, sample_scan_result: ScanResult) -> None:
        reporter = HTMLReporter()
        html_content = reporter.render(sample_scan_result)
        assert "<!DOCTYPE html>" in html_content
        assert "QueryGuard" in html_content
        assert "QG_SQL_001" in html_content
        assert "Unsafe SQL String Concatenation" in html_content
        assert "Use parameterised queries" in html_content

    def test_html_reporter_write_to_file(self, sample_scan_result: ScanResult, tmp_path: Path) -> None:
        out_file = tmp_path / "dashboard.html"
        reporter = HTMLReporter(output=out_file)
        reporter.write(sample_scan_result)
        assert out_file.exists()
        content = out_file.read_text(encoding="utf-8")
        assert "QueryGuard Security Scan Report" in content

    def test_html_reporter_clean_scan(self) -> None:
        reporter = HTMLReporter()
        empty_result = ScanResult(scan_path=Path("."))
        html_content = reporter.render(empty_result)
        assert "No Vulnerabilities Detected" in html_content
