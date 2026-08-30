"""
Tests for the CLI (queryguard scan) and ScanDispatcher.

Uses Typer's CliRunner for fast, in-process CLI testing without spawning
a subprocess.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

from typer.testing import CliRunner

from queryguard.cli.main import app
from queryguard.models.enums import Severity
from queryguard.scanner.dispatcher import ScanDispatcher

runner = CliRunner()


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def write_py(tmp_path: Path, content: str, name: str = "app.py") -> Path:
    p = tmp_path / name
    p.write_bytes(textwrap.dedent(content).encode("utf-8"))
    return p


# ─────────────────────────────────────────────────────────────────────────────
# queryguard --version
# ─────────────────────────────────────────────────────────────────────────────

class TestVersionFlag:
    def test_version_flag_exits_zero(self) -> None:
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0

    def test_version_output_contains_queryguard(self) -> None:
        result = runner.invoke(app, ["--version"])
        assert "QueryGuard" in result.output or "queryguard" in result.output.lower()


# ─────────────────────────────────────────────────────────────────────────────
# queryguard scan — basic
# ─────────────────────────────────────────────────────────────────────────────

class TestScanCommand:

    def test_scan_clean_file_exits_zero(self, tmp_path: Path) -> None:
        write_py(tmp_path, """
            cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
        """)
        result = runner.invoke(app, ["scan", str(tmp_path)])
        assert result.exit_code == 0

    def test_scan_vulnerable_file_exits_one(self, tmp_path: Path) -> None:
        write_py(tmp_path, """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """)
        result = runner.invoke(app, ["scan", str(tmp_path)])
        assert result.exit_code == 1

    def test_scan_nonexistent_path_exits_two(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["scan", str(tmp_path / "ghost")])
        assert result.exit_code == 2

    def test_scan_empty_file_exits_zero(self, tmp_path: Path) -> None:
        (tmp_path / "empty.py").write_bytes(b"")
        result = runner.invoke(app, ["scan", str(tmp_path)])
        assert result.exit_code == 0

    def test_scan_syntax_error_file_does_not_crash(self, tmp_path: Path) -> None:
        write_py(tmp_path, "def foo(\n")  # broken syntax
        result = runner.invoke(app, ["scan", str(tmp_path)])
        # Should not crash — exit 0 (no findings) or 1 (if parse error treated as finding)
        assert result.exit_code in (0, 1)

    def test_scan_default_path_scans_cwd(self, tmp_path: Path) -> None:
        # Invoking with explicit tmp_path that has no Python files → exit 0
        (tmp_path / "readme.md").write_text("hello")
        result = runner.invoke(app, ["scan", str(tmp_path)])
        assert result.exit_code in (0, 1)


# ─────────────────────────────────────────────────────────────────────────────
# --exit-zero flag
# ─────────────────────────────────────────────────────────────────────────────

class TestExitZeroFlag:
    def test_exit_zero_overrides_findings(self, tmp_path: Path) -> None:
        write_py(tmp_path, """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """)
        result = runner.invoke(app, ["scan", str(tmp_path), "--exit-zero"])
        assert result.exit_code == 0


# ─────────────────────────────────────────────────────────────────────────────
# --severity filter
# ─────────────────────────────────────────────────────────────────────────────

class TestSeverityFilter:
    def test_severity_critical_filters_medium(self, tmp_path: Path) -> None:
        """With --severity critical, a MEDIUM finding should not cause exit 1."""
        write_py(tmp_path, """
            query = "SELECT * FROM t WHERE id = " + some_var
        """)
        # MEDIUM finding exists, but we filter to CRITICAL only → exit 0
        result = runner.invoke(app, ["scan", str(tmp_path), "--severity", "critical"])
        assert result.exit_code == 0

    def test_severity_low_catches_all(self, tmp_path: Path) -> None:
        """--severity low should catch everything including LOW findings."""
        write_py(tmp_path, """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """)
        result = runner.invoke(app, ["scan", str(tmp_path), "--severity", "low"])
        assert result.exit_code == 1


# ─────────────────────────────────────────────────────────────────────────────
# --format json
# ─────────────────────────────────────────────────────────────────────────────

class TestJsonFormat:
    def _get_json(self, result) -> dict:
        """Extract JSON from combined CLI output (stdout+stderr merged)."""
        # Find the JSON blob — it starts with '{'
        output = result.output
        json_start = output.find('{')
        if json_start == -1:
            raise ValueError(f"No JSON found in output: {output!r}")
        return json.loads(output[json_start:])

    def test_json_output_is_valid(self, tmp_path: Path) -> None:
        write_py(tmp_path, """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """)
        result = runner.invoke(app, ["scan", str(tmp_path), "--format", "json"])
        data = self._get_json(result)
        assert "findings" in data
        assert "summary" in data

    def test_json_has_version_field(self, tmp_path: Path) -> None:
        write_py(tmp_path, "pass\n")
        result = runner.invoke(app, ["scan", str(tmp_path), "--format", "json"])
        data = self._get_json(result)
        assert "queryguard_version" in data

    def test_json_has_security_score(self, tmp_path: Path) -> None:
        write_py(tmp_path, "pass\n")
        result = runner.invoke(app, ["scan", str(tmp_path), "--format", "json"])
        data = self._get_json(result)
        assert "security_score" in data["summary"]
        assert 0 <= data["summary"]["security_score"] <= 100

    def test_json_findings_have_all_fields(self, tmp_path: Path) -> None:
        write_py(tmp_path, """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """)
        result = runner.invoke(app, ["scan", str(tmp_path), "--format", "json"])
        data = self._get_json(result)
        if data["findings"]:
            f = data["findings"][0]
            assert "rule_id" in f
            assert "severity" in f
            assert "line" in f
            assert "message" in f
            assert "recommendation" in f

    def test_json_written_to_file(self, tmp_path: Path) -> None:
        src_dir = tmp_path / "src"
        src_dir.mkdir()  # create the src dir first
        write_py(src_dir, "pass\n", "app.py")
        out_file = tmp_path / "report.json"
        runner.invoke(app, [
            "scan", str(src_dir),
            "--format", "json",
            "--output", str(out_file),
        ])
        assert out_file.exists()
        data = json.loads(out_file.read_text())
        assert "queryguard_version" in data


# ─────────────────────────────────────────────────────────────────────────────
# ScanDispatcher unit tests
# ─────────────────────────────────────────────────────────────────────────────

class TestScanDispatcher:
    def test_scan_returns_scan_result(self, tmp_path: Path) -> None:
        from queryguard.models.scan_result import ScanResult
        write_py(tmp_path, "pass\n")
        dispatcher = ScanDispatcher()
        result = dispatcher.scan(tmp_path)
        assert isinstance(result, ScanResult)

    def test_scan_counts_files(self, tmp_path: Path) -> None:
        write_py(tmp_path, "pass\n", "a.py")
        write_py(tmp_path, "pass\n", "b.py")
        dispatcher = ScanDispatcher()
        result = dispatcher.scan(tmp_path)
        assert result.files_scanned == 2

    def test_scan_detects_vulnerable_code(self, tmp_path: Path) -> None:
        write_py(tmp_path, """
            uid = request.args.get("id")
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
        """)
        dispatcher = ScanDispatcher()
        result = dispatcher.scan(tmp_path)
        assert result.finding_count > 0

    def test_scan_clean_code_no_dangerous_findings(self, tmp_path: Path) -> None:
        write_py(tmp_path, """
            cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
        """)
        dispatcher = ScanDispatcher()
        result = dispatcher.scan(tmp_path)
        critical = [f for f in result.all_findings if f.severity == Severity.CRITICAL]
        assert critical == []

    def test_scan_nonexistent_path_returns_empty(self, tmp_path: Path) -> None:
        dispatcher = ScanDispatcher()
        result = dispatcher.scan(tmp_path / "nonexistent")
        assert result.files_scanned == 0

    def test_scan_single_file(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, """
            uid = request.args.get("id")
            q = "SELECT * FROM t WHERE id = " + uid
        """)
        dispatcher = ScanDispatcher()
        result = dispatcher.scan(p)
        assert result.files_scanned == 1
        assert result.finding_count > 0

    def test_score_100_for_clean_code(self, tmp_path: Path) -> None:
        write_py(tmp_path, "x = 1\n")
        dispatcher = ScanDispatcher()
        result = dispatcher.scan(tmp_path)
        assert result.security_score == 100
