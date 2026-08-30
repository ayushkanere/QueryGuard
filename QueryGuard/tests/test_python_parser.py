"""Tests for queryguard.parser — PythonParser and ParseResult."""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

from queryguard.parser.base_parser import ParseError, ParseResult
from queryguard.parser.python_parser import PythonParser

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def write_py(tmp_path: Path, content: str, filename: str = "sample.py") -> Path:
    """Write *content* to a .py file and return its path.
    
    Uses write_bytes with explicit UTF-8 encoding to avoid Windows CRLF
    conversion that write_text performs by default.
    """
    p = tmp_path / filename
    # textwrap.dedent then encode as bytes to keep LF line endings on Windows
    p.write_bytes(textwrap.dedent(content).encode("utf-8"))
    return p


# ─────────────────────────────────────────────────────────────────────────────
# PythonParser — successful parse cases
# ─────────────────────────────────────────────────────────────────────────────

class TestPythonParserSuccess:
    def setup_method(self) -> None:
        self.parser = PythonParser()

    def test_simple_module_parsed(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, "x = 1\n")
        result = self.parser.parse(p)
        assert result.success is True
        assert result.tree is not None
        assert isinstance(result.tree, ast.Module)

    def test_language_is_python(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, "pass\n")
        result = self.parser.parse(p)
        assert result.language == "python"

    def test_path_stored_on_result(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, "pass\n")
        result = self.parser.parse(p)
        assert result.path == p

    def test_source_stored_on_result(self, tmp_path: Path) -> None:
        src = "x = 42\n"
        p = write_py(tmp_path, src)
        result = self.parser.parse(p)
        assert result.source == src

    def test_lines_populated(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, "a = 1\nb = 2\nc = 3\n")
        result = self.parser.parse(p)
        assert len(result.lines) == 3

    def test_no_errors_on_valid_file(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, "def foo(): pass\n")
        result = self.parser.parse(p)
        assert result.errors == []

    def test_multiline_function_parsed(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, """
            def add(a, b):
                return a + b

            result = add(1, 2)
        """)
        result = self.parser.parse(p)
        assert result.success is True
        # Verify we can walk the tree
        func_defs = [n for n in ast.walk(result.tree) if isinstance(n, ast.FunctionDef)]
        assert len(func_defs) == 1
        assert func_defs[0].name == "add"

    def test_utf8_bom_file_parsed(self, tmp_path: Path) -> None:
        p = tmp_path / "bom.py"
        p.write_bytes(b"\xef\xbb\xbf# coding: utf-8\nx = 1\n")  # BOM + content
        result = self.parser.parse(p)
        assert result.success is True

    def test_latin1_file_parsed(self, tmp_path: Path) -> None:
        p = tmp_path / "legacy.py"
        # 0xe9 = é in latin-1, not valid UTF-8
        p.write_bytes(b"# caf\xe9\nx = 1\n")
        result = self.parser.parse(p)
        assert result.success is True

    def test_fstring_parsed(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, 'name = "world"\nprint(f"hello {name}")\n')
        result = self.parser.parse(p)
        assert result.success is True


# ─────────────────────────────────────────────────────────────────────────────
# PythonParser — error / edge cases
# ─────────────────────────────────────────────────────────────────────────────

class TestPythonParserErrors:
    def setup_method(self) -> None:
        self.parser = PythonParser()

    def test_syntax_error_returns_failed_result(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, "def foo(\n")  # Incomplete function def
        result = self.parser.parse(p)
        assert result.success is False
        assert result.tree is None
        assert len(result.errors) > 0

    def test_syntax_error_message_populated(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, "def foo(\n")
        result = self.parser.parse(p)
        assert any("SyntaxError" in e.message for e in result.errors)

    def test_empty_file_succeeds(self, tmp_path: Path) -> None:
        p = tmp_path / "empty.py"
        p.write_bytes(b"")
        result = self.parser.parse(p)
        assert result.success is True
        assert result.errors == []

    def test_whitespace_only_file_succeeds(self, tmp_path: Path) -> None:
        p = write_py(tmp_path, "   \n\n   \n")
        result = self.parser.parse(p)
        assert result.success is True

    def test_nonexistent_file_returns_failed_result(self, tmp_path: Path) -> None:
        p = tmp_path / "ghost.py"
        result = self.parser.parse(p)
        assert result.success is False
        assert len(result.errors) > 0

    def test_file_with_null_bytes_fails_gracefully(self, tmp_path: Path) -> None:
        p = tmp_path / "nullbytes.py"
        p.write_bytes(b"x = 1\x00\ny = 2\n")
        result = self.parser.parse(p)
        # Should not raise — either success=False or success=True depending on Python version
        assert isinstance(result.success, bool)

    def test_oversized_file_skipped(self, tmp_path: Path) -> None:
        # Create a file > 10 MB
        p = tmp_path / "huge.py"
        p.write_bytes(b"x = 1\n" * 2_000_000)  # ~12 MB
        result = self.parser.parse(p)
        assert result.success is False
        assert any("too large" in e.message.lower() for e in result.errors)


# ─────────────────────────────────────────────────────────────────────────────
# ParseResult helpers
# ─────────────────────────────────────────────────────────────────────────────

class TestParseResultHelpers:
    def _make_result(self, source: str) -> ParseResult:
        lines = source.splitlines(keepends=True)
        return ParseResult(
            path=Path("test.py"),
            source=source,
            tree=ast.parse(source),
            lines=lines,
            language="python",
            success=True,
        )

    def test_get_line_returns_correct_line(self) -> None:
        result = self._make_result("line1\nline2\nline3\n")
        assert result.get_line(1) == "line1"
        assert result.get_line(2) == "line2"
        assert result.get_line(3) == "line3"

    def test_get_line_out_of_range_returns_empty(self) -> None:
        result = self._make_result("only_one_line\n")
        assert result.get_line(999) == ""
        assert result.get_line(0) == ""

    def test_get_snippet_returns_context_lines(self) -> None:
        source = "\n".join(f"line{i}" for i in range(1, 11)) + "\n"
        result = self._make_result(source)
        snippet = result.get_snippet(5, context=2)
        line_nums = [ln for ln, _ in snippet]
        assert line_nums == [3, 4, 5, 6, 7]

    def test_get_snippet_clamps_at_boundaries(self) -> None:
        result = self._make_result("a\nb\nc\n")
        snippet = result.get_snippet(1, context=5)
        # Should not go below line 1
        assert snippet[0][0] == 1

    def test_get_snippet_clamps_at_end(self) -> None:
        result = self._make_result("a\nb\nc\n")
        snippet = result.get_snippet(3, context=5)
        assert snippet[-1][0] == 3


# ─────────────────────────────────────────────────────────────────────────────
# ParseError
# ─────────────────────────────────────────────────────────────────────────────

class TestParseError:
    def test_str_with_line(self) -> None:
        err = ParseError(message="unexpected EOF", line=42)
        assert "42" in str(err)
        assert "unexpected EOF" in str(err)

    def test_str_without_line(self) -> None:
        err = ParseError(message="permission denied")
        assert "permission denied" in str(err)
        assert "line" not in str(err)
