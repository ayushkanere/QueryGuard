"""Tests for queryguard.scanner.language"""

from __future__ import annotations

from pathlib import Path

from queryguard.models.enums import Language
from queryguard.scanner.language import (
    detect_language,
    is_supported,
    supported_extensions,
)


class TestDetectLanguage:
    def test_py_extension_returns_python(self, tmp_path: Path) -> None:
        assert detect_language(tmp_path / "app.py") == Language.PYTHON

    def test_uppercase_extension_normalised(self, tmp_path: Path) -> None:
        assert detect_language(tmp_path / "App.PY") == Language.PYTHON

    def test_unknown_extension_returns_unsupported(self, tmp_path: Path) -> None:
        assert detect_language(tmp_path / "main.go") == Language.UNSUPPORTED

    def test_no_extension_returns_unsupported(self, tmp_path: Path) -> None:
        assert detect_language(tmp_path / "Makefile") == Language.UNSUPPORTED

    def test_js_returns_unsupported_in_mvp(self, tmp_path: Path) -> None:
        # JavaScript is planned but not yet implemented
        assert detect_language(tmp_path / "app.js") == Language.UNSUPPORTED


class TestIsSupported:
    def test_python_file_is_supported(self, tmp_path: Path) -> None:
        assert is_supported(tmp_path / "module.py") is True

    def test_text_file_not_supported(self, tmp_path: Path) -> None:
        assert is_supported(tmp_path / "README.md") is False


class TestSupportedExtensions:
    def test_returns_frozenset(self) -> None:
        exts = supported_extensions()
        assert isinstance(exts, frozenset)

    def test_contains_python(self) -> None:
        assert ".py" in supported_extensions()
