"""Tests for queryguard.scanner.discovery"""

from __future__ import annotations

from pathlib import Path

import pytest

from queryguard.scanner.discovery import (
    DiscoveredFile,
    DiscoveryConfig,
    FileDiscoverer,
    IgnorePatternMatcher,
    load_ignore_matcher,
)

# ─────────────────────────────────────────────────────────────────────────────
# IgnorePatternMatcher tests
# ─────────────────────────────────────────────────────────────────────────────


class TestIgnorePatternMatcher:
    def test_empty_patterns_match_nothing(self, tmp_path: Path) -> None:
        matcher = IgnorePatternMatcher([])
        assert matcher.is_ignored(tmp_path / "foo.py", tmp_path) is False

    def test_comment_lines_are_ignored(self, tmp_path: Path) -> None:
        matcher = IgnorePatternMatcher(["# this is a comment", ""])
        assert matcher.is_ignored(tmp_path / "anything.py", tmp_path) is False

    def test_filename_glob_match(self, tmp_path: Path) -> None:
        matcher = IgnorePatternMatcher(["*.py"])
        assert matcher.is_ignored(tmp_path / "app.py", tmp_path) is True
        assert matcher.is_ignored(tmp_path / "app.js", tmp_path) is False

    def test_relative_path_match(self, tmp_path: Path) -> None:
        matcher = IgnorePatternMatcher(["tests/*.py"])
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        assert matcher.is_ignored(tests_dir / "test_foo.py", tmp_path) is True
        assert matcher.is_ignored(tmp_path / "src" / "test_foo.py", tmp_path) is False

    def test_directory_pattern(self, tmp_path: Path) -> None:
        matcher = IgnorePatternMatcher(["migrations/"])
        mig_dir = tmp_path / "migrations"
        assert matcher.is_ignored(mig_dir, tmp_path) is True

    def test_load_from_nonexistent_file_returns_empty(self, tmp_path: Path) -> None:
        matcher = IgnorePatternMatcher.from_file(tmp_path / ".queryguardignore")
        assert matcher.is_ignored(tmp_path / "any.py", tmp_path) is False

    def test_load_from_file_reads_patterns(self, tmp_path: Path) -> None:
        ignore_file = tmp_path / ".queryguardignore"
        ignore_file.write_text("generated_*.py\n# comment\n", encoding="utf-8")
        matcher = IgnorePatternMatcher.from_file(ignore_file)
        assert matcher.is_ignored(tmp_path / "generated_models.py", tmp_path) is True
        assert matcher.is_ignored(tmp_path / "manual.py", tmp_path) is False


# ─────────────────────────────────────────────────────────────────────────────
# FileDiscoverer tests
# ─────────────────────────────────────────────────────────────────────────────


class TestFileDiscoverer:
    def _discover(self, root: Path, **cfg_kwargs) -> list[DiscoveredFile]:
        config = DiscoveryConfig(**cfg_kwargs) if cfg_kwargs else DiscoveryConfig()
        discoverer = FileDiscoverer(config=config)
        return list(discoverer.discover(root))

    # --- Basic discovery ---

    def test_discovers_python_files(self, tmp_project: Path) -> None:
        files = self._discover(tmp_project)
        paths = [f.rel_path for f in files]
        # Should find app.py, models.py, db.py, and test_something.py
        assert any("app.py" in p for p in paths)
        assert any("models.py" in p for p in paths)
        assert any("db.py" in p for p in paths)

    def test_skips_non_python_files(self, tmp_project: Path) -> None:
        files = self._discover(tmp_project)
        assert all(f.extension == ".py" for f in files)

    def test_skips_venv_directory(self, tmp_project: Path) -> None:
        files = self._discover(tmp_project)
        paths = [f.rel_path for f in files]
        assert not any("venv" in p for p in paths)

    def test_skips_hidden_directories(self, tmp_path: Path) -> None:
        hidden = tmp_path / ".hidden_cache"
        hidden.mkdir()
        (hidden / "secret.py").write_text("x = 1", encoding="utf-8")
        (tmp_path / "visible.py").write_text("y = 2", encoding="utf-8")

        files = self._discover(tmp_path)
        paths = [f.rel_path for f in files]
        assert any("visible.py" in p for p in paths)
        assert not any(".hidden_cache" in p for p in paths)

    # --- Single file input ---

    def test_single_file_discovery(self, tmp_path: Path) -> None:
        py_file = tmp_path / "only.py"
        py_file.write_text("pass\n", encoding="utf-8")
        files = self._discover(py_file)
        assert len(files) == 1
        assert files[0].path == py_file

    def test_single_unsupported_file_returns_empty(self, tmp_path: Path) -> None:
        txt_file = tmp_path / "notes.txt"
        txt_file.write_text("hello\n", encoding="utf-8")
        files = self._discover(txt_file)
        assert files == []

    # --- Error handling ---

    def test_nonexistent_path_raises_value_error(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="does not exist"):
            self._discover(tmp_path / "nonexistent")

    # --- Size filtering ---

    def test_large_file_skipped_when_limit_set(self, tmp_path: Path) -> None:
        large = tmp_path / "big.py"
        large.write_bytes(b"x = 1\n" * 1000)  # ~6 KB
        files = self._discover(tmp_path, max_file_size_kb=1)
        assert not any(f.path == large for f in files)

    def test_file_within_size_limit_included(self, tmp_path: Path) -> None:
        small = tmp_path / "small.py"
        small.write_text("x = 1\n", encoding="utf-8")
        files = self._discover(tmp_path, max_file_size_kb=100)
        assert any(f.path == small for f in files)

    # --- Extension filtering ---

    def test_custom_extension_filter(self, tmp_path: Path) -> None:
        (tmp_path / "script.py").write_text("pass\n")
        (tmp_path / "script.pyw").write_text("pass\n")
        files = self._discover(tmp_path, extensions={".pyw"})
        assert len(files) == 1
        assert files[0].extension == ".pyw"

    # --- Ignore patterns ---

    def test_ignore_pattern_excludes_file(self, tmp_path: Path) -> None:
        (tmp_path / "generated_code.py").write_text("# auto-generated\n")
        (tmp_path / "main.py").write_text("# manual\n")

        matcher = IgnorePatternMatcher(["generated_*.py"])
        config = DiscoveryConfig()
        discoverer = FileDiscoverer(config=config, ignore_matcher=matcher)
        files = list(discoverer.discover(tmp_path))
        paths = [f.rel_path for f in files]

        assert not any("generated_code.py" in p for p in paths)
        assert any("main.py" in p for p in paths)

    # --- DiscoveredFile attributes ---

    def test_discovered_file_has_correct_attributes(self, tmp_path: Path) -> None:
        py_file = tmp_path / "check.py"
        py_file.write_text("print('hi')\n", encoding="utf-8")

        files = self._discover(py_file)
        assert len(files) == 1
        f = files[0]
        assert f.path == py_file
        assert f.extension == ".py"
        assert f.size_bytes > 0
        assert f.rel_path == "check.py"


# ─────────────────────────────────────────────────────────────────────────────
# load_ignore_matcher tests
# ─────────────────────────────────────────────────────────────────────────────


class TestLoadIgnoreMatcher:
    def test_finds_ignore_file_in_root(self, tmp_path: Path) -> None:
        ignore = tmp_path / ".queryguardignore"
        ignore.write_text("*.log\n", encoding="utf-8")
        matcher = load_ignore_matcher(tmp_path)
        assert matcher.is_ignored(tmp_path / "app.log", tmp_path) is True

    def test_returns_empty_matcher_when_no_ignore_file(self, tmp_path: Path) -> None:
        matcher = load_ignore_matcher(tmp_path)
        assert matcher.is_ignored(tmp_path / "anything.py", tmp_path) is False
