"""
Shared pytest fixtures for QueryGuard tests.

Fixtures defined here are available to all test modules without importing.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest


@pytest.fixture
def tmp_project(tmp_path: Path) -> Path:
    """Create a minimal project directory structure for scanner tests.

    Layout::

        tmp_project/
        ├── src/
        │   ├── app.py          (contains SQL code)
        │   ├── models.py       (empty)
        │   └── utils/
        │       └── db.py       (contains SQL code)
        ├── tests/
        │   └── test_something.py
        ├── venv/               (should be skipped)
        │   └── lib.py
        └── README.md           (not Python — should be skipped)

    Returns:
        Path to the temporary project root.
    """
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("# app\n", encoding="utf-8")
    (src / "models.py").write_text("# models\n", encoding="utf-8")

    utils = src / "utils"
    utils.mkdir()
    (utils / "db.py").write_text("# db utils\n", encoding="utf-8")

    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_something.py").write_text("# tests\n", encoding="utf-8")

    venv = tmp_path / "venv"
    venv.mkdir()
    (venv / "lib.py").write_text("# should not be found\n", encoding="utf-8")

    (tmp_path / "README.md").write_text("# readme\n", encoding="utf-8")

    return tmp_path


@pytest.fixture
def python_source_file(tmp_path: Path):
    """Factory fixture: returns a function that writes a .py file.

    Usage in tests::

        def test_something(python_source_file):
            path = python_source_file("x = 1")
            ...
    """

    def _write(content: str, filename: str = "sample.py") -> Path:
        content = textwrap.dedent(content)
        p = tmp_path / filename
        p.write_text(content, encoding="utf-8")
        return p

    return _write
