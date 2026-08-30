"""
Python source file parser for QueryGuard.

Uses the stdlib ``ast`` module — zero additional dependencies.

Encoding strategy
-----------------
Python source files are almost always UTF-8, but occasionally latin-1 or
cp1252 appear in legacy projects.  We attempt UTF-8 first, then fall back
to latin-1 (which never raises a decode error because it maps every byte to
a Unicode code point 1:1), matching the behaviour of Python's own tokeniser.

Error resilience
----------------
A SyntaxError in one file must never crash the overall scan.  This parser
catches all expected failure modes and surfaces them as ParseError entries
inside ParseResult, always returning a result object rather than raising.
"""

from __future__ import annotations

import ast
import logging
from pathlib import Path
from typing import List, Optional, Tuple

from queryguard.parser.base_parser import BaseParser, ParseError, ParseResult

logger = logging.getLogger(__name__)

# Maximum file size we will attempt to parse (10 MB).
# Larger files are almost certainly generated or minified.
_MAX_BYTES = 10 * 1024 * 1024

# Encoding fallback chain
_ENCODINGS = ("utf-8", "utf-8-sig", "latin-1")


class PythonParser(BaseParser):
    """Parse Python source files into an ``ast.Module`` tree.

    This is the only parser implemented in the MVP.  The architecture
    intentionally makes it trivial to add future parsers (JavaScript, PHP …)
    by subclassing :class:`~queryguard.parser.base_parser.BaseParser`.
    """

    def parse(self, path: Path) -> ParseResult:
        """Parse a Python source file.

        Args:
            path: Absolute path to a ``.py`` file.

        Returns:
            A :class:`~queryguard.parser.base_parser.ParseResult` that is
            always populated — even when parsing fails — so callers can
            treat every return value the same way.
        """
        # ── Read source ────────────────────────────────────────────────────
        source, errors = self._read_source(path)
        if source is None:
            # Unrecoverable read failure — return a failed result
            return ParseResult(
                path=path,
                source="",
                tree=None,
                lines=[],
                errors=errors,
                language="python",
                success=False,
            )

        lines = source.splitlines(keepends=True)

        # ── Parse AST ──────────────────────────────────────────────────────
        tree, parse_errors = self._parse_ast(source, path)
        errors.extend(parse_errors)

        success = tree is not None
        if not success:
            logger.info("Failed to parse %s — see ParseResult.errors", path)

        return ParseResult(
            path=path,
            source=source,
            tree=tree,
            lines=lines,
            errors=errors,
            language="python",
            success=success,
        )

    # ── Private helpers ────────────────────────────────────────────────────

    def _read_source(self, path: Path) -> Tuple[Optional[str], List[ParseError]]:
        """Read and decode *path* with encoding fallback.

        Args:
            path: File to read.

        Returns:
            A tuple of (decoded_source_or_None, list_of_errors).
        """
        errors: List[ParseError] = []

        # Size guard
        try:
            size = path.stat().st_size
        except OSError as exc:
            msg = f"Cannot stat file: {exc}"
            logger.warning("%s: %s", path, msg)
            errors.append(ParseError(message=msg))
            return None, errors

        if size == 0:
            logger.debug("Empty file: %s", path)
            return "", errors

        if size > _MAX_BYTES:
            msg = f"File too large to parse ({size // 1024} KB > {_MAX_BYTES // 1024} KB limit)"
            logger.info("%s: %s", path, msg)
            errors.append(ParseError(message=msg))
            return None, errors

        # Permission guard
        try:
            raw = path.read_bytes()
        except PermissionError as exc:
            msg = f"Permission denied: {exc}"
            logger.warning("%s: %s", path, msg)
            errors.append(ParseError(message=msg))
            return None, errors
        except OSError as exc:
            msg = f"OS error reading file: {exc}"
            logger.warning("%s: %s", path, msg)
            errors.append(ParseError(message=msg))
            return None, errors

        # Encoding fallback chain
        source: Optional[str] = None
        for encoding in _ENCODINGS:
            try:
                source = raw.decode(encoding)
                break
            except UnicodeDecodeError:
                continue

        if source is None:
            msg = "Could not decode file with any supported encoding"
            logger.warning("%s: %s", path, msg)
            errors.append(ParseError(message=msg))
            return None, errors

        # Strip BOM character if present (survives utf-8-sig but can confuse ast)
        source = source.lstrip("\ufeff")

        # Normalise line endings to LF so stored source is consistent cross-platform
        source = source.replace("\r\n", "\n").replace("\r", "\n")

        return source, errors

    def _parse_ast(
        self, source: str, path: Path
    ) -> Tuple[Optional[ast.AST], List[ParseError]]:
        """Attempt to parse *source* into an AST.

        Args:
            source: Decoded Python source text.
            path:   Original file path (used only for logging).

        Returns:
            A tuple of (ast_tree_or_None, list_of_errors).
        """
        errors: List[ParseError] = []

        if not source.strip():
            # Empty / whitespace-only file — valid but nothing to analyse
            logger.debug("Source is empty after strip: %s", path)
            return ast.parse(""), errors

        try:
            tree = ast.parse(source, filename=str(path), type_comments=False)
            return tree, errors
        except SyntaxError as exc:
            msg = f"SyntaxError: {exc.msg}"
            logger.info("%s: %s (line %s)", path, msg, exc.lineno)
            errors.append(ParseError(message=msg, line=exc.lineno, col=exc.offset))
            return None, errors
        except ValueError as exc:
            # ast.parse raises ValueError for embedded null bytes
            msg = f"ValueError during parse: {exc}"
            logger.warning("%s: %s", path, msg)
            errors.append(ParseError(message=msg))
            return None, errors
