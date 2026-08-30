"""
Abstract base parser — the interface every language parser must implement.

All language parsers (Python, JS, PHP, …) inherit from BaseParser and
produce a ParseResult.  The rest of QueryGuard only talks to ParseResult,
never to the parser itself, keeping the analysis layer language-agnostic.
"""

from __future__ import annotations

import ast
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


@dataclass
class ParseError:
    """A non-fatal error encountered while parsing a source file.

    Attributes:
        message:  Human-readable description of the problem.
        line:     Line number where the error occurred (1-indexed), if known.
        col:      Column offset, if known.
    """

    message: str
    line: Optional[int] = None
    col: Optional[int] = None

    def __str__(self) -> str:
        if self.line is not None:
            return f"line {self.line}: {self.message}"
        return self.message


@dataclass
class ParseResult:
    """The output of parsing a single source file.

    Attributes:
        path:         Absolute path to the parsed file.
        source:       Raw source text (decoded).
        tree:         Language-specific AST.  For Python files this is an
                      ``ast.Module``; None if parsing failed completely.
        lines:        Source split by line, 1-indexed via ``lines[line - 1]``.
        errors:       Any non-fatal parse errors collected during parsing.
        language:     String identifier for the language (e.g. 'python').
        success:      False when the file could not be parsed at all.
    """

    path: Path
    source: str
    tree: Optional[ast.AST]
    lines: List[str]
    errors: List[ParseError] = field(default_factory=list)
    language: str = "unknown"
    success: bool = True

    def get_line(self, lineno: int) -> str:
        """Return the source line at *lineno* (1-indexed), or '' if out of range.

        Args:
            lineno: 1-indexed line number.

        Returns:
            The raw source line, stripped of trailing newline.
        """
        if lineno < 1:
            return ""
        try:
            return self.lines[lineno - 1].rstrip("\n")
        except IndexError:
            return ""

    def get_snippet(self, lineno: int, context: int = 2) -> List[tuple[int, str]]:
        """Return *context* lines before and after *lineno* with line numbers.

        Useful for building code-context displays in reports.

        Args:
            lineno:  Centre line (1-indexed).
            context: Number of lines above and below to include.

        Returns:
            List of (line_number, source_line) tuples.
        """
        start = max(1, lineno - context)
        end = min(len(self.lines), lineno + context)
        return [(i, self.lines[i - 1].rstrip("\n")) for i in range(start, end + 1)]


class BaseParser(ABC):
    """Abstract parser — subclass one per supported language.

    Subclasses must implement :meth:`parse`.
    """

    @abstractmethod
    def parse(self, path: Path) -> ParseResult:
        """Parse *path* and return a ParseResult.

        The implementation must:

        - Read the file safely (handle encoding errors).
        - Return ``ParseResult(success=False)`` on unrecoverable errors,
          never raise unhandled exceptions to the caller.
        - Populate ``errors`` with any non-fatal issues found.

        Args:
            path: Absolute path to the source file.

        Returns:
            A ParseResult regardless of whether parsing succeeded.
        """
        ...
