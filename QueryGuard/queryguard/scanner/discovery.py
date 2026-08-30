"""
File discovery engine for QueryGuard.

Handles recursive directory traversal, extension filtering, and ignore-pattern
matching. The design intentionally mirrors .gitignore semantics so users have
a familiar mental model when writing .queryguardignore files.
"""

from __future__ import annotations

import fnmatch
import logging
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Set

logger = logging.getLogger(__name__)

# Directories that are always skipped — never useful to scan.
_DEFAULT_SKIP_DIRS: Set[str] = {
    "__pycache__",
    ".git",
    ".hg",
    ".svn",
    ".tox",
    ".nox",
    "venv",
    ".venv",
    "env",
    ".env",
    "node_modules",
    "dist",
    "build",
    ".eggs",
    "*.egg-info",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages",
    ".idea",
    ".vscode",
}

# Default file extensions QueryGuard knows how to analyse.
_DEFAULT_EXTENSIONS: Set[str] = {".py"}


@dataclass
class DiscoveryConfig:
    """Configuration for the file discovery engine.

    Attributes:
        extensions:   Set of file extensions to include (e.g. {'.py'}).
        ignore_dirs:  Additional directory names/patterns to skip.
        ignore_files: Glob patterns for files to ignore (e.g. {'test_*.py'}).
        ignore_paths: Absolute path prefixes to ignore.
        max_file_size_kb: Skip files larger than this (0 = no limit).
    """

    extensions: Set[str] = field(default_factory=lambda: set(_DEFAULT_EXTENSIONS))
    ignore_dirs: Set[str] = field(default_factory=lambda: set(_DEFAULT_SKIP_DIRS))
    ignore_files: Set[str] = field(default_factory=set)
    ignore_paths: Set[str] = field(default_factory=set)
    max_file_size_kb: int = 0  # 0 means unlimited


@dataclass
class DiscoveredFile:
    """A single file discovered during scanning.

    Attributes:
        path:       Absolute path to the file.
        extension:  Lowercase file extension including the dot (e.g. '.py').
        size_bytes: File size at discovery time.
        rel_path:   Path relative to the scan root (for display).
    """

    path: Path
    extension: str
    size_bytes: int
    rel_path: str

    def __str__(self) -> str:
        return self.rel_path


class IgnorePatternMatcher:
    """Applies .queryguardignore-style pattern matching to paths.

    Patterns follow fnmatch/glob conventions:
        - ``*.py``          — any .py file in any directory
        - ``tests/``        — entire tests directory
        - ``tests/*.py``    — .py files directly inside tests/
        - ``**/fixtures/**``— anything nested inside any fixtures/ dir (basic)
    """

    def __init__(self, patterns: List[str]) -> None:
        self._patterns: List[str] = [p.strip() for p in patterns if p.strip() and not p.startswith("#")]

    @classmethod
    def from_file(cls, ignore_file: Path) -> IgnorePatternMatcher:
        """Load patterns from a .queryguardignore file.

        Args:
            ignore_file: Path to the ignore file.

        Returns:
            A configured IgnorePatternMatcher instance.
        """
        if not ignore_file.exists():
            logger.debug("No ignore file found at %s", ignore_file)
            return cls([])

        try:
            patterns = ignore_file.read_text(encoding="utf-8").splitlines()
            logger.debug("Loaded %d patterns from %s", len(patterns), ignore_file)
            return cls(patterns)
        except OSError as exc:
            logger.warning("Could not read ignore file %s: %s", ignore_file, exc)
            return cls([])

    def is_ignored(self, path: Path, root: Path) -> bool:
        """Check whether *path* matches any ignore pattern.

        Args:
            path: The absolute path to test.
            root: The scan root, used to compute the relative path.

        Returns:
            True if the path should be ignored, False otherwise.
        """
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.as_posix()

        name = path.name

        for pattern in self._patterns:
            # Directory marker: pattern ends with /
            if pattern.endswith("/"):
                dir_pattern = pattern.rstrip("/")
                if fnmatch.fnmatch(name, dir_pattern) or fnmatch.fnmatch(rel, dir_pattern):
                    return True
            else:
                # Match against filename only or full relative path
                if fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(rel, pattern):
                    return True

        return False


class FileDiscoverer:
    """Recursively discovers source files for scanning.

    Usage::

        discoverer = FileDiscoverer(config=DiscoveryConfig())
        for file in discoverer.discover(Path("./src")):
            print(file.rel_path)
    """

    def __init__(
        self,
        config: Optional[DiscoveryConfig] = None,
        ignore_matcher: Optional[IgnorePatternMatcher] = None,
    ) -> None:
        """Initialise the discoverer.

        Args:
            config:         Discovery configuration. Uses defaults if None.
            ignore_matcher: Pre-built ignore pattern matcher. A no-op matcher
                            is used if None.
        """
        self._config = config or DiscoveryConfig()
        self._ignore_matcher = ignore_matcher or IgnorePatternMatcher([])

    def discover(self, root: Path) -> Iterator[DiscoveredFile]:
        """Yield all discoverable source files under *root*.

        Args:
            root: The directory (or file) to scan.

        Yields:
            DiscoveredFile instances for each qualifying file.

        Raises:
            ValueError: If *root* does not exist.
        """
        root = root.resolve()

        if not root.exists():
            raise ValueError(f"Scan path does not exist: {root}")

        if root.is_file():
            yield from self._handle_single_file(root, root.parent)
            return

        logger.debug("Starting file discovery from root: %s", root)
        yield from self._walk(root, root)

    def _walk(self, directory: Path, root: Path) -> Iterator[DiscoveredFile]:
        """Recursively walk *directory*, yielding qualifying files.

        Args:
            directory: Current directory being walked.
            root:      Original scan root, used for relative path computation.

        Yields:
            DiscoveredFile instances.
        """
        try:
            entries = sorted(directory.iterdir())
        except PermissionError as exc:
            logger.warning("Permission denied, skipping directory %s: %s", directory, exc)
            return

        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                if self._should_skip_dir(entry, root):
                    logger.debug("Skipping directory: %s", entry)
                    continue
                yield from self._walk(entry, root)
            elif entry.is_file():
                yield from self._handle_single_file(entry, root)

    def _handle_single_file(self, path: Path, root: Path) -> Iterator[DiscoveredFile]:
        """Decide whether to yield a single file.

        Args:
            path: Absolute path to the file.
            root: Scan root for relative-path computation.

        Yields:
            A single DiscoveredFile if the file passes all filters.
        """
        ext = path.suffix.lower()

        # Extension filter
        if ext not in self._config.extensions:
            return

        # Ignore file patterns
        if self._ignore_matcher.is_ignored(path, root):
            logger.debug("Ignoring file (pattern match): %s", path)
            return

        # Ignore explicit paths
        for ignored_path in self._config.ignore_paths:
            if str(path).startswith(ignored_path):
                logger.debug("Ignoring file (explicit path): %s", path)
                return

        # Size filter
        try:
            size = path.stat().st_size
        except OSError as exc:
            logger.warning("Could not stat file %s: %s", path, exc)
            return

        if self._config.max_file_size_kb > 0 and size > self._config.max_file_size_kb * 1024:
            logger.info("Skipping oversized file (%d KB): %s", size // 1024, path)
            return

        # Compute relative path for display
        try:
            rel = str(path.relative_to(root))
        except ValueError:
            rel = str(path)

        logger.debug("Discovered file: %s (%d bytes)", rel, size)
        yield DiscoveredFile(path=path, extension=ext, size_bytes=size, rel_path=rel)

    def _should_skip_dir(self, directory: Path, root: Path) -> bool:
        """Return True if *directory* should be skipped entirely.

        Args:
            directory: The directory entry to test.
            root:      The scan root.

        Returns:
            True if the directory should be excluded from scanning.
        """
        name = directory.name

        # Always-skip set (direct name match)
        for skip_pattern in self._config.ignore_dirs:
            if fnmatch.fnmatch(name, skip_pattern):
                return True

        # Hidden directories (start with .) unless they are the root itself
        if name.startswith(".") and directory != root:
            return True

        # Ignore-file patterns
        if self._ignore_matcher.is_ignored(directory, root):
            return True

        return False


def load_ignore_matcher(scan_root: Path) -> IgnorePatternMatcher:
    """Locate and load the .queryguardignore file nearest to *scan_root*.

    Searches for ``.queryguardignore`` in *scan_root* and its parents
    (up to the filesystem root). Returns a no-op matcher if none is found.

    Args:
        scan_root: Starting directory for upward search.

    Returns:
        A configured IgnorePatternMatcher.
    """
    current = scan_root.resolve()

    for directory in [current, *current.parents]:
        candidate = directory / ".queryguardignore"
        if candidate.exists():
            logger.debug("Found .queryguardignore at %s", candidate)
            return IgnorePatternMatcher.from_file(candidate)

    return IgnorePatternMatcher([])
