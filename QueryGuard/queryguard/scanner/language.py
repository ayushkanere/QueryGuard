"""
Language detection for QueryGuard.

Maps file extensions to the Language enum. Designed so that adding support for
a new language only requires adding an entry here — nothing else changes.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Dict

from queryguard.models.enums import Language

logger = logging.getLogger(__name__)

# Extension → Language mapping.
# All keys must be lowercase and include the leading dot.
_EXTENSION_MAP: Dict[str, Language] = {
    ".py": Language.PYTHON,
    # Future languages slot in here — no other code changes required:
    # ".js":  Language.JAVASCRIPT,
    # ".ts":  Language.TYPESCRIPT,
    # ".php": Language.PHP,
    # ".java": Language.JAVA,
    # ".cs":  Language.CSHARP,
}


def detect_language(path: Path) -> Language:
    """Return the Language for the given file based on its extension.

    Args:
        path: Path to the source file.

    Returns:
        The detected Language, or Language.UNSUPPORTED if unknown.
    """
    ext = path.suffix.lower()
    language = _EXTENSION_MAP.get(ext, Language.UNSUPPORTED)

    if language is Language.UNSUPPORTED:
        logger.debug("Unsupported file extension '%s' for file: %s", ext, path)

    return language


def is_supported(path: Path) -> bool:
    """Return True if QueryGuard can analyse *path*.

    Args:
        path: Path to the source file.

    Returns:
        True if the file extension is in the supported extension map.
    """
    return detect_language(path) is not Language.UNSUPPORTED


def supported_extensions() -> frozenset[str]:
    """Return the set of file extensions currently supported.

    Returns:
        A frozenset of extension strings (e.g. frozenset({'.py'})).
    """
    return frozenset(_EXTENSION_MAP.keys())
