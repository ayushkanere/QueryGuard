"""
Scan dispatcher — orchestrates the complete per-file analysis pipeline.

This is the central coordinator that connects:
    FileDiscoverer → PythonParser → SQLDetector → InputTracker
    → FlowAnalyzer → RuleRegistry → FileScanResult

The Dispatcher is deliberately thin: it delegates every task to the
specialised module that owns it and assembles the results.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from queryguard.analysis.input_tracker import FlowAnalyzer, InputTracker
from queryguard.analysis.sql_detector import SQLDetector
from queryguard.models.enums import Language, Severity
from queryguard.models.scan_result import FileScanResult, ScanResult
from queryguard.parser.python_parser import PythonParser
from queryguard.rules.registry import RuleRegistry
from queryguard.scanner.discovery import (
    DiscoveryConfig,
    FileDiscoverer,
    load_ignore_matcher,
)
from queryguard.scanner.language import detect_language

logger = logging.getLogger(__name__)

# Parser registry — maps Language enum to parser instance
_PARSERS = {
    Language.PYTHON: PythonParser(),
}


class ScanDispatcher:
    """Orchestrate a full QueryGuard scan over a file or directory.

    Usage::

        dispatcher = ScanDispatcher()
        result = dispatcher.scan(Path("./src"))
    """

    def __init__(
        self,
        discovery_config: Optional[DiscoveryConfig] = None,
        registry: Optional[RuleRegistry] = None,
        min_severity: Severity = Severity.INFO,
    ) -> None:
        """Initialise the dispatcher.

        Args:
            discovery_config: File discovery settings. Defaults to standard config.
            registry:         Rule registry. Defaults to all built-in rules.
            min_severity:     Only include findings at or above this severity.
        """
        self._discovery_config = discovery_config or DiscoveryConfig()
        self._registry = registry or RuleRegistry()
        self._min_severity = min_severity
        self._detector = SQLDetector()

    def scan(self, root: Path) -> ScanResult:
        """Scan *root* (file or directory) and return a ScanResult.

        Args:
            root: The path to scan. May be a single file or a directory.

        Returns:
            A ScanResult containing all findings from all scanned files.
        """
        root = root.resolve()
        result = ScanResult(scan_path=root)

        # Load ignore matcher from nearest .queryguardignore
        ignore_matcher = load_ignore_matcher(root if root.is_dir() else root.parent)
        discoverer = FileDiscoverer(
            config=self._discovery_config,
            ignore_matcher=ignore_matcher,
        )

        try:
            files = list(discoverer.discover(root))
        except ValueError as exc:
            logger.error("Discovery failed: %s", exc)
            return result

        logger.info("Discovered %d file(s) to scan", len(files))

        for discovered in files:
            file_result = self._scan_file(discovered.path)
            result.add_file_result(file_result)

        logger.info(
            "Scan complete — %d file(s), %d finding(s), score %d/100",
            result.files_scanned,
            result.finding_count,
            result.security_score,
        )
        return result

    # ── Per-file pipeline ──────────────────────────────────────────────────

    def _scan_file(self, path: Path) -> FileScanResult:
        """Run the full analysis pipeline on a single file.

        Args:
            path: Absolute path to a source file.

        Returns:
            A FileScanResult (always, even on parse failure).
        """
        language = detect_language(path)

        if language is Language.UNSUPPORTED:
            logger.debug("Skipping unsupported file: %s", path)
            return FileScanResult(path=path, skipped=True)

        parser = _PARSERS.get(language)
        if parser is None:
            logger.warning("No parser registered for %s (language=%s)", path, language)
            return FileScanResult(path=path, skipped=True)

        # ── Parse ──────────────────────────────────────────────────────────
        parse_result = parser.parse(path)
        lines_scanned = len(parse_result.lines)
        parse_error_count = len(parse_result.errors)

        if not parse_result.success or parse_result.tree is None:
            logger.info("Skipping unparseable file: %s", path)
            return FileScanResult(
                path=path,
                lines_scanned=lines_scanned,
                parse_errors=parse_error_count,
                skipped=True,
            )

        tree = parse_result.tree
        source_lines = parse_result.lines

        # ── SQL detection ──────────────────────────────────────────────────
        constructions = self._detector.detect(tree)

        if not constructions:
            logger.debug("No SQL constructions found in %s", path.name)
            return FileScanResult(
                path=path,
                lines_scanned=lines_scanned,
                parse_errors=parse_error_count,
            )

        # ── Taint tracking ─────────────────────────────────────────────────
        tracker = InputTracker()
        tracker.visit(tree)
        analyzer = FlowAnalyzer(tracker.tainted_variables)
        taint_results = analyzer.analyze(constructions, tree)

        # ── Rule engine ────────────────────────────────────────────────────
        findings = self._registry.apply_all(
            constructions=constructions,
            taint_results=taint_results,
            source_path=path,
            source_lines=source_lines,
        )

        # Apply minimum severity filter
        findings = [
            f for f in findings
            if f.severity >= self._min_severity
        ]

        logger.debug(
            "%s — %d SQL construction(s), %d finding(s)",
            path.name,
            len(constructions),
            len(findings),
        )

        return FileScanResult(
            path=path,
            findings=findings,
            lines_scanned=lines_scanned,
            parse_errors=parse_error_count,
        )
