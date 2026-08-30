"""
Input source tracker and intra-procedural taint analyzer.

Two responsibilities:
  1. InputTracker  — identifies assignments from known user-controlled sources
  2. FlowAnalyzer  — propagates taint through variable assignments and resolves
                     whether a SQL construction site uses tainted data

Why intra-procedural only (for MVP)?
--------------------------------------
Inter-procedural analysis (tracking data across function call boundaries)
requires a full call graph, dramatically increasing complexity and the chance
of false positives.  The MVP limits analysis to one function body at a time,
which already catches the most common real-world patterns.

Taint levels
------------
CONFIRMED  — direct assignment from a known taint source, or a tainted
             variable directly appears inside the SQL construction
POTENTIAL  — a variable is used in SQL construction but its origin could
             not be fully resolved; it *might* be tainted
UNKNOWN    — the SQL construction uses variables/expressions whose origin
             was not seen in this scope
CLEAN      — the SQL string is a constant literal or uses only
             parameterisation placeholders; no dynamic parts
"""

from __future__ import annotations

import ast
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from queryguard.analysis.sql_detector import SQLConstruction
from queryguard.models.enums import SQLConstructionType, TaintLevel

logger = logging.getLogger(__name__)


# ── Known taint source patterns ────────────────────────────────────────────────
#
# Each entry is a tuple of (module_attr_chain, label) where the chain is
# matched against the attribute access on the right-hand side of an assignment.
#
# Examples of what we match:
#   input()                         → ("input",)
#   request.args.get(...)           → ("request", "args", "get")
#   request.args["key"]             → ("request", "args")
#   request.form.get(...)           → ("request", "form", "get")
#   request.json                    → ("request", "json")
#   request.data                    → ("request", "data")
#   request.headers.get(...)        → ("request", "headers", "get")
#   request.GET.get(...)            → ("request", "GET", "get")  # Django
#   request.POST.get(...)           → ("request", "POST", "get") # Django
#   os.environ.get(...)             → ("os", "environ", "get")
#   os.environ["KEY"]               → ("os", "environ")
#   sys.argv                        → ("sys", "argv")
#   flask.request.args.get(...)     → skipped — resolved via `request` alias

# Simple call sources: function names that produce tainted values
TAINT_CALL_SOURCES: Set[str] = {
    "input",                 # Python built-in
    "raw_input",             # Python 2 compat
    "getpass",               # getpass.getpass()
}

# Attribute chains that signal a taint source.
# Stored as frozensets of prefixes; we check if the attribute chain
# *starts with* any entry.
TAINT_ATTR_PREFIXES: List[tuple[str, ...]] = [
    # Flask / generic request object
    ("request", "args"),
    ("request", "form"),
    ("request", "json"),
    ("request", "data"),
    ("request", "values"),
    ("request", "headers"),
    ("request", "cookies"),
    ("request", "files"),
    ("request", "get_json"),
    ("request", "stream"),
    # Django request
    ("request", "GET"),
    ("request", "POST"),
    ("request", "body"),
    ("request", "META"),
    ("request", "COOKIES"),
    # FastAPI / Starlette (path/query params arrive via function parameters)
    # — handled separately via function parameter detection
    # Environment / CLI
    ("os", "environ"),
    ("sys", "argv"),
    ("os", "getenv"),
    # SQLAlchemy text() — not a user input source, but marks a potential risk
    # when combined with dynamic content
]

# Function parameter names that are commonly user-provided in web frameworks
# (FastAPI uses function params for query/path params, Django view args, etc.)
TAINT_PARAM_KEYWORDS: Set[str] = {
    "request",
    "req",
}


# ── Data model ─────────────────────────────────────────────────────────────────

@dataclass
class TaintedVariable:
    """A variable that has been assigned from a user-controlled source.

    Attributes:
        name:        Variable name (as it appears in source).
        source_type: Human-readable description of the taint source.
        line:        Line where the tainted assignment occurs.
        scope:       Function name this variable lives in, or '<module>'.
    """

    name: str
    source_type: str
    line: int
    scope: str = "<module>"

    def __repr__(self) -> str:
        return f"TaintedVariable({self.name!r}, source={self.source_type!r}, line={self.line})"


@dataclass
class TaintResult:
    """Result of taint analysis for a single SQL construction site.

    Attributes:
        construction:    The SQL construction site being evaluated.
        level:           The taint classification.
        tainted_vars:    Variables confirmed to be tainted and used in this
                         construction.
        reason:          Human-readable explanation of the classification.
    """

    construction: SQLConstruction
    level: TaintLevel
    tainted_vars: List[TaintedVariable] = field(default_factory=list)
    reason: str = ""

    def __repr__(self) -> str:
        return f"TaintResult(level={self.level.value}, vars={[v.name for v in self.tainted_vars]})"


# ── Attribute chain extraction ─────────────────────────────────────────────────

def _attr_chain(node: ast.expr) -> tuple[str, ...]:
    """Extract an attribute access chain as a tuple of strings.

    For ``request.args.get`` returns ``('request', 'args', 'get')``.
    For ``os.environ`` returns ``('os', 'environ')``.
    For a plain Name node returns ``('name',)``.

    Args:
        node: An AST expression node.

    Returns:
        Tuple of attribute/name parts, or empty tuple if unresolvable.
    """
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return tuple(reversed(parts))


def _chain_starts_with(chain: tuple[str, ...], prefix: tuple[str, ...]) -> bool:
    """Return True if *chain* starts with *prefix*.

    Args:
        chain:  Full attribute chain tuple.
        prefix: Prefix to check for.

    Returns:
        True if chain[: len(prefix)] == prefix.
    """
    return len(chain) >= len(prefix) and chain[: len(prefix)] == prefix


def _is_taint_source(node: ast.expr) -> Optional[str]:
    """Return a source label if *node* is a known taint source, else None.

    Handles:
    - Direct call to taint-producing functions: ``input()``, ``raw_input()``
    - Attribute access that starts with a taint prefix: ``request.args.get(...)``
    - Subscript access on taint sources: ``request.args["key"]``

    Args:
        node: An AST expression node (RHS of an assignment).

    Returns:
        A human-readable source label string, or None.
    """
    # ── Bare function calls: input(), raw_input() ──────────────────────────
    if isinstance(node, ast.Call):
        func = node.func
        # input()
        if isinstance(func, ast.Name) and func.id in TAINT_CALL_SOURCES:
            return f"{func.id}()"
        # Method calls on taint sources: request.args.get(...)
        chain = _attr_chain(func)
        for prefix in TAINT_ATTR_PREFIXES:
            if _chain_starts_with(chain, prefix):
                return ".".join(chain)

    # ── Attribute access: request.json, request.body, sys.argv ────────────
    if isinstance(node, ast.Attribute):
        chain = _attr_chain(node)
        for prefix in TAINT_ATTR_PREFIXES:
            if _chain_starts_with(chain, prefix):
                return ".".join(chain)

    # ── Subscript access: request.args["key"], os.environ["KEY"] ──────────
    if isinstance(node, ast.Subscript):
        chain = _attr_chain(node.value)
        for prefix in TAINT_ATTR_PREFIXES:
            if _chain_starts_with(chain, prefix):
                return ".".join(chain) + "[...]"

    return None


# ── Input tracker ──────────────────────────────────────────────────────────────

class InputTracker(ast.NodeVisitor):
    """Walk an AST and collect all tainted variable assignments.

    Only visits top-level and function-body assignments; does not cross
    class or nested function boundaries (intra-procedural scope).

    Usage::

        tracker = InputTracker()
        tracker.visit(tree)
        tainted = tracker.tainted_variables
    """

    def __init__(self) -> None:
        self._tainted: List[TaintedVariable] = []
        self._current_scope: str = "<module>"

    @property
    def tainted_variables(self) -> List[TaintedVariable]:
        """All tainted variable assignments found during the walk."""
        return list(self._tainted)

    # ── Scope management ───────────────────────────────────────────────────

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Track function scope and detect taint from parameter names."""
        prev = self._current_scope
        self._current_scope = node.name

        # Function parameters — detect request/req parameters common in
        # Django/Flask/FastAPI view functions
        for arg in node.args.args:
            if arg.arg in TAINT_PARAM_KEYWORDS:
                self._tainted.append(TaintedVariable(
                    name=arg.arg,
                    source_type="function_parameter(request)",
                    line=arg.lineno if hasattr(arg, "lineno") else node.lineno,
                    scope=node.name,
                ))

        self.generic_visit(node)
        self._current_scope = prev

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Same as visit_FunctionDef but for async def."""
        prev = self._current_scope
        self._current_scope = node.name

        for arg in node.args.args:
            if arg.arg in TAINT_PARAM_KEYWORDS:
                self._tainted.append(TaintedVariable(
                    name=arg.arg,
                    source_type="function_parameter(request)",
                    line=arg.lineno if hasattr(arg, "lineno") else node.lineno,
                    scope=node.name,
                ))

        self.generic_visit(node)
        self._current_scope = prev

    # ── Assignment detection ───────────────────────────────────────────────

    def visit_Assign(self, node: ast.Assign) -> None:
        """Detect ``var = taint_source(...)`` patterns including tuple unpacking."""
        # Check if this is element-wise tuple/list unpacking:
        # a, b = taint_expr_a, taint_expr_b
        for target in node.targets:
            if isinstance(target, (ast.Tuple, ast.List)) and isinstance(
                node.value, (ast.Tuple, ast.List)
            ):
                # Pair each target element with the corresponding value element
                for t_elt, v_elt in zip(target.elts, node.value.elts):
                    source_label = _is_taint_source(v_elt)
                    if source_label:
                        for name in self._extract_names(t_elt):
                            self._tainted.append(TaintedVariable(
                                name=name,
                                source_type=source_label,
                                line=node.lineno,
                                scope=self._current_scope,
                            ))
            else:
                # Standard single-value assignment
                source_label = _is_taint_source(node.value)
                if source_label:
                    for name in self._extract_names(target):
                        self._tainted.append(TaintedVariable(
                            name=name,
                            source_type=source_label,
                            line=node.lineno,
                            scope=self._current_scope,
                        ))
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        """Detect ``var: type = taint_source(...)`` patterns."""
        if node.value is not None:
            source_label = _is_taint_source(node.value)
            if source_label and isinstance(node.target, ast.Name):
                self._tainted.append(TaintedVariable(
                    name=node.target.id,
                    source_type=source_label,
                    line=node.lineno,
                    scope=self._current_scope,
                ))
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        """Detect walrus-operator taint: ``if (x := request.args.get('id'))``."""
        source_label = _is_taint_source(node.value)
        if source_label and isinstance(node.target, ast.Name):
            self._tainted.append(TaintedVariable(
                name=node.target.id,
                source_type=source_label,
                line=node.lineno,
                scope=self._current_scope,
            ))
        self.generic_visit(node)

    # ── Helper ────────────────────────────────────────────────────────────

    @staticmethod
    def _extract_names(target: ast.expr) -> List[str]:
        """Extract variable names from an assignment target.

        Handles simple names and tuple/list unpacking.

        Args:
            target: An AST assignment target node.

        Returns:
            List of variable name strings.
        """
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            names: list[str] = []
            for elt in target.elts:
                names.extend(InputTracker._extract_names(elt))
            return names
        return []


# ── Flow analyzer ──────────────────────────────────────────────────────────────

class FlowAnalyzer:
    """Resolve whether each SQL construction uses tainted data.

    Given a set of known-tainted variables and a list of SQL constructions,
    this class performs simple intra-procedural taint propagation:

    1. Start with ``TaintedVariable`` set from ``InputTracker``
    2. Walk assignments in source order, propagating taint to new variables
    3. For each SQL construction, check if any variable used in it is tainted

    Usage::

        tracker = InputTracker()
        tracker.visit(tree)

        analyzer = FlowAnalyzer(tracker.tainted_variables)
        results = analyzer.analyze(constructions, tree)
    """

    def __init__(self, tainted_variables: List[TaintedVariable]) -> None:
        # name → TaintedVariable for O(1) lookup
        self._tainted: Dict[str, TaintedVariable] = {
            v.name: v for v in tainted_variables
        }

    def analyze(
        self,
        constructions: List[SQLConstruction],
        tree: ast.AST,
    ) -> List[TaintResult]:
        """Classify each SQL construction by taint level.

        Args:
            constructions: SQL construction sites from SQLDetector.
            tree:          The full AST (used for propagation walk).

        Returns:
            List of TaintResult, one per construction, in same order.
        """
        # Propagate taint through assignment chains before analysing
        self._propagate(tree)

        results: List[TaintResult] = []
        for construction in constructions:
            result = self._classify(construction)
            results.append(result)
        return results

    # ── Taint propagation ──────────────────────────────────────────────────

    def _propagate(self, tree: ast.AST) -> None:
        """Walk the AST and propagate taint through variable assignments.

        Example::

            user_id = request.args.get("id")   # user_id now tainted
            safe_id = int(user_id)              # safe_id tainted (still user data)
            query = "SELECT ... WHERE id = " + safe_id  # → tainted

        Args:
            tree: The full AST to walk.
        """
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                if self._rhs_is_tainted(node.value):
                    for target in node.targets:
                        for name in self._extract_names(target):
                            if name not in self._tainted:
                                self._tainted[name] = TaintedVariable(
                                    name=name,
                                    source_type="propagated",
                                    line=node.lineno,
                                )

    def _rhs_is_tainted(self, node: ast.expr) -> bool:
        """Return True if *node* references any tainted variable.

        Performs a shallow walk of the expression looking for Name nodes
        that are in our taint set.

        Args:
            node: An AST expression node (RHS of assignment).

        Returns:
            True if any tainted variable name appears in the expression.
        """
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in self._tainted:
                return True
        return False

    # ── Classification ─────────────────────────────────────────────────────

    def _classify(self, construction: SQLConstruction) -> TaintResult:
        """Classify a single SQL construction site.

        Args:
            construction: A SQL construction site.

        Returns:
            A TaintResult with the appropriate level and explanation.
        """
        ctype = construction.construction_type

        # ── CLEAN: plain literal with parameterisation placeholder ─────────
        if ctype == SQLConstructionType.LITERAL and construction.has_placeholder:
            return TaintResult(
                construction=construction,
                level=TaintLevel.CLEAN,
                reason="SQL literal uses parameterisation placeholders.",
            )

        # ── CLEAN: static SQL literal with no dynamic parts ────────────────
        if ctype == SQLConstructionType.LITERAL and not construction.is_in_sink:
            return TaintResult(
                construction=construction,
                level=TaintLevel.CLEAN,
                reason="Static SQL literal with no dynamic construction.",
            )

        # ── Extract variables used in this construction ────────────────────
        used_names = self._names_in_node(construction.node)

        # ── CONFIRMED: any used variable is known-tainted ─────────────────
        confirmed_vars = [
            self._tainted[n] for n in used_names if n in self._tainted
        ]
        if confirmed_vars:
            return TaintResult(
                construction=construction,
                level=TaintLevel.CONFIRMED,
                tainted_vars=confirmed_vars,
                reason=(
                    f"Tainted variable(s) {[v.name for v in confirmed_vars]} "
                    f"(from {confirmed_vars[0].source_type}) used in SQL construction."
                ),
            )

        # ── POTENTIAL: dynamic construction but origin unknown ─────────────
        if ctype in (
            SQLConstructionType.CONCAT,
            SQLConstructionType.FSTRING,
            SQLConstructionType.FORMAT,
            SQLConstructionType.PERCENT,
        ):
            if used_names:
                return TaintResult(
                    construction=construction,
                    level=TaintLevel.POTENTIAL,
                    reason=(
                        f"Dynamic SQL construction uses variable(s) {list(used_names)} "
                        "whose origin could not be determined in this scope."
                    ),
                )
            else:
                # All-constant dynamic construction (unusual, treat as POTENTIAL)
                return TaintResult(
                    construction=construction,
                    level=TaintLevel.POTENTIAL,
                    reason="Dynamic SQL construction; variable origin unknown.",
                )

        # ── UNKNOWN: anything else we can't classify ───────────────────────
        return TaintResult(
            construction=construction,
            level=TaintLevel.UNKNOWN,
            reason="Could not determine taint level for this construction.",
        )

    # ── Helpers ────────────────────────────────────────────────────────────

    @staticmethod
    def _names_in_node(node: ast.expr) -> Set[str]:
        """Return all variable names referenced in *node*.

        Args:
            node: An AST expression node.

        Returns:
            Set of variable name strings.
        """
        return {
            child.id
            for child in ast.walk(node)
            if isinstance(child, ast.Name)
        }

    @staticmethod
    def _extract_names(target: ast.expr) -> List[str]:
        """Extract variable names from an assignment target (handles unpacking)."""
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            names: list[str] = []
            for elt in target.elts:
                names.extend(FlowAnalyzer._extract_names(elt))
            return names
        return []
