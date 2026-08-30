"""Shared enumerations used throughout QueryGuard."""

from enum import Enum


class Severity(str, Enum):
    """Severity level of a detected finding."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def __lt__(self, other: "Severity") -> bool:
        order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        return order.index(self) < order.index(other)

    def __le__(self, other: "Severity") -> bool:
        return self == other or self < other

    def __gt__(self, other: "Severity") -> bool:
        return not self <= other

    def __ge__(self, other: "Severity") -> bool:
        return not self < other


class Confidence(str, Enum):
    """Confidence level of a detected finding."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class TaintLevel(str, Enum):
    """How well we can confirm that a value comes from user-controlled input."""

    CONFIRMED = "CONFIRMED"       # Direct taint path confirmed
    POTENTIAL = "POTENTIAL"       # Likely tainted but not fully traced
    UNKNOWN = "UNKNOWN"           # Origin could not be determined
    CLEAN = "CLEAN"               # Confirmed safe / parameterized


class SQLConstructionType(str, Enum):
    """How a SQL string is being built."""

    LITERAL = "LITERAL"           # Plain string constant, no dynamic parts
    CONCAT = "CONCAT"             # String concatenation with +
    FSTRING = "FSTRING"           # f-string interpolation
    FORMAT = "FORMAT"             # .format() method
    PERCENT = "PERCENT"           # % string formatting
    UNKNOWN = "UNKNOWN"           # Could not determine construction method


class ReportFormat(str, Enum):
    """Supported output report formats."""

    TERMINAL = "terminal"
    JSON = "json"
    HTML = "html"


class Language(str, Enum):
    """Supported source languages."""

    PYTHON = "python"
    UNSUPPORTED = "unsupported"
