"""Typed data model for Sigma rules and lint findings.

Everything here is defensive / read-only: these structures describe a Sigma
detection rule and the problems found while validating it. Nothing in this
package ever executes a rule or touches a live system.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """Severity of a lint finding, ordered from least to most serious."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"

    @property
    def rank(self) -> int:
        return {"info": 0, "warning": 1, "error": 2}[self.value]


# Valid vocabularies from the Sigma specification.
VALID_LEVELS: frozenset[str] = frozenset(
    {"informational", "low", "medium", "high", "critical"}
)
VALID_STATUS: frozenset[str] = frozenset(
    {"stable", "test", "experimental", "deprecated", "unsupported"}
)


class Finding(BaseModel):
    """A single problem discovered in a rule."""

    model_config = ConfigDict(frozen=True)

    code: str = Field(description="Stable machine code, e.g. 'SIG005'.")
    severity: Severity
    message: str
    field: str | None = Field(
        default=None, description="Dotted path to the offending field, if any."
    )

    def __str__(self) -> str:
        loc = f" [{self.field}]" if self.field else ""
        return f"{self.severity.value.upper():7} {self.code}{loc}: {self.message}"


class Report(BaseModel):
    """The full result of linting one rule."""

    source: str = Field(default="<rule>", description="File name or label.")
    findings: list[Finding] = Field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.INFO)

    @property
    def ok(self) -> bool:
        """True when the rule has no error-level findings."""
        return self.error_count == 0

    def sorted_findings(self) -> list[Finding]:
        """Findings ordered most-serious first, then by code for stability."""
        return sorted(self.findings, key=lambda f: (-f.severity.rank, f.code))


class SigmaLogSource(BaseModel):
    """Typed view of the ``logsource`` block. All fields are optional per spec."""

    model_config = ConfigDict(extra="allow")

    category: str | None = None
    product: str | None = None
    service: str | None = None


class SigmaRule(BaseModel):
    """A typed, best-effort view of a parsed Sigma rule for library consumers.

    This intentionally does *not* enforce the linter's rules — it is a
    convenience model. Use :func:`sigmalint.linter.lint_text` for validation.
    """

    model_config = ConfigDict(extra="allow")

    title: str
    id: str | None = None
    status: str | None = None
    level: str | None = None
    description: str | None = None
    logsource: SigmaLogSource
    detection: dict[str, object]
