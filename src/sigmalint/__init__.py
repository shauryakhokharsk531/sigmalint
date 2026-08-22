"""sigmalint — a linter/validator for Sigma detection rules.

Defensive, read-only blue-team tooling: it inspects Sigma rule YAML and reports
structural problems. It never runs a rule or touches a live system.
"""

from __future__ import annotations

from .condition import ConditionAnalysis, analyze
from .linter import lint_file, lint_text
from .models import Finding, Report, Severity, SigmaRule

__all__ = [
    "ConditionAnalysis",
    "Finding",
    "Report",
    "Severity",
    "SigmaRule",
    "analyze",
    "lint_file",
    "lint_text",
]

__version__ = "0.1.0"
