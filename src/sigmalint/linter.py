"""The Sigma rule linter.

Given a rule's YAML text, produce a :class:`~sigmalint.models.Report` of
findings. The checks are intentionally friendly and specific — each returns a
stable ``SIGxxx`` code so downstream tooling (CI, dashboards) can track them.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .condition import analyze
from .loader import load_yaml
from .models import (
    VALID_LEVELS,
    VALID_STATUS,
    Finding,
    Report,
    Severity,
)


def lint_text(text: str, source: str = "<rule>") -> Report:
    """Lint a Sigma rule from a YAML string."""
    findings: list[Finding] = []

    try:
        result = load_yaml(text)
    except yaml.YAMLError as exc:
        findings.append(
            Finding(
                code="SIG000",
                severity=Severity.ERROR,
                message=f"Invalid YAML: {exc}",
            )
        )
        return Report(source=source, findings=findings)

    data = result.data

    for key in dict.fromkeys(result.duplicate_keys):
        findings.append(
            Finding(
                code="SIG010",
                severity=Severity.ERROR,
                message=f"Duplicate key '{key}' — earlier value is silently discarded.",
                field=key,
            )
        )

    if not isinstance(data, dict):
        findings.append(
            Finding(
                code="SIG001",
                severity=Severity.ERROR,
                message="Rule must be a YAML mapping (a top-level key/value document).",
            )
        )
        return Report(source=source, findings=findings)

    findings.extend(_check_metadata(data))
    findings.extend(_check_logsource(data))
    findings.extend(_check_detection(data))

    return Report(source=source, findings=findings)


def lint_file(path: str | Path) -> Report:
    """Lint a Sigma rule loaded from a file path."""
    p = Path(path)
    return lint_text(p.read_text(encoding="utf-8"), source=str(p))


def _check_metadata(data: dict[str, object]) -> list[Finding]:
    findings: list[Finding] = []

    title = data.get("title")
    if "title" not in data:
        findings.append(
            Finding(
                code="SIG001",
                severity=Severity.ERROR,
                message="Missing required field 'title'.",
                field="title",
            )
        )
    elif not isinstance(title, str) or not title.strip():
        findings.append(
            Finding(
                code="SIG002",
                severity=Severity.ERROR,
                message="Field 'title' must be a non-empty string.",
                field="title",
            )
        )

    if "id" not in data:
        findings.append(
            Finding(
                code="SIG014",
                severity=Severity.WARNING,
                message="Missing 'id' — a stable UUID is recommended for tracking.",
                field="id",
            )
        )

    level = data.get("level")
    if "level" not in data:
        findings.append(
            Finding(
                code="SIG008",
                severity=Severity.WARNING,
                message="Missing 'level' — triage severity is unspecified.",
                field="level",
            )
        )
    elif not isinstance(level, str) or level not in VALID_LEVELS:
        findings.append(
            Finding(
                code="SIG015",
                severity=Severity.WARNING,
                message=(
                    f"Invalid 'level' value {level!r}; "
                    f"expected one of {sorted(VALID_LEVELS)}."
                ),
                field="level",
            )
        )

    status = data.get("status")
    if "status" not in data:
        findings.append(
            Finding(
                code="SIG009",
                severity=Severity.WARNING,
                message="Missing 'status' — rule maturity is unspecified.",
                field="status",
            )
        )
    elif not isinstance(status, str) or status not in VALID_STATUS:
        findings.append(
            Finding(
                code="SIG016",
                severity=Severity.WARNING,
                message=(
                    f"Invalid 'status' value {status!r}; "
                    f"expected one of {sorted(VALID_STATUS)}."
                ),
                field="status",
            )
        )

    return findings


def _check_logsource(data: dict[str, object]) -> list[Finding]:
    findings: list[Finding] = []
    if "logsource" not in data:
        findings.append(
            Finding(
                code="SIG003",
                severity=Severity.ERROR,
                message="Missing required field 'logsource'.",
                field="logsource",
            )
        )
        return findings

    logsource = data["logsource"]
    if not isinstance(logsource, dict) or not logsource:
        findings.append(
            Finding(
                code="SIG012",
                severity=Severity.ERROR,
                message="'logsource' must be a non-empty mapping "
                "(category / product / service).",
                field="logsource",
            )
        )
        return findings

    known = {"category", "product", "service", "definition"}
    if not (known & set(logsource)):
        findings.append(
            Finding(
                code="SIG017",
                severity=Severity.WARNING,
                message="'logsource' has none of category/product/service; "
                "the rule may match nothing.",
                field="logsource",
            )
        )
    return findings


def _check_detection(data: dict[str, object]) -> list[Finding]:
    findings: list[Finding] = []
    if "detection" not in data:
        findings.append(
            Finding(
                code="SIG004",
                severity=Severity.ERROR,
                message="Missing required field 'detection'.",
                field="detection",
            )
        )
        return findings

    detection = data["detection"]
    if not isinstance(detection, dict) or not detection:
        findings.append(
            Finding(
                code="SIG018",
                severity=Severity.ERROR,
                message="'detection' must be a non-empty mapping.",
                field="detection",
            )
        )
        return findings

    if "condition" not in detection:
        findings.append(
            Finding(
                code="SIG005",
                severity=Severity.ERROR,
                message="'detection' has no 'condition'.",
                field="detection.condition",
            )
        )
        return findings

    selections = {k: v for k, v in detection.items() if k != "condition"}
    if not selections:
        findings.append(
            Finding(
                code="SIG011",
                severity=Severity.ERROR,
                message="'detection' defines a condition but no selection identifiers.",
                field="detection",
            )
        )

    for name, body in selections.items():
        if body is None or (isinstance(body, dict | list | str) and len(body) == 0):
            findings.append(
                Finding(
                    code="SIG006",
                    severity=Severity.ERROR,
                    message=f"Selection '{name}' is empty.",
                    field=f"detection.{name}",
                )
            )

    findings.extend(_check_condition(detection, set(selections)))
    return findings


def _check_condition(detection: dict[str, object], defined: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    condition = detection["condition"]

    if not isinstance(condition, str) or not condition.strip():
        findings.append(
            Finding(
                code="SIG013",
                severity=Severity.ERROR,
                message="'condition' must be a non-empty string.",
                field="detection.condition",
            )
        )
        return findings

    analysis = analyze(condition, defined)

    for token in dict.fromkeys(analysis.undefined):
        findings.append(
            Finding(
                code="SIG007",
                severity=Severity.ERROR,
                message=f"Condition references undefined identifier '{token}'.",
                field="detection.condition",
            )
        )

    unused = defined - analysis.referenced
    for name in sorted(unused):
        findings.append(
            Finding(
                code="SIG019",
                severity=Severity.WARNING,
                message=f"Selection '{name}' is never used by the condition.",
                field=f"detection.{name}",
            )
        )

    return findings
