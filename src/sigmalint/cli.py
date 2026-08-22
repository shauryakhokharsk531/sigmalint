"""Command-line interface for sigmalint.

Usage::

    sigmalint RULE.yml [RULE2.yml ...]
    sigmalint --json RULE.yml

Exit codes:
    0  all rules clean (no error-level findings)
    1  at least one rule had an error-level finding
    2  usage / file error
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .linter import lint_file
from .models import Report, Severity

_ICONS = {
    Severity.ERROR: "x",
    Severity.WARNING: "!",
    Severity.INFO: "i",
}


def _render_text(report: Report) -> str:
    lines = [f"== {report.source} =="]
    if not report.findings:
        lines.append("  clean — no findings")
    else:
        for finding in report.sorted_findings():
            icon = _ICONS[finding.severity]
            lines.append(f"  {icon} {finding}")
    lines.append(
        f"  {report.error_count} error(s), "
        f"{report.warning_count} warning(s), "
        f"{report.info_count} info"
    )
    return "\n".join(lines)


def _render_json(reports: list[Report]) -> str:
    payload = [
        {
            "source": r.source,
            "ok": r.ok,
            "error_count": r.error_count,
            "warning_count": r.warning_count,
            "findings": [f.model_dump(mode="json") for f in r.sorted_findings()],
        }
        for r in reports
    ]
    return json.dumps(payload, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigmalint",
        description="Lint and validate Sigma detection rules (defensive tooling).",
    )
    parser.add_argument("rules", nargs="+", metavar="RULE", help="Sigma rule YAML file(s).")
    parser.add_argument(
        "--json", action="store_true", help="Emit machine-readable JSON instead of text."
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    reports: list[Report] = []
    for rule in args.rules:
        path = Path(rule)
        if not path.is_file():
            print(f"error: no such file: {rule}", file=sys.stderr)
            return 2
        reports.append(lint_file(path))

    if args.json:
        print(_render_json(reports))
    else:
        print("\n".join(_render_text(r) for r in reports))

    return 1 if any(not r.ok for r in reports) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
