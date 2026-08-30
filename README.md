# sigmalint

A fast, offline linter and validator for [Sigma](https://github.com/SigmaHQ/sigma)
detection rules, the open, vendor-neutral rule format for SIEM content.

Sigma rules are YAML. YAML is forgiving. That combination means a rule can look
fine, load without error, and still be **silently broken**: a `condition` that
references a selection you renamed, a duplicate key that discards half your
logic, an empty selection that matches everything. `sigmalint` catches those
before they ship to your detection pipeline.

This is **defensive / blue-team tooling only.** It parses and inspects rule
files. It never runs a rule, connects to a SIEM, or touches a live system.

## What it checks

| Code | Severity | Check |
|------|----------|-------|
| SIG000 | error | File is not valid YAML |
| SIG001 | error | Missing `title` / document is not a mapping |
| SIG003 | error | Missing `logsource` |
| SIG004 | error | Missing `detection` |
| SIG005 | error | `detection` has no `condition` |
| SIG006 | error | A selection is empty |
| SIG007 | error | `condition` references an identifier that is not defined |
| SIG010 | error | Duplicate YAML key (earlier value silently discarded) |
| SIG011 | error | `condition` present but no selections defined |
| SIG013 | error | `condition` is not a non-empty string |
| SIG008 / SIG009 | warning | Missing `level` / `status` |
| SIG014 | warning | Missing `id` |
| SIG015 / SIG016 | warning | Invalid `level` / `status` value |
| SIG019 | warning | A selection is never used by the condition |

The condition analyzer understands the real Sigma mini-grammar: boolean
operators, `1 of` / `all of` quantifiers, `them`, wildcard references like
`1 of selection_*`, parentheses, and aggregation tails (`| count() by ...`).

## Quickstart (from a fresh clone)

```bash
git clone <this-repo> sigmalint && cd sigmalint
uv sync                       # installs deps + dev tools into .venv
uv run sigmalint examples/clean_rule.yml examples/broken_rule.yml
```

No network, no services, no keys, no Docker. Requires [uv](https://docs.astral.sh/uv/)
and Python 3.12.

## Usage example (real output)

Linting the two bundled fixtures:

```console
$ uv run sigmalint examples/clean_rule.yml
== examples/clean_rule.yml ==
  clean — no findings
  0 error(s), 0 warning(s), 0 info

$ uv run sigmalint examples/broken_rule.yml
== examples/broken_rule.yml ==
  x ERROR   SIG006 [detection.emptysel]: Selection 'emptysel' is empty.
  x ERROR   SIG007 [detection.condition]: Condition references undefined identifier 'notdefined'.
  x ERROR   SIG010 [condition]: Duplicate key 'condition' — earlier value is silently discarded.
  ! WARNING SIG008 [level]: Missing 'level' — triage severity is unspecified.
  ! WARNING SIG009 [status]: Missing 'status' — rule maturity is unspecified.
  ! WARNING SIG014 [id]: Missing 'id' — a stable UUID is recommended for tracking.
  ! WARNING SIG019 [detection.emptysel]: Selection 'emptysel' is never used by the condition.
  ! WARNING SIG019 [detection.unused_sel]: Selection 'unused_sel' is never used by the condition.
  3 error(s), 5 warning(s), 0 info
```

The process exits **1** when any rule has an error-level finding, so it drops
straight into CI as a gate. `--json` emits a machine-readable report:

```console
$ uv run sigmalint --json examples/broken_rule.yml
[
  {
    "source": "examples/broken_rule.yml",
    "ok": false,
    "error_count": 3,
    "warning_count": 5,
    "findings": [ ... ]
  }
]
```

## Library API

```python
from sigmalint import lint_file, lint_text

report = lint_file("examples/broken_rule.yml")
print(report.ok)            # False
print(report.error_count)   # 3
for finding in report.sorted_findings():
    print(finding.code, finding.severity, finding.message)
```

`Report` and `Finding` are Pydantic models, so `finding.model_dump()` gives you
clean JSON for dashboards or storage.

## Development

```bash
uv run ruff check .     # lint (E, F, I, UP, B, SIM, RUF; line length 100)
uv run mypy src tests   # strict type-check
uv run pytest -q        # 26 tests
```

All three are clean and run in CI (`.github/workflows/ci.yml`) on Python 3.12.

## What I'd build next

- **Sigma taxonomy checks (SIG02x):** validate field-name modifiers
  (`|contains`, `|re`, `|base64offset`) against the allowed set, and flag
  unknown modifiers.
- **Cross-file rule-set linting:** detect duplicate rule `id`s and duplicate
  `title`s across a whole `rules/` directory, the way the SigmaHQ repo needs.
- **Backend awareness:** warn when a rule uses features a chosen backend
  (Splunk, Elastic, Sentinel) cannot express, using `pySigma` pipelines.
- **Autofix mode:** `--fix` to add a generated UUID `id`, drop trailing empty
  selections, and normalize `level`/`status` casing.
- **SARIF output** so findings surface inline in GitHub PR annotations.

## Maintainer

Maintained by **Shaurya Khokhar**. For project questions or feedback, contact
[shauryakhokhar.sk531@gmail.com](mailto:shauryakhokhar.sk531@gmail.com).