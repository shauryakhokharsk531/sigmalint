from pathlib import Path

from sigmalint.linter import lint_file, lint_text
from sigmalint.models import Severity

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _codes(text: str) -> set[str]:
    return {f.code for f in lint_text(text).findings}


def test_clean_fixture_has_no_findings() -> None:
    report = lint_file(EXAMPLES / "clean_rule.yml")
    assert report.findings == []
    assert report.ok is True
    assert report.error_count == 0


def test_broken_fixture_has_expected_findings() -> None:
    report = lint_file(EXAMPLES / "broken_rule.yml")
    codes = {f.code for f in report.findings}
    # duplicate condition, empty selection, undefined condition token
    assert {"SIG010", "SIG006", "SIG007"} <= codes
    assert report.ok is False
    assert report.error_count == 3
    assert report.warning_count == 5


def test_missing_title_is_error() -> None:
    text = """
logsource:
  product: windows
detection:
  selection:
    EventID: 1
  condition: selection
"""
    codes = _codes(text)
    assert "SIG001" in codes


def test_missing_logsource_is_error() -> None:
    text = """
title: X
detection:
  selection:
    EventID: 1
  condition: selection
"""
    assert "SIG003" in _codes(text)


def test_missing_detection_is_error() -> None:
    text = """
title: X
logsource:
  product: windows
"""
    assert "SIG004" in _codes(text)


def test_detection_without_condition_is_error() -> None:
    text = """
title: X
logsource:
  product: windows
detection:
  selection:
    EventID: 1
"""
    assert "SIG005" in _codes(text)


def test_condition_but_no_selections_is_error() -> None:
    text = """
title: X
logsource:
  product: windows
detection:
  condition: selection
"""
    codes = _codes(text)
    assert "SIG011" in codes


def test_invalid_level_and_status_are_warnings() -> None:
    text = """
title: X
id: abc
level: extreme
status: perfect
logsource:
  product: windows
detection:
  selection:
    EventID: 1
  condition: selection
"""
    codes = _codes(text)
    assert "SIG015" in codes  # invalid level
    assert "SIG016" in codes  # invalid status


def test_unused_selection_is_warning() -> None:
    text = """
title: X
id: abc
level: low
status: test
logsource:
  product: windows
detection:
  selection:
    EventID: 1
  extra:
    EventID: 2
  condition: selection
"""
    report = lint_text(text)
    unused = [f for f in report.findings if f.code == "SIG019"]
    assert len(unused) == 1
    assert unused[0].severity is Severity.WARNING
    assert unused[0].field == "detection.extra"


def test_wildcard_condition_reference_resolves_cleanly() -> None:
    text = """
title: X
id: abc
level: low
status: test
logsource:
  product: windows
detection:
  selection_a:
    EventID: 1
  selection_b:
    EventID: 2
  condition: 1 of selection_*
"""
    report = lint_text(text)
    assert report.ok is True
    assert report.findings == []


def test_invalid_yaml_produces_sig000() -> None:
    report = lint_text("title: [unbalanced")
    assert report.findings[0].code == "SIG000"
    assert report.ok is False


def test_non_mapping_document_is_error() -> None:
    report = lint_text("- just\n- a\n- list")
    assert report.ok is False
    assert report.findings[0].code == "SIG001"
