import json
from pathlib import Path

from sigmalint.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_cli_clean_exits_zero(capsys) -> None:  # type: ignore[no-untyped-def]
    code = main([str(EXAMPLES / "clean_rule.yml")])
    out = capsys.readouterr().out
    assert code == 0
    assert "clean" in out


def test_cli_broken_exits_one(capsys) -> None:  # type: ignore[no-untyped-def]
    code = main([str(EXAMPLES / "broken_rule.yml")])
    out = capsys.readouterr().out
    assert code == 1
    assert "SIG007" in out


def test_cli_json_output_is_valid(capsys) -> None:  # type: ignore[no-untyped-def]
    code = main(["--json", str(EXAMPLES / "broken_rule.yml")])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert code == 1
    assert payload[0]["ok"] is False
    assert payload[0]["error_count"] == 3
    codes = {f["code"] for f in payload[0]["findings"]}
    assert "SIG006" in codes


def test_cli_missing_file_exits_two(capsys) -> None:  # type: ignore[no-untyped-def]
    code = main(["does_not_exist.yml"])
    err = capsys.readouterr().err
    assert code == 2
    assert "no such file" in err


def test_cli_multiple_rules_aggregates_exit(capsys) -> None:  # type: ignore[no-untyped-def]
    code = main([str(EXAMPLES / "clean_rule.yml"), str(EXAMPLES / "broken_rule.yml")])
    capsys.readouterr()
    assert code == 1  # one clean, one broken -> nonzero
