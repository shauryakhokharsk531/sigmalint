from sigmalint.condition import analyze, tokenize


def test_tokenize_drops_aggregation_tail() -> None:
    tokens = tokenize("selection | count() by User > 5")
    assert tokens == ["selection"]


def test_tokenize_splits_on_parens() -> None:
    assert tokenize("(a or b) and not c") == ["a", "or", "b", "and", "not", "c"]


def test_simple_reference_resolves() -> None:
    result = analyze("selection and not filter", {"selection", "filter"})
    assert result.referenced == {"selection", "filter"}
    assert result.undefined == []


def test_undefined_identifier_flagged() -> None:
    result = analyze("selection and mystery", {"selection"})
    assert result.undefined == ["mystery"]
    assert result.referenced == {"selection"}


def test_wildcard_expands_to_matching_selections() -> None:
    defined = {"selection_a", "selection_b", "filter"}
    result = analyze("1 of selection_* and not filter", defined)
    assert result.referenced == {"selection_a", "selection_b", "filter"}
    assert result.undefined == []


def test_wildcard_with_no_match_is_undefined() -> None:
    result = analyze("1 of foo_*", {"selection"})
    assert result.undefined == ["foo_*"]


def test_them_references_all_defined() -> None:
    defined = {"sel1", "sel2", "sel3"}
    result = analyze("all of them", defined)
    assert result.uses_them is True
    assert result.referenced == defined


def test_empty_condition_marked_empty() -> None:
    result = analyze("   ", {"selection"})
    assert result.empty is True
    assert result.referenced == set()


def test_numeric_quantifier_not_treated_as_identifier() -> None:
    result = analyze("1 of them", {"selection"})
    assert result.undefined == []
