"""Analysis of the Sigma ``condition`` expression.

The condition is a small boolean mini-language that combines selection
identifiers defined elsewhere in the ``detection`` block, for example::

    selection and not filter
    1 of selection_* and not filter
    all of them

This module resolves which selection identifiers a condition references and
which referenced tokens have no matching definition.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch

# Reserved words in the condition grammar that are never identifiers.
RESERVED: frozenset[str] = frozenset(
    {"and", "or", "not", "of", "them", "all", "any"}
)


@dataclass
class ConditionAnalysis:
    """Result of analysing one condition string against defined identifiers."""

    referenced: set[str] = field(default_factory=set)
    undefined: list[str] = field(default_factory=list)
    uses_them: bool = False
    empty: bool = False


def tokenize(condition: str) -> list[str]:
    """Split a condition into whitespace tokens.

    The aggregation tail (everything after the first ``|``) is dropped because
    it references log *fields*, not selection identifiers. Parentheses are
    treated as delimiters.
    """
    search = condition.split("|", 1)[0]
    search = search.replace("(", " ").replace(")", " ")
    return search.split()


def analyze(condition: str, defined: set[str]) -> ConditionAnalysis:
    """Resolve a condition against the set of defined selection identifiers.

    ``defined`` is the set of keys in ``detection`` excluding ``condition``.
    Wildcard references such as ``selection_*`` are expanded against the
    defined names; a reference that matches nothing is reported as undefined.
    """
    result = ConditionAnalysis()
    tokens = tokenize(condition)
    if not tokens:
        result.empty = True
        return result

    for token in tokens:
        lowered = token.lower()
        if lowered in RESERVED:
            if lowered == "them":
                result.uses_them = True
            continue
        if token.isdigit():
            continue
        if "*" in token:
            matches = {name for name in defined if fnmatch(name, token)}
            if matches:
                result.referenced |= matches
            else:
                result.undefined.append(token)
        elif token in defined:
            result.referenced.add(token)
        else:
            result.undefined.append(token)

    if result.uses_them:
        result.referenced |= defined
    return result
