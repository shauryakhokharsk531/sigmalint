"""YAML loading with duplicate-key detection.

PyYAML silently keeps the last value when a mapping has duplicate keys, which
hides a genuine and common Sigma authoring mistake (e.g. two ``condition``
keys, or two identical selection names). We use a custom loader that records
duplicates so the linter can report them instead of swallowing them.
"""

from __future__ import annotations

from typing import Any

import yaml


class DuplicateKeyLoader(yaml.SafeLoader):
    """SafeLoader that collects duplicate mapping keys as it parses."""

    duplicate_keys: list[str]

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self.duplicate_keys = []


def _construct_mapping(loader: DuplicateKeyLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    loader.flatten_mapping(node)
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in mapping:
            loader.duplicate_keys.append(str(key))
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


DuplicateKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


class LoadResult:
    """The outcome of loading a rule document."""

    def __init__(self, data: object, duplicate_keys: list[str]) -> None:
        self.data = data
        self.duplicate_keys = duplicate_keys


def load_yaml(text: str) -> LoadResult:
    """Parse a single YAML document, recording any duplicate keys.

    Raises :class:`yaml.YAMLError` on malformed YAML.
    """
    loader = DuplicateKeyLoader(text)
    try:
        data = loader.get_single_data()
    finally:
        loader.dispose()  # type: ignore[no-untyped-call]
    return LoadResult(data=data, duplicate_keys=loader.duplicate_keys)
