"""Parse a single, bounded inventory without constructing YAML objects or resolving references."""

from __future__ import annotations

import re

import yaml
from yaml import events

from .schemas import MAX_TELEMETRY_SOURCES, TelemetryEnvironmentInput

MAX_TELEMETRY_YAML_BYTES = 256 * 1024
_MAX_NODES = 49_152  # Room for 256 full sources, including all component and platform lists.
_MAX_SCALAR_CHARS = 128
_MAX_DEPTH = 4  # Environment, sources, one source, then its platforms or data components.


class _InventoryReader:
    """Read events only. Check limits before descending, including for fields the schema will reject."""

    def __init__(self, loader: yaml.SafeLoader) -> None:
        self.loader = loader
        self.remaining = _MAX_NODES

    def scalar(self, event: events.ScalarEvent) -> str | int:
        value: str = event.value
        if len(value) > _MAX_SCALAR_CHARS or not value.isprintable():
            raise ValueError
        # Use the safe resolver to detect implicit dates, booleans and non-decimal integers.
        # Quoted text stays text. No YAML constructor is called, even for built-in tags.
        tag = self.loader.resolve(yaml.ScalarNode, value, event.implicit)
        if tag == 'tag:yaml.org,2002:str':
            return value
        if tag == 'tag:yaml.org,2002:int' and re.fullmatch(r'-?(?:0|[1-9][0-9]{0,9})', value):
            return int(value)
        raise ValueError

    def value(self, depth: int = 0) -> object:
        if not self.remaining:
            raise ValueError
        self.remaining -= 1
        event = self.loader.get_event()
        if not isinstance(event, (events.ScalarEvent, events.MappingStartEvent, events.SequenceStartEvent)):
            raise ValueError  # Includes aliases.
        if event.anchor is not None or event.tag is not None:
            raise ValueError
        if isinstance(event, events.ScalarEvent):
            return self.scalar(event)
        if depth >= _MAX_DEPTH:
            raise ValueError
        if isinstance(event, events.SequenceStartEvent):
            items: list[object] = []
            while not self.loader.check_event(events.SequenceEndEvent):
                if len(items) >= MAX_TELEMETRY_SOURCES:
                    raise ValueError
                items.append(self.value(depth + 1))
            self.loader.get_event()
            return items
        fields: dict[str, object] = {}
        while not self.loader.check_event(events.MappingEndEvent):
            if len(fields) >= 16 or not self.loader.check_event(events.ScalarEvent):
                raise ValueError
            key = self.value(depth + 1)
            if not isinstance(key, str) or key == '<<' or key in fields:
                raise ValueError
            fields[key] = self.value(depth + 1)
        self.loader.get_event()
        return fields


def _document(text: str) -> object:
    loader = yaml.SafeLoader(text)
    try:
        loader.get_event()  # Stream start.
        # The event parser silently discards unknown directives. Reject all before it reads them.
        if loader.check_token(yaml.DirectiveToken):
            raise ValueError
        if not isinstance(loader.get_event(), events.DocumentStartEvent):
            raise ValueError
        result = _InventoryReader(loader).value()
        if not isinstance(loader.get_event(), events.DocumentEndEvent):
            raise ValueError
        if not isinstance(loader.get_event(), events.StreamEndEvent):
            raise ValueError
        return result
    finally:
        loader.dispose()


def parse_telemetry_yaml(data: bytes) -> TelemetryEnvironmentInput:
    """Apply the same input schema as JSON and keep parser excerpts out of errors and logs."""
    if 0 < len(data) <= MAX_TELEMETRY_YAML_BYTES:
        try:
            return TelemetryEnvironmentInput.model_validate(_document(data.decode('utf-8')))
        except (yaml.YAMLError, ValueError, OverflowError):
            pass
    # Raise outside the handler so even the exception context contains no inventory values.
    raise ValueError('Invalid telemetry inventory.')
