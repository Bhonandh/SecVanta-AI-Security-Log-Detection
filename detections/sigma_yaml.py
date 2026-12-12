"""Bounded YAML decoding for untrusted Sigma rule files."""
import yaml
from yaml.events import (
    AliasEvent,
    DocumentEndEvent,
    DocumentStartEvent,
    MappingEndEvent,
    MappingStartEvent,
    ScalarEvent,
    SequenceEndEvent,
    SequenceStartEvent,
    StreamEndEvent,
    StreamStartEvent,
)
from yaml.nodes import ScalarNode
from yaml.resolver import Resolver

MAX_FILE_BYTES = 64 * 1024
MAX_NODES = 10_000
MAX_DEPTH = 10


class UnsupportedYaml(ValueError):
    """A rule cannot be decoded safely."""


def load_rule_yaml(data):
    if not isinstance(data, bytes):
        raise TypeError("Rule data must be bytes")
    if len(data) > MAX_FILE_BYTES:
        raise UnsupportedYaml("File exceeds 64 KiB")
    try:
        text = data.decode("utf-8")
        events = iter(yaml.parse(text))
        nodes = 0
        resolver = Resolver()

        def read_node(event, depth):
            nonlocal nodes
            nodes += 1
            if nodes > MAX_NODES:
                raise UnsupportedYaml("YAML exceeds 10,000 nodes")
            if depth > MAX_DEPTH:
                raise UnsupportedYaml("YAML nesting exceeds 10")
            if isinstance(event, AliasEvent) or getattr(event, "anchor", None):
                raise UnsupportedYaml("YAML anchors and aliases are not supported")
            if getattr(event, "tag", None) is not None:
                raise UnsupportedYaml("Explicit YAML tags are not supported")
            if isinstance(event, ScalarEvent):
                return
            if isinstance(event, SequenceStartEvent):
                for child in events:
                    if isinstance(child, SequenceEndEvent):
                        return
                    read_node(child, depth + 1)
            elif isinstance(event, MappingStartEvent):
                keys = set()
                for key in events:
                    if isinstance(key, MappingEndEvent):
                        return
                    if not isinstance(key, ScalarEvent):
                        raise UnsupportedYaml("YAML mapping keys must be strings")
                    read_node(key, depth + 1)
                    if resolver.resolve(ScalarNode, key.value, key.implicit) != "tag:yaml.org,2002:str":
                        raise UnsupportedYaml("YAML mapping keys must be strings")
                    if key.value in keys:
                        raise UnsupportedYaml(f"Duplicate YAML key: {key.value}")
                    keys.add(key.value)
                    read_node(next(events), depth + 1)
            else:
                raise UnsupportedYaml("Invalid YAML node")
            raise UnsupportedYaml("Incomplete YAML document")

        if not isinstance(next(events), StreamStartEvent):
            raise UnsupportedYaml("Invalid YAML stream")
        if not isinstance(next(events), DocumentStartEvent):
            raise UnsupportedYaml("A YAML document is required")
        read_node(next(events), 1)
        if not isinstance(next(events), DocumentEndEvent):
            raise UnsupportedYaml("Invalid YAML document")
        if not isinstance(next(events), StreamEndEvent):
            raise UnsupportedYaml("Multiple YAML documents are not supported")
        return yaml.safe_load(text)
    except UnsupportedYaml:
        raise
    except (UnicodeDecodeError, yaml.YAMLError, StopIteration, RecursionError, ValueError) as exc:
        raise UnsupportedYaml(f"Invalid YAML: {type(exc).__name__}") from exc
