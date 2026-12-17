"""Explicit field policy for structured, model-bound tool data.

Two configs are loaded separately and checked against each other at startup:

* ToolContract: the fixed field paths each tool sends or returns.
* FieldPolicy: one explicit rule (strip, tokenize or allow) per contract path.

Every contract path must have exactly one rule and every rule must match a
contract path. Gaps are reported, never filled: there is no default action
and nothing is inferred from a field name. At runtime, a path outside the
policy raises PolicyCoverageError before any model use.

Paths are dotted key names, e.g. "emergency_contact.phone". The segment "[]"
stands for every element of a JSON array, e.g. "contacts.[].email"; a leading
"[]" addresses a payload whose root is an array, e.g. "[].name".
shortcut: keys must match [A-Za-z_][A-Za-z0-9_]*; quote/escape support is
needed only if a tool contract uses other key characters.

Errors name only config-defined tools, directions and paths plus a fixed
reason. They never include payload values, category text or other rule values.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType

__all__ = [
    "Action",
    "Decision",
    "Direction",
    "FieldPath",
    "FieldPolicy",
    "PolicyConfigError",
    "PolicyCoverageError",
    "PolicyError",
    "SUPPORTED_CATEGORIES",
    "ToolContract",
    "parse_field_path",
]

type FieldPath = tuple[str, ...]

SUPPORTED_CATEGORIES: frozenset[str] = frozenset(
    {"NAME", "GOV_ID", "BANK", "EMAIL", "PHONE", "SYS_ID"}
)
"""Default tokenize categories: one per PDF C2 group, contact split in two."""

ARRAY_ITEM = "[]"
_KEY_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_RULE_KEYS = frozenset({"tool", "direction", "path", "action", "category"})


class PolicyError(Exception):
    """Base class for policy failures; carries safe issue strings only."""

    def __init__(self, issues: Iterable[str]) -> None:
        self.issues: tuple[str, ...] = tuple(issues)
        super().__init__("; ".join(self.issues))


class PolicyConfigError(PolicyError):
    """The policy or tool-contract config is invalid."""


class PolicyCoverageError(PolicyError):
    """A structured path has no explicit rule, or a rule has no contract path."""


class Direction(Enum):
    """Which model-bound payload a path belongs to."""

    TOOL_INPUT = "tool_input"  # tool-call arguments replayed to the model
    TOOL_RESULT = "tool_result"  # tool result sent to the model


class Action(Enum):
    """What the later transformer does with a field before the model sees it.

    STRIP deletes the key, so the model never sees the field.
    TOKENIZE replaces the value with a placeholder of the rule's category.
    ALLOW leaves the value unchanged.
    """

    STRIP = "strip"
    TOKENIZE = "tokenize"
    ALLOW = "allow"


@dataclass(frozen=True, slots=True)
class Decision:
    """The rule outcome for one field; category is set only for TOKENIZE.

    Construction checks the pairing only. from_config additionally checks the
    category against the supported set.
    """

    action: Action
    category: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.action, Action):
            raise PolicyConfigError(["decision: unknown action"])
        if self.action is Action.TOKENIZE:
            if not isinstance(self.category, str) or not self.category.strip():
                raise PolicyConfigError(["decision: tokenize needs a category"])
        elif self.category is not None:
            raise PolicyConfigError(["decision: category is only valid for tokenize"])


def parse_field_path(text: object) -> FieldPath:
    """Parse a dotted path such as "a.b" or "a.[].b"; raise ValueError if invalid."""
    if not isinstance(text, str) or not text:
        raise ValueError("invalid field path")
    segments = tuple(text.split("."))
    if not _is_field_path(segments):
        raise ValueError("invalid field path")
    return segments


def _is_field_path(path: object) -> bool:
    return (
        isinstance(path, tuple)
        and len(path) > 0
        and all(
            isinstance(segment, str)
            and (segment == ARRAY_ITEM or _KEY_PATTERN.fullmatch(segment) is not None)
            for segment in path
        )
    )


def _location(tool: str, direction: Direction, path: FieldPath) -> str:
    return f"{tool}/{direction.value}/{'.'.join(path)}"


def _is_tool_name(value: object) -> bool:
    return isinstance(value, str) and _KEY_PATTERN.fullmatch(value) is not None


def _parse_direction(value: object) -> Direction | None:
    for direction in Direction:
        if value == direction.value:
            return direction
    return None


@dataclass(frozen=True, slots=True)
class ToolContract:
    """Fixed field paths per (tool, direction), loaded from config.

    Config shape: {"tools": {"<tool>": {"tool_input": ["path", ...],
    "tool_result": ["path", ...]}}}. Both directions are optional per tool.
    An empty list declares a direction with no fields: only an empty object
    is valid there (e.g. a tool that takes no arguments).

    Each path names a JSON primitive leaf (string, number, boolean or null),
    never an object or array. A path that overlaps a longer path is rejected
    here. This module has no payload types, so the message protection pipeline
    must reject a payload whose value at a contract path is an object or array
    rather than apply the decision to the whole subtree.
    """

    paths: Mapping[tuple[str, Direction], frozenset[FieldPath]]

    def __post_init__(self) -> None:
        frozen = {key: frozenset(value) for key, value in self.paths.items()}
        object.__setattr__(self, "paths", MappingProxyType(frozen))

    @classmethod
    def from_config(cls, config: object) -> ToolContract:
        issues: list[str] = []
        paths: dict[tuple[str, Direction], frozenset[FieldPath]] = {}
        tools = config.get("tools") if isinstance(config, Mapping) else None
        if not isinstance(config, Mapping) or set(config) != {"tools"}:
            issues.append("contract: expected exactly the key 'tools'")
        if not isinstance(tools, Mapping) or not tools:
            issues.append("contract.tools: expected a non-empty object")
            raise PolicyConfigError(issues)
        for tool, directions in tools.items():
            if not _is_tool_name(tool):
                issues.append("contract.tools: invalid tool name")
                continue
            if not isinstance(directions, Mapping) or not directions:
                issues.append(f"contract.{tool}: expected a non-empty object")
                continue
            for direction_text, path_list in directions.items():
                direction = _parse_direction(direction_text)
                where = f"contract.{tool}"
                if direction is None:
                    issues.append(f"{where}: unknown direction")
                    continue
                where = f"{where}.{direction.value}"
                if isinstance(path_list, (str, bytes, Mapping)) or not isinstance(
                    path_list, Iterable
                ):
                    issues.append(f"{where}: expected a list of paths")
                    continue
                parsed: set[FieldPath] = set()
                for index, text in enumerate(path_list):
                    try:
                        path = parse_field_path(text)
                    except ValueError:
                        issues.append(f"{where}[{index}]: invalid field path")
                        continue
                    if path in parsed:
                        issues.append(f"{where}[{index}]: duplicate path")
                    parsed.add(path)
                if any(path[:i] in parsed for path in parsed for i in range(1, len(path))):
                    issues.append(f"{where}: a path overlaps a longer path")
                paths[(tool, direction)] = frozenset(parsed)
        if issues:
            raise PolicyConfigError(issues)
        return cls(paths=MappingProxyType(paths))


@dataclass(frozen=True, slots=True)
class FieldPolicy:
    """Explicit rules that cover a ToolContract exactly; build with from_config.

    Only from_config checks coverage against a ToolContract and the supported
    categories. Direct construction checks key and value types only, so the
    gateway must be given a policy built by from_config.

    Container paths are the strict prefixes of rule paths, precomputed once;
    the root () is a container path for every (tool, direction) with rules.
    empty_objects lists (tool, direction) pairs whose contract has no fields:
    their root () is a container path too, so only an empty object passes.
    """

    rules: Mapping[tuple[str, Direction, FieldPath], Decision]
    empty_objects: frozenset[tuple[str, Direction]] = frozenset()
    _container_paths: frozenset[tuple[str, Direction, FieldPath]] = field(
        init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        if not isinstance(self.rules, Mapping):
            raise PolicyConfigError(["policy.rules: expected a mapping"])
        for key, decision in self.rules.items():
            if not (
                isinstance(key, tuple)
                and len(key) == 3
                and _is_tool_name(key[0])
                and isinstance(key[1], Direction)
                and _is_field_path(key[2])
            ):
                raise PolicyConfigError(["policy.rules: invalid rule key"])
            if not isinstance(decision, Decision):
                raise PolicyConfigError(["policy.rules: invalid decision"])
        if not isinstance(self.empty_objects, (set, frozenset)):
            raise PolicyConfigError(["policy.empty_objects: expected a set"])
        for entry in self.empty_objects:
            if not (
                isinstance(entry, tuple)
                and len(entry) == 2
                and _is_tool_name(entry[0])
                and isinstance(entry[1], Direction)
            ):
                raise PolicyConfigError(["policy.empty_objects: invalid entry"])
            if any(key[:2] == entry for key in self.rules):
                raise PolicyConfigError(["policy.empty_objects: direction has rules"])
        object.__setattr__(self, "rules", MappingProxyType(dict(self.rules)))
        object.__setattr__(self, "empty_objects", frozenset(self.empty_objects))
        object.__setattr__(
            self,
            "_container_paths",
            frozenset(
                (tool, direction, path[:end])
                for tool, direction, path in self.rules
                for end in range(len(path))
            )
            | frozenset((tool, direction, ()) for tool, direction in self.empty_objects),
        )

    @classmethod
    def from_config(
        cls,
        config: object,
        contract: ToolContract,
        *,
        categories: frozenset[str] = SUPPORTED_CATEGORIES,
    ) -> FieldPolicy:
        """Validate config and its coverage of contract; raise on any issue.

        Config shape: {"rules": [{"tool": ..., "direction": ..., "path": ...,
        "action": "strip" | "tokenize" | "allow", "category": ...}, ...]}.
        "category" is required for tokenize and rejected for other actions.
        """
        rules = cls._parse_rules(config, categories)
        cls._check_coverage(rules, contract)
        empty = frozenset(key for key, paths in contract.paths.items() if not paths)
        return cls(rules=MappingProxyType(rules), empty_objects=empty)

    @staticmethod
    def _parse_rules(
        config: object, categories: frozenset[str]
    ) -> dict[tuple[str, Direction, FieldPath], Decision]:
        issues: list[str] = []
        raw_rules = config.get("rules") if isinstance(config, Mapping) else None
        if not isinstance(config, Mapping) or set(config) != {"rules"}:
            issues.append("policy: expected exactly the key 'rules'")
        if isinstance(raw_rules, (str, bytes, Mapping)) or not isinstance(
            raw_rules, Iterable
        ):
            issues.append("policy.rules: expected a list of rules")
            raise PolicyConfigError(issues)
        rules: dict[tuple[str, Direction, FieldPath], Decision] = {}
        for index, raw in enumerate(raw_rules):
            where = f"policy.rules[{index}]"
            issues_before = len(issues)
            if not isinstance(raw, Mapping):
                issues.append(f"{where}: expected an object")
                continue
            if not set(raw) <= _RULE_KEYS:
                issues.append(f"{where}: unknown rule key")
            tool = raw.get("tool")
            direction = _parse_direction(raw.get("direction"))
            action = next((a for a in Action if a.value == raw.get("action")), None)
            try:
                path = parse_field_path(raw.get("path"))
            except ValueError:
                path = None
                issues.append(f"{where}: invalid field path")
            if not _is_tool_name(tool):
                issues.append(f"{where}: invalid tool name")
            if direction is None:
                issues.append(f"{where}: unknown direction")
            if action is None:
                issues.append(f"{where}: unknown action")
            category = raw.get("category")
            if action is Action.TOKENIZE and not (
                isinstance(category, str) and category in categories
            ):
                issues.append(f"{where}: tokenize needs a supported category")
            if action is not Action.TOKENIZE and "category" in raw:
                issues.append(f"{where}: category is only valid for tokenize")
            if len(issues) > issues_before:
                continue
            key = (tool, direction, path)
            if key in rules:
                issues.append(f"{where}: duplicate rule for {_location(*key)}")
                continue
            rules[key] = Decision(
                action, category if action is Action.TOKENIZE else None
            )
        if issues:
            raise PolicyConfigError(issues)
        return rules

    @staticmethod
    def _check_coverage(
        rules: Mapping[tuple[str, Direction, FieldPath], Decision],
        contract: ToolContract,
    ) -> None:
        expected = {
            (tool, direction, path)
            for (tool, direction), paths in contract.paths.items()
            for path in paths
        }
        issues = [
            f"uncovered contract path {_location(*key)}"
            for key in sorted(expected - rules.keys(), key=_sort_key)
        ]
        issues += [
            f"rule has no contract path {_location(*key)}"
            for key in sorted(rules.keys() - expected, key=_sort_key)
        ]
        if issues:
            raise PolicyCoverageError(issues)

    def decide(self, tool: str, direction: Direction, path: FieldPath) -> Decision:
        """Return the explicit decision for one structured field.

        Raises PolicyCoverageError for any path without a rule. The message
        names only config-defined tools, never the runtime tool or path text.
        """
        valid = (
            isinstance(tool, str)
            and isinstance(direction, Direction)
            and isinstance(path, tuple)
            and all(isinstance(segment, str) for segment in path)
        )
        decision = self.rules.get((tool, direction, path)) if valid else None
        if decision is not None:
            return decision
        if valid and any(key[0] == tool for key in self.rules):
            raise PolicyCoverageError(
                [f"unknown field path for {tool}/{direction.value}"]
            )
        raise PolicyCoverageError(["unknown tool or field path"])

    def is_container_path(self, tool: str, direction: Direction, path: FieldPath) -> bool:
        """Return True if path is a strict prefix of a rule path for tool+direction.

        Only such paths may hold an object or array. Invalid input gives False.
        """
        if not (
            isinstance(tool, str)
            and isinstance(direction, Direction)
            and isinstance(path, tuple)
            and all(isinstance(segment, str) for segment in path)
        ):
            return False
        return (tool, direction, path) in self._container_paths


def _sort_key(key: tuple[str, Direction, FieldPath]) -> tuple[str, str, FieldPath]:
    return (key[0], key[1].value, key[2])
