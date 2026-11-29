"""Load and normalize IAM policy documents and other JSON inputs."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Union


@dataclass
class Statement:
    """One IAM statement, with actions and resources normalized to lists."""

    index: int
    sid: Optional[str]
    effect: str
    actions: list[str]
    not_actions: list[str]
    resources: list[str]
    not_resources: list[str]
    condition: Optional[dict[str, Any]]
    line: int = 1

    @property
    def is_allow(self) -> bool:
        return self.effect == "Allow"


@dataclass
class Policy:
    """A policy document plus the text it was parsed from, when available."""

    version: str
    statements: list[Statement]
    path: Optional[str] = None
    source_text: str = ""


def _as_str_list(value: Any, field_name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        items: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError(f"{field_name} entries must be strings")
            items.append(item)
        return items
    raise ValueError(f"{field_name} must be a string or a list of strings")


def _normalize_effect(raw: Any, index: int) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Statement {index} Effect must be Allow or Deny")
    effect = raw.strip().lower()
    if effect == "allow":
        return "Allow"
    if effect == "deny":
        return "Deny"
    raise ValueError(f"Statement {index} Effect must be Allow or Deny")


def parse_policy(
    document: Any,
    source_text: str = "",
    path: Optional[str] = None,
) -> Policy:
    """Parse an identity-based policy document.

    ``Statement`` may be one object or a list. ``Action``, ``NotAction``,
    ``Resource``, and ``NotResource`` may each be a string or a list.
    """
    if not isinstance(document, dict):
        raise ValueError("IAM policy must be a JSON object")
    version = document.get("Version", document.get("version", ""))
    if version is None:
        version = ""
    if not isinstance(version, str):
        raise ValueError("Version must be a string")
    if "Statement" in document:
        raw_statements = document["Statement"]
    elif "statement" in document:
        raw_statements = document["statement"]
    else:
        raise ValueError("IAM policy is missing Statement")
    if isinstance(raw_statements, dict):
        raw_list = [raw_statements]
    elif isinstance(raw_statements, list):
        raw_list = raw_statements
    else:
        raise ValueError("Statement must be an object or a list of objects")

    lines = statement_line_numbers(source_text, len(raw_list))
    statements: list[Statement] = []
    for index, raw in enumerate(raw_list):
        if not isinstance(raw, dict):
            raise ValueError(f"Statement {index} must be an object")
        effect = _normalize_effect(raw.get("Effect", raw.get("effect", "Allow")), index)
        actions = _as_str_list(raw.get("Action", raw.get("action")), "Action")
        not_actions = _as_str_list(
            raw.get("NotAction", raw.get("notaction")),
            "NotAction",
        )
        resources = _as_str_list(raw.get("Resource", raw.get("resource")), "Resource")
        not_resources = _as_str_list(
            raw.get("NotResource", raw.get("notresource")),
            "NotResource",
        )
        if actions and not_actions:
            raise ValueError(f"Statement {index} sets both Action and NotAction")
        if resources and not_resources:
            raise ValueError(f"Statement {index} sets both Resource and NotResource")
        condition = raw.get("Condition", raw.get("condition"))
        if condition is not None and not isinstance(condition, dict):
            raise ValueError(f"Statement {index} Condition must be an object")
        if isinstance(condition, dict) and len(condition) == 0:
            condition = None
        sid = raw.get("Sid", raw.get("sid"))
        if sid is not None and not isinstance(sid, str):
            raise ValueError(f"Statement {index} Sid must be a string")
        statements.append(
            Statement(
                index=index,
                sid=sid,
                effect=effect,
                actions=actions,
                not_actions=not_actions,
                resources=resources,
                not_resources=not_resources,
                condition=condition,
                line=lines[index] if index < len(lines) else 1,
            )
        )
    return Policy(
        version=version,
        statements=statements,
        path=path,
        source_text=source_text,
    )


def load_json(path: Union[str, Path], label: str) -> Any:
    """Read a JSON file. ``path`` of ``-`` reads stdin and is handled by the CLI."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise FileNotFoundError(f"{label} file not found: {file_path}") from None
    try:
        return json.loads(text), text
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {file_path}: {exc.msg}") from None


def load_policy(path: Union[str, Path]) -> Policy:
    document, text = load_json(path, "policy")
    return parse_policy(document, source_text=text, path=str(path))


def statement_line_numbers(text: str, count: int) -> list[int]:
    """Return 1-based line numbers for each statement.

    Line numbers are best-effort. A minified document, or a scanner miss,
    yields line 1. The statement index remains the stable identifier.
    """
    if count <= 0:
        return []
    if not text:
        return [1] * count
    try:
        return _statement_line_numbers(text, count)
    except Exception:
        return [1] * count


def _statement_line_numbers(text: str, count: int) -> list[int]:
    index = _statement_value_index(text)
    if index is None:
        return [1] * count
    if text[index] == "{":
        return [_line_number(text, index)] + [1] * (count - 1)
    if text[index] != "[":
        return [1] * count
    lines: list[int] = []
    cursor = index + 1
    length = len(text)
    while cursor < length and len(lines) < count:
        char = text[cursor]
        if char in " \t\r\n,":
            cursor += 1
            continue
        if char == "]":
            break
        if char == "{":
            lines.append(_line_number(text, cursor))
            cursor = _skip_container(text, cursor)
            continue
        break
    if len(lines) < count:
        lines.extend([1] * (count - len(lines)))
    return lines


def _statement_value_index(text: str) -> Optional[int]:
    """Index of the value after the first Statement key."""
    length = len(text)
    cursor = 0
    while cursor < length:
        char = text[cursor]
        if char != '"':
            cursor += 1
            continue
        end = _closing_quote(text, cursor)
        literal = text[cursor + 1 : end]
        cursor = end + 1
        if literal.lower() != "statement":
            continue
        while cursor < length and text[cursor] in " \t\r\n":
            cursor += 1
        if cursor >= length or text[cursor] != ":":
            continue
        cursor += 1
        while cursor < length and text[cursor] in " \t\r\n":
            cursor += 1
        if cursor < length:
            return cursor
    return None


def _closing_quote(text: str, start: int) -> int:
    """Index of the unescaped closing quote for a string starting at ``start``."""
    cursor = start + 1
    escape = False
    while cursor < len(text):
        char = text[cursor]
        if escape:
            escape = False
        elif char == "\\":
            escape = True
        elif char == '"':
            return cursor
        cursor += 1
    return max(len(text) - 1, start)


def _line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _skip_container(text: str, start: int) -> int:
    """Index just after the object or array that begins at ``start``."""
    depth = 0
    in_string = False
    escape = False
    cursor = start
    while cursor < len(text):
        char = text[cursor]
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                in_string = False
        else:
            if char == '"':
                in_string = True
            elif char in "{[":
                depth += 1
            elif char in "}]":
                depth -= 1
                if depth == 0:
                    return cursor + 1
        cursor += 1
    return len(text)
