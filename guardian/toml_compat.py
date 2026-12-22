"""TOML loader compatible with Python 3.9+ (uses stdlib tomllib on Python 3.11+)."""

from __future__ import annotations

import json
import re
from typing import Any, BinaryIO


try:
    import tomllib as _stdlib_tomllib
except ModuleNotFoundError:
    try:
        import tomli as _stdlib_tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        _stdlib_tomllib = None


class TOMLDecodeError(ValueError):
    """Raised when TOML input cannot be parsed."""


def _strip_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if quote == '"':
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                quote = None
        else:
            if ch in {'"', "'"}:
                quote = ch
            elif ch == "#":
                return line[:idx]
    return line


def _split_delimited(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    escaped = False
    depth_sq = 0
    depth_cu = 0
    for ch in text:
        if quote == '"':
            current.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
        elif quote == "'":
            current.append(ch)
            if ch == "'":
                quote = None
        else:
            if ch in {'"', "'"}:
                quote = ch
                current.append(ch)
            elif ch == "[":
                depth_sq += 1
                current.append(ch)
            elif ch == "]":
                depth_sq -= 1
                current.append(ch)
            elif ch == "{":
                depth_cu += 1
                current.append(ch)
            elif ch == "}":
                depth_cu -= 1
                current.append(ch)
            elif ch == sep and depth_sq == 0 and depth_cu == 0:
                parts.append("".join(current))
                current = []
            else:
                current.append(ch)
    if quote is not None or depth_sq != 0 or depth_cu != 0:
        raise TOMLDecodeError(f"Unclosed delimiter or string in: {text!r}")
    parts.append("".join(current))
    return parts


def _parse_key_segment(raw: str) -> str:
    s = raw.strip()
    if not s:
        raise TOMLDecodeError("Empty TOML key")
    if s.startswith('"') and s.endswith('"'):
        return str(json.loads(s))
    if s.startswith("'") and s.endswith("'"):
        return s[1:-1]
    if re.fullmatch(r"[A-Za-z0-9_-]+", s):
        return s
    raise TOMLDecodeError(f"Invalid TOML key: {raw!r}")


def _parse_key_path(raw: str) -> list[str]:
    return [_parse_key_segment(part) for part in _split_delimited(raw.strip(), ".")]


def _parse_value(raw: str) -> Any:
    s = raw.strip()
    if not s:
        raise TOMLDecodeError("Missing TOML value")
    if s.startswith('"') and s.endswith('"'):
        try:
            return json.loads(s)
        except json.JSONDecodeError as exc:
            raise TOMLDecodeError(f"Invalid string literal {s!r}: {exc}") from exc
    if s.startswith("'") and s.endswith("'"):
        if "'" in s[1:-1]:
            raise TOMLDecodeError(f"Invalid literal string: {s!r}")
        return s[1:-1]
    if s == "true":
        return True
    if s == "false":
        return False
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        for elem in _split_delimited(inner, ","):
            if elem.strip():
                items.append(_parse_value(elem))
        return items
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        table: dict[str, Any] = {}
        if not inner:
            return table
        for entry in _split_delimited(inner, ","):
            if not entry.strip():
                continue
            kv = _split_delimited(entry, "=")
            if len(kv) != 2:
                raise TOMLDecodeError(f"Invalid inline table entry: {entry!r}")
            _assign_nested(table, _parse_key_path(kv[0]), _parse_value(kv[1]))
        return table
    num = s.replace("_", "")
    if re.fullmatch(r"[+-]?\d+", num):
        return int(num)
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\d*\.\d+)(?:[eE][+-]?\d+)?|[+-]?\d+[eE][+-]?\d+", num):
        return float(num)
    raise TOMLDecodeError(f"Unsupported TOML value: {s!r}")


def _assign_nested(target: dict[str, Any], path: list[str], value: Any) -> None:
    cur = target
    for key in path[:-1]:
        nxt = cur.setdefault(key, {})
        if isinstance(nxt, list):
            if not nxt or not isinstance(nxt[-1], dict):
                raise TOMLDecodeError(f"Invalid table path at {key!r}")
            nxt = nxt[-1]
        if not isinstance(nxt, dict):
            raise TOMLDecodeError(f"Key conflict at {key!r}")
        cur = nxt
    leaf = path[-1]
    if leaf in cur:
        raise TOMLDecodeError(f"Duplicate key: {leaf!r}")
    cur[leaf] = value


def _descend_table(root: dict[str, Any], path: list[str], *, array_of_tables: bool = False) -> dict[str, Any]:
    cur: dict[str, Any] = root
    for key in path[:-1]:
        nxt = cur.setdefault(key, {})
        if isinstance(nxt, list):
            if not nxt or not isinstance(nxt[-1], dict):
                raise TOMLDecodeError(f"Invalid array-of-tables path at {key!r}")
            nxt = nxt[-1]
        if not isinstance(nxt, dict):
            raise TOMLDecodeError(f"Key conflict at {key!r}")
        cur = nxt
    leaf = path[-1]
    if array_of_tables:
        arr = cur.setdefault(leaf, [])
        if not isinstance(arr, list):
            raise TOMLDecodeError(f"Cannot redefine {leaf!r} as array of tables")
        entry: dict[str, Any] = {}
        arr.append(entry)
        return entry
    nxt = cur.setdefault(leaf, {})
    if not isinstance(nxt, dict):
        raise TOMLDecodeError(f"Cannot redefine {leaf!r} as table")
    return nxt


def _unbalanced_brackets(text: str) -> bool:
    quote: str | None = None
    escaped = False
    depth_sq = 0
    depth_cu = 0
    for ch in text:
        if quote == '"':
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                quote = None
        else:
            if ch in {'"', "'"}:
                quote = ch
            elif ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq -= 1
            elif ch == "{":
                depth_cu += 1
            elif ch == "}":
                depth_cu -= 1
    return depth_sq > 0 or depth_cu > 0


def parse_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal pure-Python TOML parser for Guardian configs on Python 3.9/3.10."""
    root: dict[str, Any] = {}
    current = root
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = _strip_comment(lines[idx]).strip()
        idx += 1
        if not line:
            continue
        if line.startswith("[[") and line.endswith("]]"):
            path = _parse_key_path(line[2:-2])
            current = _descend_table(root, path, array_of_tables=True)
            continue
        if line.startswith("[") and line.endswith("]"):
            path = _parse_key_path(line[1:-1])
            current = _descend_table(root, path, array_of_tables=False)
            continue
        # Join multi-line arrays / inline tables cleanly.
        while _unbalanced_brackets(line) and idx < len(lines):
            next_chunk = _strip_comment(lines[idx]).strip()
            idx += 1
            if next_chunk:
                line = f"{line} {next_chunk}"
        kv = _split_delimited(line, "=")
        if len(kv) != 2:
            raise TOMLDecodeError(f"Expected key = value assignment, got: {line!r}")
        _assign_nested(current, _parse_key_path(kv[0]), _parse_value(kv[1]))
    return root


def loads(text: str) -> dict[str, Any]:
    if _stdlib_tomllib is not None:
        return _stdlib_tomllib.loads(text)
    return parse_toml_fallback(text)


def load(stream: BinaryIO) -> dict[str, Any]:
    if _stdlib_tomllib is not None:
        return _stdlib_tomllib.load(stream)
    return parse_toml_fallback(stream.read().decode("utf-8"))
