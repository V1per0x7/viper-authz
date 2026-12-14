"""Bounded, private runtime extraction and exact-locus injection mechanics."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import cast

from .contracts import InsertionLocusV1, PrivateBindingSlotV1
from .operation_graph import (
    MAX_PATH_COMPONENT_LENGTH,
    validate_insertion_locus,
    validate_private_binding_slot,
)

MAX_JSON_BYTES = 256_000
MAX_JSON_DEPTH = 16
MAX_JSON_ITEMS = 128
MAX_JSON_NODES = 512
MAX_REQUEST_ITEMS = 256
MAX_SCALAR_LENGTH = 8_192
MAX_INT_BITS = 4_096

_CONTROL = frozenset(chr(c) for c in (*range(32), 127))
_SCALAR_TYPES = (str, bool, int, float)
_ID_SUFFIXES = ("_id", "id", "_uuid", "uuid", "_token", "_ref", "_handle", "_slug", "_key")
_EXACT_REF_NAMES = frozenset(
    {
        "id",
        "uuid",
        "token",
        "ref",
        "reference",
        "handle",
        "slug",
        "object_id",
        "objectid",
    }
)


@dataclass(frozen=True)
class BindingResult:
    """Safe, fail-closed result wrapper whose repr never leaks private values."""

    ok: bool
    reason_code: str
    value: object = None

    def __repr__(self) -> str:
        return f"BindingResult(ok={self.ok!r}, reason_code={self.reason_code!r})"


def _ok(value: object) -> BindingResult:
    return BindingResult(True, "ok", value)


def _refuse(reason: str) -> BindingResult:
    return BindingResult(False, reason, None)


def _safe_name(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and len(value) <= MAX_PATH_COMPONENT_LENGTH
        and not any(c in _CONTROL for c in value)
    )


def value_matches_kind(value: object, value_kind: str) -> bool:
    if value_kind in {"string", "opaque_id", "uuid", "enum"}:
        return isinstance(value, str) and bool(value) and len(value) <= MAX_SCALAR_LENGTH
    if value_kind == "integer":
        return (
            isinstance(value, int)
            and not isinstance(value, bool)
            and value.bit_length() <= MAX_INT_BITS
        )
    if value_kind == "number":
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(float(value))
        )
    if value_kind == "boolean":
        return isinstance(value, bool)
    if value_kind == "unknown":
        return isinstance(value, _SCALAR_TYPES)
    return False


def _is_ref_member_name(name: str) -> bool:
    lower = name.lower()
    if lower in _EXACT_REF_NAMES:
        return True
    return any(lower.endswith(suf) and len(lower) > len(suf) for suf in _ID_SUFFIXES)


def _decode_bounded_json(response: object) -> BindingResult:
    decoded = response
    if isinstance(response, bytes):
        if len(response) > MAX_JSON_BYTES:
            return _refuse("extraction_too_wide")
        try:
            decoded = response.decode("utf-8", "strict")
        except UnicodeDecodeError:
            return _refuse("malformed_response")
    if isinstance(decoded, str):
        if len(decoded.encode("utf-8", "ignore")) > MAX_JSON_BYTES:
            return _refuse("extraction_too_wide")
        try:
            decoded = json.loads(
                decoded,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite")),
            )
        except (TypeError, ValueError, RecursionError, json.JSONDecodeError):
            return _refuse("malformed_response")
    if not isinstance(decoded, (Mapping, list)):
        return _refuse("malformed_response")
    return _clone_bounded_json(decoded)


def _clone_bounded_json(value: object) -> BindingResult:
    nodes = 0
    seen: set[int] = set()

    def clone(node: object, depth: int) -> tuple[str, object]:
        nonlocal nodes
        if depth > MAX_JSON_DEPTH:
            return "extraction_too_deep", None
        nodes += 1
        if nodes > MAX_JSON_NODES:
            return "extraction_too_wide", None
        if isinstance(node, Mapping):
            obj_id = id(node)
            if obj_id in seen:
                return "malformed_response", None
            if len(node) > MAX_JSON_ITEMS:
                return "extraction_too_wide", None
            seen.add(obj_id)
            try:
                out: dict[str, object] = {}
                for k, v in node.items():
                    if not _safe_name(k):
                        return "malformed_response", None
                    reason, child = clone(v, depth + 1)
                    if reason != "ok":
                        return reason, None
                    out[str(k)] = child
                return "ok", out
            finally:
                seen.discard(obj_id)
        if isinstance(node, list):
            arr_id = id(node)
            if arr_id in seen:
                return "malformed_response", None
            if len(node) > MAX_JSON_ITEMS:
                return "extraction_too_wide", None
            seen.add(arr_id)
            try:
                out_list: list[object] = []
                for item in node:
                    reason, child = clone(item, depth + 1)
                    if reason != "ok":
                        return reason, None
                    out_list.append(child)
                return "ok", out_list
            finally:
                seen.discard(arr_id)
        if node is None or isinstance(node, bool):
            return "ok", node
        if isinstance(node, str) and len(node) <= MAX_SCALAR_LENGTH:
            return "ok", node
        if isinstance(node, int) and node.bit_length() <= MAX_INT_BITS:
            return "ok", node
        if isinstance(node, float) and math.isfinite(node):
            return "ok", node
        return "extraction_too_wide", None

    reason, cloned = clone(value, 0)
    return _ok(cloned) if reason == "ok" else _refuse(reason)


def discover_private_object_reference_path(
    response: object,
    *,
    value_kind: str = "opaque_id",
) -> BindingResult:
    """Discover one unambiguous JSON object-reference path without storing its raw value."""
    decoded = _decode_bounded_json(response)
    if not decoded.ok:
        return decoded

    primary_candidates: list[tuple[str | int, ...]] = []
    secondary_candidates: list[tuple[str | int, ...]] = []

    def visit(node: object, path: tuple[str | int, ...]) -> None:
        if isinstance(node, Mapping):
            for key, child in node.items():
                child_path = (*path, str(key))
                if value_matches_kind(child, value_kind):
                    if str(key).lower() in _EXACT_REF_NAMES:
                        primary_candidates.append(child_path)
                    elif _is_ref_member_name(str(key)):
                        secondary_candidates.append(child_path)
                if isinstance(child, (Mapping, list)):
                    visit(child, child_path)
        elif isinstance(node, list):
            for idx, child in enumerate(node):
                if isinstance(child, (Mapping, list)):
                    visit(child, (*path, idx))

    visit(decoded.value, ())
    candidates = (
        primary_candidates
        if len(primary_candidates) == 1
        else (primary_candidates or secondary_candidates)
    )
    if not candidates:
        return _refuse("missing_extraction")
    if len(candidates) != 1:
        return _refuse("ambiguous_extraction")
    return _ok(candidates[0])


def extract_private_binding_value(
    slot: PrivateBindingSlotV1,
    response: object,
    *,
    response_location: str = "json",
) -> BindingResult:
    """Extract one scalar reference from a declared producer JSON response path."""
    try:
        validate_private_binding_slot(slot)
    except (TypeError, ValueError):
        return _refuse("invalid_metadata")
    if response_location != "json":
        return _refuse("unsupported_response_location")
    decoded = _decode_bounded_json(response)
    if not decoded.ok:
        return decoded

    cur = decoded.value
    for comp in slot.producer_response_path:
        if isinstance(cur, Mapping):
            if not isinstance(comp, str) or comp not in cur:
                return _refuse("missing_extraction")
            cur = cur[comp]
        elif isinstance(cur, list):
            if isinstance(comp, bool) or not isinstance(comp, int) or comp < 0 or comp >= len(cur):
                return _refuse("missing_extraction")
            cur = cur[comp]
        else:
            return _refuse("missing_extraction")

    if cur is None or isinstance(cur, (Mapping, list)):
        return _refuse("non_scalar_value")
    if not value_matches_kind(cur, slot.value_kind):
        return _refuse("invalid_value")
    return _ok(cur)


def inject_private_binding_value(
    locus: InsertionLocusV1,
    material: object,
    value: object,
) -> BindingResult:
    """Validate and copy target request material, substituting only the target locus."""
    try:
        validate_insertion_locus(locus)
    except (TypeError, ValueError):
        return _refuse("invalid_metadata")
    if not value_matches_kind(value, locus.value_kind):
        return _refuse("invalid_value")

    if locus.location == "path":
        if not isinstance(material, (list, tuple)) or len(material) > MAX_REQUEST_ITEMS:
            return _refuse("malformed_request")
        idx = cast(int, locus.path[0])
        if idx < 0 or idx >= len(material):
            return _refuse("missing_locus")
        updated = list(material)
        updated[idx] = str(value)
        return _ok(tuple(updated))

    if locus.location in {"query", "form", "multipart"}:
        if not isinstance(material, (list, tuple)) or len(material) > MAX_REQUEST_ITEMS:
            return _refuse("malformed_request")
        target_name = cast(str, locus.path[0])
        pairs = list(material)
        matches = [
            i
            for i, item in enumerate(pairs)
            if isinstance(item, (list, tuple)) and len(item) == 2 and item[0] == target_name
        ]
        if locus.occurrence >= len(matches):
            return _refuse("missing_locus")
        pos = matches[locus.occurrence]
        pairs[pos] = (target_name, str(value))
        return _ok(tuple(pairs))

    if locus.location == "json":
        if not isinstance(material, (Mapping, list)):
            return _refuse("malformed_request")
        cloned = _clone_bounded_json(material)
        if not cloned.ok:
            return _refuse("malformed_request")

        def replace(node: object, path: tuple[str | int, ...]) -> object:
            comp = path[0]
            if isinstance(node, Mapping) and isinstance(comp, str) and comp in node:
                copied = dict(node)
                copied[comp] = value if len(path) == 1 else replace(node[comp], path[1:])
                return copied
            if isinstance(node, list) and isinstance(comp, int) and 0 <= comp < len(node):
                copied_arr = list(node)
                copied_arr[comp] = value if len(path) == 1 else replace(node[comp], path[1:])
                return copied_arr
            raise ValueError("missing locus in JSON request")

        try:
            return _ok(replace(cloned.value, locus.path))
        except (ValueError, KeyError, IndexError, TypeError):
            return _refuse("missing_locus")

    return _refuse("unsupported_locus")
