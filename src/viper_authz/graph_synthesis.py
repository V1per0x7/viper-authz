"""Automated OpenAPI 3.x & dynamic HAR causal OperationGraph synthesis.

Synthesizes value-free ``OperationRecordV1`` graphs and causal producer->consumer
``AuthorizationHypothesisV1`` pairs without hand-coded scenario plumbing:
1. ``operation_graph_from_openapi`` parses OpenAPI 3.x JSON or YAML specs (zero runtime deps)
   and infers static producer->consumer REST resource edges.
2. ``synthesize_causal_graph_from_har`` tracks handle provenance across chronological HAR
   responses -> subsequent requests, emitting value-free binding slots and hypotheses.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .contracts import (
    AuthorizationHypothesisV1,
    InsertionLocusV1,
    OperationRecordV1,
)
from .operation_graph import (
    build_object_read_vertical,
    build_operation_record,
)

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_PATH_PARAM_RE = re.compile(r"^\{([^{}]+)\}$")
_STATIC_BOILERPLATE_VALS = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "success",
        "fail",
        "error",
        "ok",
        "active",
        "pending",
    }
)


@dataclass(frozen=True)
class SynthesizedGraph:
    """Result of automated OpenAPI or HAR causal graph synthesis (100% value-free)."""

    operations: tuple[OperationRecordV1, ...]
    hypotheses: tuple[AuthorizationHypothesisV1, ...]


def _parse_simple_openapi_yaml(text: str) -> dict[str, Any]:
    """Minimal zero-dependency OpenAPI 3.x YAML extractor for servers, paths, and methods."""
    try:
        import yaml  # type: ignore[import-untyped]

        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            return loaded
    except ImportError:
        pass

    servers: list[dict[str, str]] = []
    paths: dict[str, dict[str, Any]] = {}
    in_servers = False
    in_paths = False
    current_path = ""
    current_method = ""
    current_path_indent = -1
    current_method_indent = -1

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            in_servers = stripped.startswith("servers:")
            in_paths = stripped.startswith("paths:")
            current_path = ""
            current_method = ""
            continue

        if in_servers and stripped.startswith("- url:"):
            url_val = stripped.split("url:", 1)[1].strip().strip("'\"")
            if url_val:
                servers.append({"url": url_val})
            continue

        if not in_paths:
            continue

        if stripped.startswith("/") and stripped.endswith(":"):
            current_path = stripped[:-1].strip("'\"")
            current_path_indent = indent
            paths.setdefault(current_path, {})
            current_method = ""
            current_method_indent = -1
            continue

        if current_path and indent > current_path_indent:
            key = stripped.split(":", 1)[0].strip().lower()
            if key in _HTTP_METHODS and (
                current_method_indent == -1 or indent == current_method_indent
            ):
                current_method = key
                current_method_indent = indent
                paths[current_path][current_method] = {"parameters": [], "security": []}
                continue
            if current_method and indent > current_method_indent:
                if stripped.startswith("security:"):
                    paths[current_path][current_method]["security"] = [{"bearerAuth": []}]
                elif stripped.startswith("- name:"):
                    pname = stripped.split("name:", 1)[1].strip().strip("'\"")
                    if pname:
                        paths[current_path][current_method]["parameters"].append(
                            {"name": pname, "in": "query"}
                        )
                elif (
                    stripped.startswith("in:") and paths[current_path][current_method]["parameters"]
                ):
                    loc = stripped.split("in:", 1)[1].strip().strip("'\"")
                    paths[current_path][current_method]["parameters"][-1]["in"] = loc

    return {"servers": servers, "paths": paths}


def _load_openapi_dict(spec: str | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(spec, Mapping):
        return dict(spec)
    text = str(spec).strip()
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("OpenAPI JSON root must be an object")
        return parsed
    return _parse_simple_openapi_yaml(text)


def _resource_prefix(endpoint_template: str) -> str:
    path = urlsplit(endpoint_template).path.rstrip("/")
    parts = [p for p in path.split("/") if p]
    prefix: list[str] = []
    for seg in parts:
        if seg == "{param}":
            break
        prefix.append(seg)
    return "/" + "/".join(prefix)


def operation_graph_from_openapi(
    spec: str | Mapping[str, Any],
    *,
    base_url: str = "",
) -> SynthesizedGraph:
    """Parse an OpenAPI 3.x JSON/YAML document into canonical operations + causal edges."""
    doc = _load_openapi_dict(spec)
    origin = base_url.strip().rstrip("/")
    if not origin:
        servers = doc.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], Mapping):
            origin = str(servers[0].get("url") or "").strip().rstrip("/")
    if not origin:
        origin = "http://localhost"

    raw_paths = doc.get("paths")
    if not isinstance(raw_paths, Mapping):
        raise ValueError("OpenAPI document missing 'paths' mapping")

    ops: list[OperationRecordV1] = []
    seq = 0
    for raw_path, methods_map in raw_paths.items():
        if not isinstance(raw_path, str) or not isinstance(methods_map, Mapping):
            continue
        clean_path = raw_path if raw_path.startswith("/") else f"/{raw_path}"
        segs = [s for s in clean_path.split("/") if s]
        path_param_idxs = [i for i, s in enumerate(segs) if _PATH_PARAM_RE.fullmatch(s)]

        for method_key, op_obj in methods_map.items():
            m_lower = str(method_key).lower()
            if m_lower not in _HTTP_METHODS or not isinstance(op_obj, Mapping):
                continue
            q_params: list[str] = []
            raw_params = op_obj.get("parameters")
            if isinstance(raw_params, list):
                for param in raw_params:
                    if isinstance(param, Mapping) and str(param.get("in") or "") == "query":
                        pname = str(param.get("name") or "").strip()
                        if pname:
                            q_params.append(pname)
            auth_req = bool(op_obj.get("security"))
            rec = build_operation_record(
                endpoint=f"{origin}{clean_path}",
                method=m_lower.upper(),
                query_params=q_params,
                path_param_indexes=path_param_idxs,
                auth_required=auth_req,
                source_stage="openapi_synthesis",
                observation="declared",
                sequence_index=seq,
            )
            ops.append(rec)
            seq += 1

    # Infer static producer (POST /prefix) -> consumer (GET/PUT/DELETE /prefix/{param}...) edges.
    by_op_id: dict[str, OperationRecordV1] = {op.operation_id: op for op in ops}
    hypotheses: list[AuthorizationHypothesisV1] = []
    producers = [op for op in ops if op.method == "POST" and "{param}" not in op.endpoint_template]
    consumers = [
        op
        for op in ops
        if op.method in {"GET", "PUT", "PATCH", "DELETE"} and "{param}" in op.endpoint_template
    ]
    for prod in producers:
        prod_prefix = _resource_prefix(prod.endpoint_template)
        # Match direct resource prefix (/books/v1 -> /books/v1/{param}) or registration stem
        # (/users/v1/register -> /users/v1/{param}...).
        prod_stem = (
            prod_prefix.rsplit("/", 1)[0]
            if prod_prefix.endswith(("/register", "/create", "/add"))
            else prod_prefix
        )
        for cons in consumers:
            cons_prefix = _resource_prefix(cons.endpoint_template)
            if cons_prefix not in {prod_prefix, prod_stem}:
                continue
            path_loci = [loc for loc in cons.loci if loc.location == "path"]
            if not path_loci:
                continue
            up_p, up_c, hyp = build_object_read_vertical(
                producer=by_op_id[prod.operation_id],
                consumer=by_op_id[cons.operation_id],
                producer_response_path=("id",),
                target_locus=path_loci[0],
                object_type=cons_prefix.strip("/").replace("/", "_") or "resource",
                value_kind=path_loci[0].value_kind,
            )
            by_op_id[prod.operation_id] = up_p
            by_op_id[cons.operation_id] = up_c
            hypotheses.append(hyp)

    return SynthesizedGraph(
        operations=tuple(by_op_id.values()),
        hypotheses=tuple(hypotheses),
    )


def _extract_json_handle_leaves(body: str) -> list[tuple[tuple[str | int, ...], str, str]]:
    """Extract informative scalar handles (path, raw_str, inferred_kind) from response JSON."""
    try:
        parsed = json.loads(body or "")
    except (TypeError, ValueError, json.JSONDecodeError):
        return []
    out: list[tuple[tuple[str | int, ...], str, str]] = []

    def walk(node: object, path: tuple[str | int, ...], depth: int) -> None:
        if depth > 8 or len(out) >= 64:
            return
        if isinstance(node, Mapping):
            for k, v in node.items():
                walk(v, (*path, str(k)), depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:20]):
                walk(item, (*path, idx), depth + 1)
        elif isinstance(node, str):
            val = node.strip()
            if len(val) >= 4 and val.lower() not in _STATIC_BOILERPLATE_VALS:
                kind = (
                    "uuid"
                    if re.fullmatch(
                        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        val,
                        re.I,
                    )
                    else "opaque_id"
                )
                out.append((path, val, kind))
        elif isinstance(node, int) and not isinstance(node, bool) and abs(node) >= 10:
            out.append((path, str(node), "integer"))

    walk(parsed, (), 0)
    return out


def synthesize_causal_graph_from_har(har_data: Mapping[str, Any]) -> SynthesizedGraph:
    """Build value-free OperationRecords and infer dynamic causal edges from HAR traces.

    Tracks handle provenance across chronological `(response_i -> request_j)` pairs without
    ever storing raw handle values in the resulting OperationRecords or hypotheses.
    """
    log = har_data.get("log")
    if not isinstance(log, Mapping):
        raise ValueError("HAR must contain a 'log' object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR log must contain 'entries' list")

    by_op_id: dict[str, OperationRecordV1] = {}
    # Map handle value -> (producer_op_id, response_json_path, value_kind)
    handle_origin: dict[str, tuple[str, tuple[str | int, ...], str]] = {}
    hypotheses_by_id: dict[str, AuthorizationHypothesisV1] = {}

    for idx, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            continue
        req = entry.get("request")
        if not isinstance(req, Mapping):
            continue
        url = str(req.get("url") or "")
        method = str(req.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")):
            continue

        parsed = urlsplit(url)
        segs = [s for s in parsed.path.split("/") if s]
        q_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        raw_post = req.get("postData")
        post_data: Mapping[str, Any] = raw_post if isinstance(raw_post, Mapping) else {}
        mime = str(post_data.get("mimeType") or "")
        body_text = post_data.get("text")
        is_json_body = isinstance(body_text, str) and (
            "json" in mime.lower() or body_text.strip().startswith(("{", "["))
        )

        # Find any previously minted handles consumed by this request!
        matched_bindings: list[tuple[str, tuple[str | int, ...], InsertionLocusV1]] = []
        matched_path_idxs: list[int] = []
        for s_idx, seg in enumerate(segs):
            if seg in handle_origin:
                p_op_id, p_path, kind = handle_origin[seg]
                matched_path_idxs.append(s_idx)
                matched_bindings.append(
                    (p_op_id, p_path, InsertionLocusV1("path", (s_idx,), value_kind=kind))
                )
        for q_name, q_val in q_pairs:
            if q_val in handle_origin:
                p_op_id, p_path, kind = handle_origin[q_val]
                matched_bindings.append(
                    (p_op_id, p_path, InsertionLocusV1("query", (q_name,), value_kind=kind))
                )
        if is_json_body and isinstance(body_text, str):
            for b_path, b_val, _ in _extract_json_handle_leaves(body_text):
                if b_val in handle_origin:
                    p_op_id, p_path, kind = handle_origin[b_val]
                    matched_bindings.append(
                        (p_op_id, p_path, InsertionLocusV1("json", b_path, value_kind=kind))
                    )

        rec = build_operation_record(
            endpoint=url,
            method=method,
            query_params=[name for name, _ in q_pairs],
            path_param_indexes=matched_path_idxs,
            body=body_text if is_json_body else None,
            content_type=mime,
            source_stage="har_causal_synthesis",
            observation="observed",
            sequence_index=idx,
        )
        by_op_id.setdefault(rec.operation_id, rec)

        for p_op_id, p_path, locus in matched_bindings:
            if p_op_id == rec.operation_id or p_op_id not in by_op_id:
                continue
            up_p, up_c, hyp = build_object_read_vertical(
                producer=by_op_id[p_op_id],
                consumer=by_op_id[rec.operation_id],
                producer_response_path=p_path,
                target_locus=locus,
                object_type="observed_handle",
                value_kind=locus.value_kind,
            )
            by_op_id[p_op_id] = up_p
            by_op_id[rec.operation_id] = up_c
            hypotheses_by_id.setdefault(hyp.hypothesis_id, hyp)

        # Register handles minted in this entry's response for downstream provenance linking.
        resp = entry.get("response")
        if isinstance(resp, Mapping):
            raw_content = resp.get("content")
            content = raw_content if isinstance(raw_content, Mapping) else {}
            resp_text = content.get("text")
            if isinstance(resp_text, str):
                for r_path, r_val, r_kind in _extract_json_handle_leaves(resp_text):
                    handle_origin.setdefault(r_val, (rec.operation_id, r_path, r_kind))

    return SynthesizedGraph(
        operations=tuple(by_op_id.values()),
        hypotheses=tuple(hypotheses_by_id.values()),
    )
