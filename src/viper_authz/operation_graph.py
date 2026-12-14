"""Value-free canonical Operation Graph for typed causal authorization analysis."""

from __future__ import annotations

import contextlib
import hashlib
import json
import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from urllib.parse import unquote, urlsplit, urlunsplit

from .contracts import (
    AuthorizationAxis,
    AuthorizationHypothesisV1,
    InsertionLocusV1,
    OperationEdgeV1,
    OperationRecordV1,
    PrivateBindingSlotV1,
)

OPERATION_SCHEMA_VERSION = 1
MAX_ENDPOINT_LENGTH = 2048
MAX_LOCI = 64
MAX_EDGES = 64
MAX_PRIVATE_SLOTS = 32
MAX_PATH_DEPTH = 16
MAX_PATH_COMPONENT_LENGTH = 80

LOCATIONS = frozenset({"path", "query", "form", "multipart", "json", "graphql_variable"})
LOCATION_ORDER = {
    "path": 0,
    "query": 1,
    "json": 2,
    "form": 3,
    "multipart": 4,
    "graphql_variable": 5,
}
VALUE_KINDS = frozenset(
    {
        "string",
        "opaque_id",
        "uuid",
        "integer",
        "number",
        "boolean",
        "enum",
        "object",
        "array",
        "unknown",
    }
)
EDGE_TYPES = frozenset({"precedes", "produces_object", "consumes_object", "requires_state"})
ROLES = frozenset({"attacker", "victim", "anonymous", "unspecified"})

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_MEDIA_TYPE = re.compile(r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$")
_UUID_SEG = re.compile(
    r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|"
    r"[0-9a-fA-F]{24,64})$"
)
_INT_SEG = re.compile(r"^[0-9]{1,20}$")
_TEMPLATE_SEG = re.compile(r"^\{[^{}]+\}$")
_HIGH_ENTROPY_SEG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$")
_SAFE_LABEL = re.compile(r"^[a-z][a-z0-9_.:-]{0,79}$")
_ID_PREFIXES = ("opv1_", "occv1_", "slotv1_", "hypv1_")


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def _digest(prefix: str, value: object) -> str:
    return f"{prefix}{hashlib.sha256(_canonical_json(value).encode('utf-8')).hexdigest()}"


def _canonical_path(value: object, *, field: str, allow_empty: bool) -> tuple[str | int, ...]:
    if not isinstance(value, (tuple, list)):
        raise ValueError(f"{field} must be a sequence")
    if not allow_empty and not value:
        raise ValueError(f"{field} must not be empty")
    if len(value) > MAX_PATH_DEPTH:
        raise ValueError(f"{field} exceeds maximum depth")
    out: list[str | int] = []
    for comp in value:
        if isinstance(comp, bool):
            raise ValueError(f"{field} cannot contain bool")
        if isinstance(comp, int):
            if comp < 0 or comp > 100_000:
                raise ValueError(f"{field} array index out of bounds")
            out.append(comp)
            continue
        if (
            isinstance(comp, str)
            and comp
            and len(comp) <= MAX_PATH_COMPONENT_LENGTH
            and not _CONTROL.search(comp)
        ):
            out.append(comp)
            continue
        raise ValueError(f"{field} contains unsafe component")
    return tuple(out)


def _is_dynamic_segment(segment: str) -> bool:
    decoded = unquote(segment)
    if (
        _TEMPLATE_SEG.fullmatch(decoded)
        or _UUID_SEG.fullmatch(decoded)
        or _INT_SEG.fullmatch(decoded)
    ):
        return True
    if _HIGH_ENTROPY_SEG.fullmatch(decoded):
        has_digit = any(c.isdigit() for c in decoded)
        has_mixed = decoded.lower() != decoded and decoded.upper() != decoded
        has_sep = "_" in decoded or "-" in decoded
        # Distinguish resource handles (e.g. usr_8f2a9c1b, order-7f3a) from static nouns
        return has_digit or has_mixed or (has_sep and len(decoded) >= 12)
    return False


def canonicalize_endpoint_template(endpoint: object) -> str:
    """Normalize a URL into a value-free canonical endpoint template (`{param}` slots)."""
    if not isinstance(endpoint, str) or not endpoint or len(endpoint) > MAX_ENDPOINT_LENGTH:
        raise ValueError("invalid endpoint template")
    if _CONTROL.search(endpoint) or "\\" in endpoint:
        raise ValueError("unsafe characters in endpoint")
    parsed = urlsplit(endpoint)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("endpoint must use http(s) without userinfo")
    port = parsed.port
    host = parsed.hostname.lower().rstrip(".")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    authority = (
        host
        if (
            port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        )
        else f"{host}:{port}"
    )

    raw_path = parsed.path or "/"
    while "//" in raw_path:
        raw_path = raw_path.replace("//", "/")
    norm_path = posixpath.normpath(raw_path)
    if raw_path.endswith("/") and norm_path != "/":
        norm_path += "/"
    if not norm_path.startswith("/"):
        norm_path = f"/{norm_path}"
    segments = ["{param}" if _is_dynamic_segment(seg) else seg for seg in norm_path.split("/")]
    return urlunsplit((scheme, authority, "/".join(segments), "", ""))


def validate_insertion_locus(locus: InsertionLocusV1) -> None:
    if locus.location not in LOCATIONS:
        raise ValueError(f"unsupported location: {locus.location!r}")
    path = _canonical_path(locus.path, field="locus.path", allow_empty=False)
    if locus.location == "path" and not all(isinstance(p, int) for p in path):
        raise ValueError("path locus must use integer indexes")
    if locus.location in {"query", "form", "multipart", "graphql_variable"} and not all(
        isinstance(p, str) for p in path
    ):
        raise ValueError(f"{locus.location} locus must use string names")
    if isinstance(locus.occurrence, bool) or locus.occurrence < 0 or locus.occurrence > 100_000:
        raise ValueError("invalid locus occurrence")
    if locus.value_kind not in VALUE_KINDS:
        raise ValueError(f"invalid value_kind: {locus.value_kind!r}")


def validate_operation_edge(edge: OperationEdgeV1) -> None:
    if edge.edge_type not in EDGE_TYPES:
        raise ValueError(f"invalid edge_type: {edge.edge_type!r}")
    if not edge.peer_operation_id.startswith("opv1_") or not edge.peer_occurrence_id.startswith(
        "occv1_"
    ):
        raise ValueError("edge peer identifiers must carry canonical prefixes")
    if not _SAFE_LABEL.fullmatch(edge.object_type):
        raise ValueError("invalid object_type")
    if not edge.binding_slot_id.startswith("slotv1_"):
        raise ValueError("invalid binding_slot_id")


def validate_private_binding_slot(slot: PrivateBindingSlotV1) -> None:
    if not slot.binding_slot_id.startswith("slotv1_"):
        raise ValueError("invalid binding_slot_id")
    if not slot.producer_operation_id.startswith(
        "opv1_"
    ) or not slot.producer_occurrence_id.startswith("occv1_"):
        raise ValueError("invalid producer identifiers")
    if slot.producer_response_location != "json":
        raise ValueError("only json response binding locations are supported")
    _canonical_path(slot.producer_response_path, field="producer_response_path", allow_empty=False)
    validate_insertion_locus(slot.target_locus)
    if slot.value_kind not in VALUE_KINDS:
        raise ValueError("invalid value_kind")


def validate_operation_record(record: OperationRecordV1) -> None:
    if record.schema_version != OPERATION_SCHEMA_VERSION:
        raise ValueError("unsupported schema_version")
    if not record.operation_id.startswith("opv1_") or not record.occurrence_id.startswith("occv1_"):
        raise ValueError("operation identifiers must carry canonical prefixes")
    if record.role not in ROLES:
        raise ValueError("invalid role")
    if record.endpoint_template != canonicalize_endpoint_template(record.endpoint_template):
        raise ValueError("endpoint_template is not canonical")
    if (
        len(record.loci) > MAX_LOCI
        or len(record.edges) > MAX_EDGES
        or len(record.private_slots) > MAX_PRIVATE_SLOTS
    ):
        raise ValueError("operation record exceeds schema bounds")


def _kind_for_value(value: object) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, Mapping):
        return "object"
    if isinstance(value, list):
        return "array"
    return "string"


def json_body_loci(body: object) -> tuple[InsertionLocusV1, ...]:
    """Extract value-free insertion loci from a JSON body."""
    if isinstance(body, str):
        if len(body.encode("utf-8", "ignore")) > 256_000:
            raise ValueError("JSON body exceeds bound")
        decoded = json.loads(body)
    elif isinstance(body, (Mapping, list)):
        decoded = body
    else:
        raise ValueError("JSON body must be mapping, list, or JSON string")

    loci: list[InsertionLocusV1] = []
    nodes = 0

    def walk(node: object, path: tuple[str | int, ...], depth: int) -> None:
        nonlocal nodes
        if depth > MAX_PATH_DEPTH or nodes > 512:
            raise ValueError("JSON structure exceeds bounds")
        nodes += 1
        if isinstance(node, Mapping):
            for key, child in sorted(node.items(), key=lambda kv: str(kv[0])):
                name = str(key)
                child_path = (*path, name)
                if isinstance(child, (Mapping, list)) and child:
                    walk(child, child_path, depth + 1)
                else:
                    loci.append(
                        InsertionLocusV1(
                            location="json",
                            path=child_path,
                            occurrence=0,
                            value_kind=_kind_for_value(child),
                            required=True,
                        )
                    )
                if len(loci) >= MAX_LOCI:
                    return
        elif isinstance(node, list):
            for idx, child in enumerate(node[:50]):
                child_path = (*path, idx)
                if isinstance(child, (Mapping, list)) and child:
                    walk(child, child_path, depth + 1)
                else:
                    loci.append(
                        InsertionLocusV1(
                            location="json",
                            path=child_path,
                            occurrence=0,
                            value_kind=_kind_for_value(child),
                            required=True,
                        )
                    )
                if len(loci) >= MAX_LOCI:
                    return

    walk(decoded, (), 0)
    return tuple(loci)


def operation_id_for_shape(
    *,
    method: str,
    endpoint_template: str,
    request_media_type: str,
    loci: Sequence[InsertionLocusV1],
) -> str:
    shape = {
        "schema_version": OPERATION_SCHEMA_VERSION,
        "method": method,
        "endpoint_template": endpoint_template,
        "request_media_type": request_media_type,
        "loci": [
            {"location": loc.location, "path": list(loc.path), "value_kind": loc.value_kind}
            for loc in loci
        ],
    }
    return _digest("opv1_", shape)


def build_operation_record(
    *,
    endpoint: str,
    method: str = "GET",
    query_params: Iterable[str] = (),
    path_param_indexes: Iterable[int] = (),
    body: object | None = None,
    content_type: str = "",
    role: str = "unspecified",
    auth_required: bool = False,
    source_stage: str = "har_trace",
    observation: str = "observed",
    sequence_index: int = 0,
) -> OperationRecordV1:
    """Build a canonical value-free OperationRecordV1 from request shape."""
    canonical_ep = canonicalize_endpoint_template(endpoint)
    norm_method = method.strip().upper()
    media = (
        (content_type or ("application/json" if body is not None else "application/octet-stream"))
        .split(";", 1)[0]
        .strip()
        .lower()
    )
    if not _MEDIA_TYPE.fullmatch(media):
        media = "application/octet-stream"

    loci: list[InsertionLocusV1] = []
    for idx in sorted(set(path_param_indexes)):
        loci.append(InsertionLocusV1(location="path", path=(idx,), value_kind="opaque_id"))
    for name in sorted(set(query_params)):
        if name:
            loci.append(InsertionLocusV1(location="query", path=(name,), value_kind="string"))
    if body is not None:
        with contextlib.suppress(ValueError, json.JSONDecodeError):
            loci.extend(json_body_loci(body))

    seen_loci: dict[tuple[str, tuple[str | int, ...], int], InsertionLocusV1] = {}
    for loc in loci[:MAX_LOCI]:
        seen_loci[(loc.location, loc.path, loc.occurrence)] = loc
    ordered_loci = tuple(
        sorted(seen_loci.values(), key=lambda x: (LOCATION_ORDER[x.location], str(x.path)))
    )

    op_id = operation_id_for_shape(
        method=norm_method,
        endpoint_template=canonical_ep,
        request_media_type=media,
        loci=ordered_loci,
    )
    occ_id = f"occv1_{sequence_index}_0_{op_id.removeprefix('opv1_')[:16]}"
    return OperationRecordV1(
        schema_version=OPERATION_SCHEMA_VERSION,
        operation_id=op_id,
        occurrence_id=occ_id,
        endpoint_template=canonical_ep,
        method=norm_method,
        request_media_type=media,
        loci=ordered_loci,
        role=role,
        auth_required=auth_required,
        source_stage=source_stage,
        observation=observation,
    )


def build_private_binding_slot(
    *,
    producer: OperationRecordV1,
    producer_response_path: tuple[str | int, ...],
    target_locus: InsertionLocusV1,
    value_kind: str = "opaque_id",
) -> PrivateBindingSlotV1:
    shape = {
        "producer_operation_id": producer.operation_id,
        "producer_response_path": list(producer_response_path),
        "target_locus": {"location": target_locus.location, "path": list(target_locus.path)},
        "value_kind": value_kind,
    }
    slot_id = _digest("slotv1_", shape)
    return PrivateBindingSlotV1(
        binding_slot_id=slot_id,
        producer_operation_id=producer.operation_id,
        producer_occurrence_id=producer.occurrence_id,
        producer_response_location="json",
        producer_response_path=producer_response_path,
        target_locus=target_locus,
        value_kind=value_kind,
    )


def build_object_read_vertical(
    *,
    producer: OperationRecordV1,
    consumer: OperationRecordV1,
    producer_response_path: tuple[str | int, ...],
    target_locus: InsertionLocusV1,
    object_type: str = "resource",
    value_kind: str = "opaque_id",
) -> tuple[OperationRecordV1, OperationRecordV1, AuthorizationHypothesisV1]:
    """Bind a producer->consumer causal pair into canonical graph records + hypothesis."""
    slot = build_private_binding_slot(
        producer=producer,
        producer_response_path=producer_response_path,
        target_locus=target_locus,
        value_kind=value_kind,
    )
    consumes_edge = OperationEdgeV1(
        edge_type="consumes_object",
        peer_operation_id=producer.operation_id,
        peer_occurrence_id=producer.occurrence_id,
        object_type=object_type,
        binding_slot_id=slot.binding_slot_id,
    )
    produces_edge = OperationEdgeV1(
        edge_type="produces_object",
        peer_operation_id=consumer.operation_id,
        peer_occurrence_id=consumer.occurrence_id,
        object_type=object_type,
        binding_slot_id=slot.binding_slot_id,
    )
    updated_producer = OperationRecordV1(
        schema_version=producer.schema_version,
        operation_id=producer.operation_id,
        occurrence_id=producer.occurrence_id,
        endpoint_template=producer.endpoint_template,
        method=producer.method,
        request_media_type=producer.request_media_type,
        loci=producer.loci,
        role=producer.role,
        auth_required=producer.auth_required,
        source_stage=producer.source_stage,
        observation=producer.observation,
        edges=tuple([*producer.edges, produces_edge])[:MAX_EDGES],
        private_slots=producer.private_slots,
    )
    updated_consumer = OperationRecordV1(
        schema_version=consumer.schema_version,
        operation_id=consumer.operation_id,
        occurrence_id=consumer.occurrence_id,
        endpoint_template=consumer.endpoint_template,
        method=consumer.method,
        request_media_type=consumer.request_media_type,
        loci=consumer.loci,
        role=consumer.role,
        auth_required=consumer.auth_required,
        source_stage=consumer.source_stage,
        observation=consumer.observation,
        edges=tuple([*consumer.edges, consumes_edge])[:MAX_EDGES],
        private_slots=tuple([*consumer.private_slots, slot])[:MAX_PRIVATE_SLOTS],
    )
    hyp_id = _digest(
        "hypv1_",
        {
            "producer": producer.operation_id,
            "consumer": consumer.operation_id,
            "slot": slot.binding_slot_id,
            "axis": "horizontal",
        },
    )
    hypothesis = AuthorizationHypothesisV1(
        schema_version=OPERATION_SCHEMA_VERSION,
        hypothesis_id=hyp_id,
        axis=AuthorizationAxis.HORIZONTAL,
        producer_operation_id=producer.operation_id,
        consumer_operation_id=consumer.operation_id,
        object_slot_id=slot.binding_slot_id,
    )
    return updated_producer, updated_consumer, hypothesis
