"""Tests for canonical value-free OperationGraph and bounded OperationBinding."""

from __future__ import annotations

import copy
import json

from viper_authz.contracts import InsertionLocusV1
from viper_authz.operation_binding import (
    discover_private_object_reference_path,
    extract_private_binding_value,
    inject_private_binding_value,
)
from viper_authz.operation_graph import (
    build_object_read_vertical,
    build_operation_record,
    build_private_binding_slot,
    canonicalize_endpoint_template,
    json_body_loci,
)


def test_endpoint_canonicalization_and_value_free_graph() -> None:
    ep1 = canonicalize_endpoint_template(
        "https://api.example.test:443/v1//users/550e8400-e29b-41d4-a716-446655440000/orders/1942/?secret=xyz"
    )
    assert ep1 == "https://api.example.test/v1/users/{param}/orders/{param}/"
    assert "secret" not in ep1 and "xyz" not in ep1

    producer = build_operation_record(
        endpoint="https://api.example.test/v1/orders",
        method="POST",
        body='{"item":"laptop","qty":1}',
    )
    consumer = build_operation_record(
        endpoint="https://api.example.test/v1/orders/550e8400-e29b-41d4-a716-446655440000",
        method="GET",
        path_param_indexes=(2,),
    )
    assert producer.operation_id.startswith("opv1_")
    assert consumer.operation_id.startswith("opv1_")
    assert "laptop" not in json.dumps([loc.path for loc in producer.loci])

    up_prod, up_cons, hyp = build_object_read_vertical(
        producer=producer,
        consumer=consumer,
        producer_response_path=("data", "order_id"),
        target_locus=InsertionLocusV1("path", (2,), value_kind="uuid"),
        object_type="order",
        value_kind="uuid",
    )
    assert hyp.hypothesis_id.startswith("hypv1_")
    assert len(up_prod.edges) == 1 and up_prod.edges[0].edge_type == "produces_object"
    assert len(up_cons.edges) == 1 and up_cons.edges[0].edge_type == "consumes_object"
    assert len(up_cons.private_slots) == 1


def test_discovery_extraction_and_non_mutating_injection() -> None:
    prod_body = json.dumps({"meta": {"ts": 123}, "data": {"record_key": "rec_991822ab"}})
    res = discover_private_object_reference_path(prod_body, value_kind="opaque_id")
    assert res.ok is True
    assert res.value == ("data", "record_key")
    assert "rec_991822ab" not in repr(res)

    ambiguous = json.dumps({"order_id": "ord_11112222", "user_id": "usr_33334444"})
    amb = discover_private_object_reference_path(ambiguous, value_kind="opaque_id")
    assert amb.ok is False and amb.reason_code == "ambiguous_extraction"

    prod = build_operation_record(endpoint="http://127.0.0.1/api/orders", method="POST")
    locus_json = InsertionLocusV1("json", ("payload", "id"), value_kind="opaque_id")
    slot = build_private_binding_slot(
        producer=prod,
        producer_response_path=("data", "record_key"),
        target_locus=locus_json,
        value_kind="opaque_id",
    )
    ext = extract_private_binding_value(slot, prod_body)
    assert ext.ok is True and ext.value == "rec_991822ab"

    original = {"payload": {"id": "placeholder", "mode": "full"}}
    snapshot = copy.deepcopy(original)
    inj = inject_private_binding_value(locus_json, original, ext.value)
    assert inj.ok is True
    assert inj.value == {"payload": {"id": "rec_991822ab", "mode": "full"}}
    assert original == snapshot

    q_locus = InsertionLocusV1("query", ("ref",), value_kind="opaque_id")
    q_inj = inject_private_binding_value(q_locus, [("ref", "old"), ("fmt", "json")], "sec_123")
    assert q_inj.ok is True and q_inj.value == (("ref", "sec_123"), ("fmt", "json"))

    loci = json_body_loci({"nested": {"count": 2, "items": ["x"]}})
    assert any(loc.path == ("nested", "count") and loc.value_kind == "integer" for loc in loci)
