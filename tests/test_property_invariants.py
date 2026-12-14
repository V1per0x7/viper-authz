"""Hypothesis property-based invariants for canonicalization, privacy, and lattice soundness."""

from __future__ import annotations

import copy
import json
import uuid

from hypothesis import given, settings
from hypothesis import strategies as st

from viper_authz.contracts import (
    ActorRole,
    AuthorizationAxis,
    InsertionLocusV1,
    ObservedResponse,
    SubjectContext,
)
from viper_authz.operation_binding import inject_private_binding_value
from viper_authz.operation_graph import canonicalize_endpoint_template
from viper_authz.oracle import CSNIOracle
from viper_authz.privacy import redact_public_payload

_VICTIM = SubjectContext(ActorRole.VICTIM, "subj_prop_v")
_ATTACKER = SubjectContext(ActorRole.ATTACKER, "subj_prop_a")


@settings(max_examples=200)
@given(
    static_seg=st.sampled_from(["users", "orders", "billing", "v1", "records"]),
    num_id=st.integers(min_value=1, max_value=9_999_999),
    raw_uuid=st.uuids(),
    secret_q=st.text(
        alphabet=st.characters(min_codepoint=97, max_codepoint=122), min_size=4, max_size=24
    ),
)
def test_property_endpoint_canonicalization_idempotent_and_strips_values(
    static_seg: str,
    num_id: int,
    raw_uuid: uuid.UUID,
    secret_q: str,
) -> None:
    url = f"https://api.lab.test:443/{static_seg}/{raw_uuid}/items/{num_id}?token=tok_{secret_q}"
    first = canonicalize_endpoint_template(url)
    second = canonicalize_endpoint_template(first)
    assert first == second
    segs = [s for s in first.split("/") if s]
    assert str(raw_uuid) not in segs
    assert str(num_id) not in segs
    assert "?" not in first
    assert f"tok_{secret_q}" not in first


@settings(max_examples=200)
@given(
    status=st.sampled_from([0, 502, 503, 504]),
    cache_hdr=st.sampled_from(
        [
            {"Cache-Control": "public"},
            {"Cache-Control": "private, s-maxage=30"},
            {"Age": "12"},
            {"X-Cache": "HIT from edge"},
            {"CF-Cache-Status": "HIT"},
        ]
    ),
    secret_val=st.text(
        alphabet=st.characters(min_codepoint=97, max_codepoint=122), min_size=8, max_size=20
    ),
)
def test_property_transport_or_cache_never_yields_confirmed_verdict(
    status: int,
    cache_hdr: dict[str, str],
    secret_val: str,
) -> None:
    oracle = CSNIOracle()
    body = json.dumps({"account_id": secret_val, "note": f"private_{secret_val}"})

    ev_t = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=_VICTIM,
        attacker_ctx=_ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body=body),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, status, body=body),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401),
    )
    assert not ev_t.verdict.is_confirmed_vulnerability

    ev_c = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=_VICTIM,
        attacker_ctx=_ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, headers=cache_hdr, body=body),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, 200, body=body),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401),
    )
    assert not ev_c.verdict.is_confirmed_vulnerability


@settings(max_examples=150)
@given(
    secret_field=st.sampled_from(
        ["token", "api_key", "password", "authorization", "cookie", "secret"]
    ),
    secret_val=st.text(
        alphabet=st.characters(min_codepoint=97, max_codepoint=122), min_size=16, max_size=30
    ),
)
def test_property_public_payload_never_leaks_secret_values(
    secret_field: str,
    secret_val: str,
) -> None:
    raw = {
        "endpoint": f"https://api.test/orders?{secret_field}={secret_val}",
        "meta": {secret_field: secret_val},
        "note": f"Authorization: Bearer {secret_val}",
    }
    rendered = json.dumps(redact_public_payload(raw))
    assert secret_val not in rendered


@settings(max_examples=150)
@given(
    new_val=st.text(
        alphabet=st.characters(min_codepoint=97, max_codepoint=122), min_size=4, max_size=24
    ),
    extra_num=st.integers(min_value=-1000, max_value=1000),
)
def test_property_binding_injection_is_non_mutating(new_val: str, extra_num: int) -> None:
    original = {"meta": {"count": extra_num}, "target": {"id": "placeholder"}}
    snapshot = copy.deepcopy(original)
    locus = InsertionLocusV1("json", ("target", "id"), value_kind="opaque_id")
    res = inject_private_binding_value(locus, original, new_val)
    assert res.ok is True
    assert original == snapshot
    assert isinstance(res.value, dict) and res.value["target"]["id"] == new_val
