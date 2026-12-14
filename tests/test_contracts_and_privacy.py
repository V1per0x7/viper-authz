"""Unit tests for contracts, verdict lattice, scope bounds, work runtime, and privacy."""

from __future__ import annotations

import json

import pytest

from viper_authz.contracts import (
    ActorRole,
    ExactReplayRequest,
    ScopePolicy,
    SubjectContext,
    TargetTransportCircuit,
    TargetWorkPolicy,
    TargetWorkRuntime,
    Verdict,
)
from viper_authz.privacy import (
    bearer_auth_value,
    cookie_header_value,
    hmac_digest,
    redact_public_payload,
    redact_public_text,
    redact_public_url,
)


def test_verdict_lattice_is_exact_partition() -> None:
    for verdict in Verdict:
        buckets = (
            verdict.is_confirmed_vulnerability,
            verdict.is_safe_negated,
            verdict.is_abstention,
        )
        assert sum(1 for b in buckets if b) == 1, f"{verdict} failed lattice partition"


def test_scope_policy_fail_closed_defaults() -> None:
    scope = ScopePolicy()
    ok, _ = scope.authorize_url("http://127.0.0.1:8080/api/orders/1", method="GET")
    assert ok is True

    ok, reason = scope.authorize_url("http://localhost:3000/api/users/1", method="POST")
    assert ok is False
    assert reason == "non_get_requires_explicit_opt_in"

    ok, reason = scope.authorize_url("https://api.external-example.org/v1/users", method="GET")
    assert ok is False
    assert "host_not_in_scope" in reason

    ok, _ = scope.authorize_url("http://user:pass@127.0.0.1:8080/api", method="GET")
    assert ok is False

    scoped = ScopePolicy(allowed_hosts=("staging.internal",), allow_state_changing_methods=True)
    assert scoped.authorize_url("https://staging.internal/api/items", method="POST") == (
        True,
        "explicit_allowlist",
    )


def test_target_work_runtime_and_circuit_breaker() -> None:
    zero = TargetWorkRuntime(TargetWorkPolicy(owner="t", request_cap=0))
    assert zero.reserve() is False
    assert zero.stop_reason == "request_cap_reached"

    now = [100.0]
    rt = TargetWorkRuntime(
        TargetWorkPolicy(owner="t", request_cap=3, concurrency_cap=1, max_rps=100.0),
        clock=lambda: now[0],
        sleeper=lambda _: None,
    )
    assert rt.reserve() is True
    assert rt.reserve() is False
    assert rt.stop_reason == "concurrency_deferred"
    rt.release()
    assert rt.reserve() is True
    rt.release()
    assert rt.reserve() is True
    rt.release()
    assert rt.reserve() is False
    assert rt.stop_reason == "request_cap_reached"

    circuit = TargetTransportCircuit(failure_threshold=2)
    assert circuit.unavailable is False
    circuit.observe_transport_failure("transport_timeout")
    assert circuit.unavailable is False
    circuit.observe_transport_failure("transport_timeout")
    assert circuit.unavailable is True


def test_privacy_redaction_and_hmac_digests() -> None:
    secret_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.signaturepartvalue123"
    fake_openai = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz1234"
    raw = (
        f"Authorization: Bearer {secret_jwt}\n"
        "Cookie: sid=super_secret_cookie_9988\n"
        f'{{"api_key": "{fake_openai}"}}'
    )
    cleaned = redact_public_text(raw)
    assert secret_jwt not in cleaned
    assert "super_secret_cookie_9988" not in cleaned
    assert "sk-proj-" not in cleaned

    safe_url = redact_public_url(
        "https://api.example.test/oauth/callback/secret_token_99881122/info?token=abc&id=42"
    )
    assert "secret_token_99881122" not in safe_url
    assert "abc" not in safe_url
    assert "42" not in safe_url

    fake_gh = "ghp_" + "1234567890abcdefghijklmnop"
    nested = {
        "endpoint": "https://api.example.test/items?secret=topsecret",
        "token": fake_gh,
        "nested": {"password": "hunter2_value", "count": 3},
    }
    redacted_json = json.dumps(redact_public_payload(nested))
    assert "topsecret" not in redacted_json
    assert "ghp_1234" not in redacted_json
    assert "hunter2_value" not in redacted_json
    assert '"count": 3' in redacted_json

    d1 = hmac_digest("victim@private.test", "subj_victim")
    d2 = hmac_digest("victim@private.test", "subj_attacker")
    assert d1.startswith("hmac-sha256:")
    assert d1 != d2
    assert "victim@private.test" not in d1

    assert bearer_auth_value("abc123\r\nInjected: bad") == ""
    assert cookie_header_value({"sid": "ok123", "bad": "a;evil=1"}) == "sid=ok123"

    ctx = SubjectContext(role=ActorRole.VICTIM, subject_digest="subj_v", token="raw_tok_secret")
    assert "raw_tok_secret" not in repr(ctx)

    with pytest.raises(ValueError):
        ExactReplayRequest("GET", "https://user:pass@localhost/test")
