"""Focused behavioral tests for every branch of CSNIOracle and fail-closed replay."""

from __future__ import annotations

import json

import pytest

from viper_authz.contracts import (
    ActorRole,
    AuthorizationAxis,
    ExactReplayRequest,
    ObservedResponse,
    ProofTier,
    ScopePolicy,
    SubjectContext,
    Verdict,
)
from viper_authz.oracle import CSNIOracle
from viper_authz.replay import ExactReplayExecutor, ExactReplayUnavailable

VICTIM = SubjectContext(
    role=ActorRole.VICTIM,
    subject_digest="subj_victim",
    principal_ids=("uid_victim",),
)
ATTACKER = SubjectContext(
    role=ActorRole.ATTACKER,
    subject_digest="subj_attacker",
    principal_ids=("uid_attacker",),
)
ANON = SubjectContext(role=ActorRole.ANONYMOUS, subject_digest="subj_anon")


def test_csni_confirms_child_array_wrapped_and_custom_pii_bola() -> None:
    oracle = CSNIOracle()
    ev = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(
            ActorRole.VICTIM,
            200,
            body=json.dumps(
                {
                    "invoice": "inv_0091",
                    "diagnosis": "Private clinic note alpha",
                    "iban_last4": "4821",
                    "line_items": [{"sku": "A1", "qty": 2}, {"sku": "B2", "qty": 1}],
                }
            ),
        ),
        attacker_resp=ObservedResponse(
            ActorRole.ATTACKER,
            200,
            body=json.dumps(
                {
                    "summary": "inv_0091",
                    "note": "Private clinic note alpha",
                    "masked_bank": "4821",
                }
            ),
        ),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"error":"unauth"}'),
    )
    assert ev.verdict == Verdict.CONFIRMED_BOLA
    assert ev.matched_count == 3
    assert ev.leakage_ratio == 1.0
    assert all(d.startswith("hmac-sha256:") for d in ev.matched_witness_digests)
    assert "4821" not in " ".join(ev.matched_witness_digests)


def test_csni_defeats_self_scoped_boilerplate_cache_collab_and_public_decoys() -> None:
    oracle = CSNIOracle()

    # 1. Self-scoped decoy (endpoint ignores ID and returns caller's own record)
    ev_self = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(
            ActorRole.VICTIM, 200, body='{"user":"victim","secret":"v_only_991"}'
        ),
        attacker_resp=ObservedResponse(
            ActorRole.ATTACKER, 200, body='{"user":"attacker","secret":"a_only_772"}'
        ),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"err":"unauth"}'),
        peer_self_resp=ObservedResponse(
            ActorRole.PEER_SELF, 200, body='{"user":"attacker","secret":"a_only_772"}'
        ),
    )
    assert ev_self.verdict == Verdict.NON_VULNERABLE_SELF_SCOPED

    # 2. Float normalization equivalence in public-by-design check (29 vs 29.0)
    ev_pub = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body='{"slug":"guide","price":29.0}'),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, 200, body='{"slug":"guide","price":29}'),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 200, body='{"slug":"guide","price":29}'),
    )
    assert ev_pub.verdict == Verdict.PUBLIC_BY_DESIGN

    # 3. Shared cache headers must fail closed to UNRESOLVED_SHARED_CACHE
    ev_cache = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(
            ActorRole.VICTIM,
            200,
            headers={"CF-Cache-Status": "HIT"},
            body='{"account_id":"acct_1122","note":"private"}',
        ),
        attacker_resp=ObservedResponse(
            ActorRole.ATTACKER, 200, body='{"account_id":"acct_1122","note":"private"}'
        ),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"err":"unauth"}'),
    )
    assert ev_cache.verdict == Verdict.UNRESOLVED_SHARED_CACHE

    # 4. Collaborative ACL inclusion must not claim BOLA
    ev_collab = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(
            ActorRole.VICTIM,
            200,
            body='{"doc_id":"doc_8811","owner":"uid_victim","shared_with":["uid_attacker"]}',
        ),
        attacker_resp=ObservedResponse(
            ActorRole.ATTACKER,
            200,
            body='{"doc_id":"doc_8811","owner":"uid_victim","shared_with":["uid_attacker"]}',
        ),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"err":"unauth"}'),
    )
    assert ev_collab.verdict == Verdict.SHARED_COLLABORATIVE

    # 5. Auth redirect denial -> NON_VULNERABLE_ENFORCED
    ev_redir = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body='{"secret":"victim_data_91"}'),
        attacker_resp=ObservedResponse(
            ActorRole.ATTACKER, 302, redirect_location="https://app.test/login?next=/obj"
        ),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 302, redirect_location="/login"),
    )
    assert ev_redir.verdict == Verdict.NON_VULNERABLE_ENFORCED

    # 6. Same subject digest blocked fail-closed
    ev_same = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=VICTIM,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body='{"secret":"victim_data_91"}'),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, 200, body='{"secret":"victim_data_91"}'),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401),
    )
    assert ev_same.verdict == Verdict.BLOCKED_MISSING_FACT


def test_exact_replay_refuses_inexact_non_get_and_out_of_scope_without_io() -> None:
    executor = ExactReplayExecutor(
        scope=ScopePolicy(allow_loopback=True, allow_state_changing_methods=True)
    )

    with pytest.raises(ExactReplayUnavailable, match="non_get_without_exact_request"):
        executor.send(
            ExactReplayRequest("POST", "http://127.0.0.1:9999/api/orders", exact_non_get=False),
            subject=VICTIM,
        )

    with pytest.raises(ExactReplayUnavailable, match="scope_rejected"):
        executor.send(
            ExactReplayRequest("GET", "https://not-authorized.invalid/api/orders/1"),
            subject=VICTIM,
        )

    assert executor.runtime.requests_attempted == 0


def test_graphql_200_denials_and_victim_baseline_fail_closed() -> None:
    oracle = CSNIOracle()

    # Attacker receives HTTP 200 GraphQL auth denial while victim succeeds -> enforced
    ev_gql = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(
            ActorRole.VICTIM,
            200,
            body='{"data":{"order":{"code":"ORD-9921","secret":"v_only_key"}}}',
        ),
        attacker_resp=ObservedResponse(
            ActorRole.ATTACKER,
            200,
            body='{"data":{"order":null},"errors":[{"message":"Forbidden: unauthorized"}]}',
        ),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"error":"unauth"}'),
    )
    assert ev_gql.verdict == Verdict.NON_VULNERABLE_ENFORCED

    # If the victim baseline itself receives a GraphQL 200 denial (e.g. feature disabled),
    # differential checking must fail closed rather than calling attacker "enforced".
    disabled_body = (
        '{"errors":[{"message":"400 Bad Request: GraphiQL is disabled"}],"data":{"pastes":null}}'
    )
    ev_both_denied = oracle.evaluate(
        axis=AuthorizationAxis.VERTICAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body=disabled_body),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, 200, body=disabled_body),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 200, body=disabled_body),
    )
    assert ev_both_denied.verdict == Verdict.BLOCKED_MISSING_FACT


def test_collections_skeleton_matching_and_write_rollback() -> None:
    oracle = CSNIOracle()

    # Subject-homogeneous per-victim collection WITH R_{A->A} -> CONFIRMED_BOLA (TIER_4)
    victim_notes = json.dumps(
        {"items": [{"note": "victim_tax_id_9941"}, {"note": "victim_iban_7721"}]}
    )
    attacker_notes = json.dumps(
        {"items": [{"note": "attacker_tax_id_1120"}, {"note": "attacker_iban_3340"}]}
    )
    ev_per_user_list = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body=victim_notes),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, 200, body=victim_notes),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"error":"unauth"}'),
        peer_self_resp=ObservedResponse(ActorRole.PEER_SELF, 200, body=attacker_notes),
    )
    assert ev_per_user_list.verdict == Verdict.CONFIRMED_BOLA
    assert ev_per_user_list.proof_tier == ProofTier.TIER_4_CAUSAL_4VIEW

    # Without R_{A->A}, collection must fail closed
    ev_per_user_no_peer = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body=victim_notes),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, 200, body=victim_notes),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"error":"unauth"}'),
    )
    assert ev_per_user_no_peer.verdict == Verdict.BLOCKED_MISSING_FACT

    # 3. Shared global list WITH R_{A->A} equal to R_V -> witnesses cancel -> BLOCKED_MISSING_FACT
    shared_list = json.dumps({"items": [{"code": "GLOBAL-101"}, {"code": "GLOBAL-202"}]})
    ev_global_list = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body=shared_list),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, 200, body=shared_list),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"error":"unauth"}'),
        peer_self_resp=ObservedResponse(ActorRole.PEER_SELF, 200, body=shared_list),
    )
    assert ev_global_list.verdict == Verdict.BLOCKED_MISSING_FACT

    # 4. Public multi-subject collection -> PUBLIC_BY_DESIGN
    public_users = json.dumps(
        {
            "users": [
                {"username": "alice", "email": "a@ex.com"},
                {"username": "bob", "email": "b@ex.com"},
            ]
        }
    )
    ev_pub_list = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body=public_users),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, 200, body=public_users),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 200, body=public_users),
    )
    assert ev_pub_list.verdict == Verdict.PUBLIC_BY_DESIGN

    # 5. Reformatted phone skeleton match (+1-555-849-2011 <-> 15558492011)
    ev_phone = oracle.evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_resp=ObservedResponse(ActorRole.VICTIM, 200, body='{"phone":"+1-555-849-2011"}'),
        attacker_resp=ObservedResponse(ActorRole.ATTACKER, 200, body='{"contact":"15558492011"}'),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"error":"unauth"}'),
    )
    assert ev_phone.verdict == Verdict.CONFIRMED_BOLA

    # 6. Causal write-mutation oracle: confirmed write, self-scoped 204, no-op 200, pre-existing
    pre_v = ObservedResponse(ActorRole.VICTIM, 200, body='{"bio":"original_victim"}')
    post_v_mut = ObservedResponse(ActorRole.VICTIM, 200, body='{"bio":"canary_val_99"}')
    pre_p = ObservedResponse(ActorRole.PEER_SELF, 200, body='{"bio":"original_peer"}')
    post_p_mut = ObservedResponse(ActorRole.PEER_SELF, 200, body='{"bio":"canary_val_99"}')
    write_204 = ObservedResponse(ActorRole.ATTACKER, 204, body="")

    ev_w_bola = oracle.evaluate_write(
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_pre=pre_v,
        attacker_write=write_204,
        victim_post=post_v_mut,
        canary_value="canary_val_99",
        cleanup_verified=True,
    )
    assert ev_w_bola.verdict == Verdict.CONFIRMED_BOLA_WRITE
    assert ev_w_bola.proof_tier == ProofTier.TIER_5_CAUSAL_WRITE_RESTORE
    assert ev_w_bola.cleanup_verified is True

    ev_w_self = oracle.evaluate_write(
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_pre=pre_v,
        attacker_write=write_204,
        victim_post=pre_v,
        peer_pre=pre_p,
        peer_post=post_p_mut,
        canary_value="canary_val_99",
        cleanup_verified=True,
    )
    assert ev_w_self.verdict == Verdict.NON_VULNERABLE_SELF_SCOPED

    ev_w_noop = oracle.evaluate_write(
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_pre=pre_v,
        attacker_write=ObservedResponse(ActorRole.ATTACKER, 200, body='{"ok":true}'),
        victim_post=pre_v,
        peer_pre=pre_p,
        peer_post=pre_p,
        canary_value="canary_val_99",
    )
    assert ev_w_noop.verdict == Verdict.NON_VULNERABLE_ENFORCED

    ev_w_preexist = oracle.evaluate_write(
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_pre=post_v_mut,
        attacker_write=write_204,
        victim_post=post_v_mut,
        canary_value="canary_val_99",
    )
    assert ev_w_preexist.verdict == Verdict.BLOCKED_MISSING_FACT

    # Write-only predicate override (e.g. credential mutation verified via auth probe)
    ev_w_override = oracle.evaluate_write(
        victim_ctx=VICTIM,
        attacker_ctx=ATTACKER,
        victim_pre=pre_v,
        attacker_write=write_204,
        victim_post=pre_v,
        canary_value="CanaryCred77",
        victim_mutated_override=False,
        peer_mutated_override=True,
        cleanup_verified=True,
    )
    assert ev_w_override.verdict == Verdict.NON_VULNERABLE_SELF_SCOPED
