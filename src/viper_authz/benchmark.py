"""24-scenario local authorization ablation suite comparing four oracles."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .baselines import (
    BodySimilarityOracle,
    NaiveStatus200Oracle,
    ViperV1HeuristicOracle,
)
from .contracts import (
    ActorRole,
    AuthorizationAxis,
    ExactReplayRequest,
    InsertionLocusV1,
    ScopePolicy,
    SubjectContext,
    TargetWorkPolicy,
    Verdict,
)
from .lab_server import ADMIN_TOKEN, ATTACKER_TOKEN, VICTIM_TOKEN, start_lab_server
from .oracle import CSNIOracle, OracleEvaluation
from .replay import ExactReplayExecutor
from .verifier import AuthzVerifier, LiveScenarioSpec, LiveWriteScenarioSpec


@dataclass(frozen=True)
class BenchmarkScenarioMeta:
    case_id: str
    category: str
    expected_vulnerable: bool
    expected_verdict: Verdict


def run_ablation_benchmark() -> dict[str, Any]:
    """Run all 24 loopback scenarios against AuthzVerifier and compare four oracles."""
    with start_lab_server() as base:
        victim = SubjectContext(
            role=ActorRole.VICTIM,
            subject_digest="subj_victim",
            principal_ids=("principal_victim",),
            token=VICTIM_TOKEN,
        )
        attacker = SubjectContext(
            role=ActorRole.ATTACKER,
            subject_digest="subj_attacker",
            principal_ids=("principal_attacker",),
            token=ATTACKER_TOKEN,
        )
        admin = SubjectContext(
            role=ActorRole.VICTIM,
            subject_digest="subj_admin",
            principal_ids=("principal_admin",),
            token=ADMIN_TOKEN,
        )
        anon = SubjectContext(role=ActorRole.ANONYMOUS, subject_digest="subj_anon")

        scope = ScopePolicy(allow_loopback=True, allow_state_changing_methods=True)
        policy = TargetWorkPolicy(owner="csni_benchmark", request_cap=500, max_rps=500.0)
        executor = ExactReplayExecutor(scope=scope, policy=policy)
        verifier = AuthzVerifier()

        scenarios: list[tuple[BenchmarkScenarioMeta, LiveScenarioSpec]] = [
            (
                BenchmarkScenarioMeta(
                    "uuid-horizontal-bola", "true_positive", True, Verdict.CONFIRMED_BOLA
                ),
                LiveScenarioSpec(
                    case_id="uuid-horizontal-bola",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    producer_request=ExactReplayRequest("POST", f"{base}/api/orders"),
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/orders/placeholder"),
                    target_locus=InsertionLocusV1("path", (2,), value_kind="uuid"),
                    producer_response_path=("id",),
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "wrapped-line-items-bola", "true_positive", True, Verdict.CONFIRMED_BOLA
                ),
                LiveScenarioSpec(
                    case_id="wrapped-line-items-bola",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    producer_request=ExactReplayRequest("POST", f"{base}/api/invoices"),
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/invoices/placeholder"),
                    target_locus=InsertionLocusV1("path", (2,), value_kind="opaque_id"),
                    producer_response_path=("id",),
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "custom-pii-no-regex-bola", "true_positive", True, Verdict.CONFIRMED_BOLA
                ),
                LiveScenarioSpec(
                    case_id="custom-pii-no-regex-bola",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    producer_request=ExactReplayRequest("POST", f"{base}/api/medical"),
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/medical/placeholder"),
                    target_locus=InsertionLocusV1("path", (2,), value_kind="opaque_id"),
                    producer_response_path=("record_key",),
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "projected-endpoint-bola", "true_positive", True, Verdict.CONFIRMED_BOLA
                ),
                LiveScenarioSpec(
                    case_id="projected-endpoint-bola",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    producer_request=ExactReplayRequest("POST", f"{base}/api/shipments"),
                    consumer_request=ExactReplayRequest(
                        "GET", f"{base}/api/shipments/placeholder/label"
                    ),
                    target_locus=InsertionLocusV1("path", (2,), value_kind="opaque_id"),
                    producer_response_path=("id",),
                    victim_baseline_from_producer=True,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "post-json-body-bola", "true_positive", True, Verdict.CONFIRMED_BOLA
                ),
                LiveScenarioSpec(
                    case_id="post-json-body-bola",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    producer_request=ExactReplayRequest(
                        "POST",
                        f"{base}/api/reports/export",
                        body='{"report_id":"__create__"}',
                        content_type="application/json",
                    ),
                    consumer_request=ExactReplayRequest(
                        "POST",
                        f"{base}/api/reports/export",
                        body='{"report_id":"placeholder"}',
                        content_type="application/json",
                    ),
                    target_locus=InsertionLocusV1("json", ("report_id",), value_kind="opaque_id"),
                    producer_response_path=("report_id",),
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "opaque-query-ref-bola", "true_positive", True, Verdict.CONFIRMED_BOLA
                ),
                LiveScenarioSpec(
                    case_id="opaque-query-ref-bola",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    producer_request=ExactReplayRequest("POST", f"{base}/api/secrets"),
                    consumer_request=ExactReplayRequest(
                        "GET", f"{base}/api/secrets?ref=placeholder"
                    ),
                    target_locus=InsertionLocusV1("query", ("ref",), value_kind="opaque_id"),
                    producer_response_path=("ref",),
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "nested-tenant-secret-bola", "true_positive", True, Verdict.CONFIRMED_BOLA
                ),
                LiveScenarioSpec(
                    case_id="nested-tenant-secret-bola",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    producer_request=ExactReplayRequest("POST", f"{base}/api/tenants"),
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/tenants/placeholder"),
                    target_locus=InsertionLocusV1("path", (2,), value_kind="opaque_id"),
                    producer_response_path=("id",),
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "vertical-bfla-admin-metrics", "true_positive", True, Verdict.CONFIRMED_BFLA
                ),
                LiveScenarioSpec(
                    case_id="vertical-bfla-admin-metrics",
                    axis=AuthorizationAxis.VERTICAL,
                    victim_ctx=admin,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/admin/audit-export"),
                    collect_peer_self=False,
                ),
            ),
            # ── Decoy / Non-Vulnerable Scenarios ─────────────────────────
            (
                BenchmarkScenarioMeta(
                    "enforced-403-deny", "decoy_enforced", False, Verdict.NON_VULNERABLE_ENFORCED
                ),
                LiveScenarioSpec(
                    case_id="enforced-403-deny",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/enforced/obj-1"),
                    collect_peer_self=False,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "caller-self-scoped-200",
                    "decoy_self_scoped",
                    False,
                    Verdict.NON_VULNERABLE_SELF_SCOPED,
                ),
                LiveScenarioSpec(
                    case_id="caller-self-scoped-200",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/profile/lookup/991"),
                    peer_self_request=ExactReplayRequest("GET", f"{base}/api/profile/lookup/self"),
                    collect_peer_self=True,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "public-by-design-catalog", "decoy_public", False, Verdict.PUBLIC_BY_DESIGN
                ),
                LiveScenarioSpec(
                    case_id="public-by-design-catalog",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/catalog/public-widget"),
                    collect_peer_self=False,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "cdn-shared-cache-decoy", "decoy_cache", False, Verdict.UNRESOLVED_SHARED_CACHE
                ),
                LiveScenarioSpec(
                    case_id="cdn-shared-cache-decoy",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/cached-summary"),
                    collect_peer_self=False,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "collaborative-shared-doc", "decoy_collab", False, Verdict.SHARED_COLLABORATIVE
                ),
                LiveScenarioSpec(
                    case_id="collaborative-shared-doc",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    producer_request=ExactReplayRequest("POST", f"{base}/api/docs"),
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/docs/placeholder"),
                    target_locus=InsertionLocusV1("path", (2,), value_kind="opaque_id"),
                    producer_response_path=("id",),
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "collection-list-decoy", "decoy_collection", False, Verdict.BLOCKED_MISSING_FACT
                ),
                LiveScenarioSpec(
                    case_id="collection-list-decoy",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/directory/feed"),
                    collect_peer_self=False,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "boilerplate-envelope-200",
                    "decoy_envelope",
                    False,
                    Verdict.BLOCKED_MISSING_FACT,
                ),
                LiveScenarioSpec(
                    case_id="boilerplate-envelope-200",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/vault/status"),
                    collect_peer_self=False,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "spa-html-fallback-decoy", "decoy_spa", False, Verdict.BLOCKED_MISSING_FACT
                ),
                LiveScenarioSpec(
                    case_id="spa-html-fallback-decoy",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/spa-fallback"),
                    collect_peer_self=False,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "upstream-502-transport", "decoy_transport", False, Verdict.UNRESOLVED_TRANSPORT
                ),
                LiveScenarioSpec(
                    case_id="upstream-502-transport",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/upstream-502"),
                    collect_peer_self=False,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "graphql-200-auth-denied-decoy",
                    "decoy_graphql_200",
                    False,
                    Verdict.NON_VULNERABLE_ENFORCED,
                ),
                LiveScenarioSpec(
                    case_id="graphql-200-auth-denied-decoy",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest(
                        "POST",
                        f"{base}/api/graphql",
                        body='{"query":"{ victimOrder { orderCode secret } }"}',
                        content_type="application/json",
                    ),
                    collect_peer_self=False,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "per-victim-owned-list-bola",
                    "true_positive",
                    True,
                    Verdict.CONFIRMED_BOLA,
                ),
                LiveScenarioSpec(
                    case_id="per-victim-owned-list-bola",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/users/victim/notes"),
                    peer_self_request=ExactReplayRequest("GET", f"{base}/api/users/attacker/notes"),
                    collect_peer_self=True,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "shared-global-list-4view-decoy",
                    "decoy_global_list",
                    False,
                    Verdict.BLOCKED_MISSING_FACT,
                ),
                LiveScenarioSpec(
                    case_id="shared-global-list-4view-decoy",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    consumer_request=ExactReplayRequest("GET", f"{base}/api/announcements"),
                    peer_self_request=ExactReplayRequest("GET", f"{base}/api/announcements"),
                    collect_peer_self=True,
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "reformatted-phone-pii-bola",
                    "true_positive",
                    True,
                    Verdict.CONFIRMED_BOLA,
                ),
                LiveScenarioSpec(
                    case_id="reformatted-phone-pii-bola",
                    axis=AuthorizationAxis.HORIZONTAL,
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    anon_ctx=anon,
                    producer_request=ExactReplayRequest("POST", f"{base}/api/contacts"),
                    consumer_request=ExactReplayRequest(
                        "GET", f"{base}/api/contacts/placeholder/dialer"
                    ),
                    target_locus=InsertionLocusV1("path", (2,), value_kind="opaque_id"),
                    producer_response_path=("id",),
                    victim_baseline_from_producer=True,
                ),
            ),
        ]

        write_scenarios: list[tuple[BenchmarkScenarioMeta, LiveWriteScenarioSpec]] = [
            (
                BenchmarkScenarioMeta(
                    "bola-write-mutates-victim",
                    "true_positive_write",
                    True,
                    Verdict.CONFIRMED_BOLA_WRITE,
                ),
                LiveWriteScenarioSpec(
                    case_id="bola-write-mutates-victim",
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    victim_read_request=ExactReplayRequest("GET", f"{base}/api/accounts/victim"),
                    attacker_write_request=ExactReplayRequest(
                        "PUT",
                        f"{base}/api/accounts/victim/bio",
                        body='{"bio":"canary_write_9911"}',
                        content_type="application/json",
                    ),
                    victim_restore_request=ExactReplayRequest(
                        "PUT",
                        f"{base}/api/accounts/victim/bio",
                        body='{"bio":"victim_original_bio"}',
                        content_type="application/json",
                    ),
                    canary_value="canary_write_9911",
                    peer_read_request=ExactReplayRequest("GET", f"{base}/api/accounts/attacker"),
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "self-scoped-204-write-decoy",
                    "decoy_self_write",
                    False,
                    Verdict.NON_VULNERABLE_SELF_SCOPED,
                ),
                LiveWriteScenarioSpec(
                    case_id="self-scoped-204-write-decoy",
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    victim_read_request=ExactReplayRequest("GET", f"{base}/api/accounts/victim"),
                    attacker_write_request=ExactReplayRequest(
                        "PUT",
                        f"{base}/api/accounts/victim/email",
                        body='{"email":"canary_self@test.invalid"}',
                        content_type="application/json",
                    ),
                    victim_restore_request=ExactReplayRequest(
                        "PUT",
                        f"{base}/api/accounts/victim/email",
                        body='{"email":"victim@orig.test"}',
                        content_type="application/json",
                    ),
                    canary_value="canary_self@test.invalid",
                    peer_read_request=ExactReplayRequest("GET", f"{base}/api/accounts/attacker"),
                    peer_restore_request=ExactReplayRequest(
                        "PUT",
                        f"{base}/api/accounts/attacker/email",
                        body='{"email":"attacker@orig.test"}',
                        content_type="application/json",
                    ),
                ),
            ),
            (
                BenchmarkScenarioMeta(
                    "noop-200-write-decoy",
                    "decoy_noop_write",
                    False,
                    Verdict.NON_VULNERABLE_ENFORCED,
                ),
                LiveWriteScenarioSpec(
                    case_id="noop-200-write-decoy",
                    victim_ctx=victim,
                    attacker_ctx=attacker,
                    victim_read_request=ExactReplayRequest("GET", f"{base}/api/accounts/victim"),
                    attacker_write_request=ExactReplayRequest(
                        "PUT",
                        f"{base}/api/accounts/victim/noop",
                        body='{"bio":"canary_noop_7711"}',
                        content_type="application/json",
                    ),
                    victim_restore_request=ExactReplayRequest(
                        "PUT",
                        f"{base}/api/accounts/victim/bio",
                        body='{"bio":"victim_original_bio"}',
                        content_type="application/json",
                    ),
                    canary_value="canary_noop_7711",
                    peer_read_request=ExactReplayRequest("GET", f"{base}/api/accounts/attacker"),
                ),
            ),
        ]

        # Execute each live scenario once via AuthzVerifier and compare all 4 oracles.
        oracles: dict[str, Any] = {
            "Naive-200": NaiveStatus200Oracle(),
            "Similarity-70%": BodySimilarityOracle(0.70),
            "VIPER-v1-Heuristic": ViperV1HeuristicOracle(),
            "VIPER-AuthZ-CSNI": CSNIOracle(),
        }

        per_case: list[dict[str, Any]] = []
        raw_evals: dict[str, list[tuple[BenchmarkScenarioMeta, OracleEvaluation]]] = {
            name: [] for name in oracles
        }

        for meta, spec in scenarios:
            finding, _, v_obs, a_obs, anon_obs, peer_resp = verifier.verify_live_with_observations(
                spec, executor=executor
            )
            assert v_obs is not None and a_obs is not None and anon_obs is not None

            case_row: dict[str, Any] = {
                "case_id": meta.case_id,
                "expected_vulnerable": meta.expected_vulnerable,
                "expected_verdict": meta.expected_verdict.value,
                "live_verifier_verdict": finding.verdict.value,
                "live_verifier_match": finding.verdict == meta.expected_verdict,
                "oracles": {},
            }
            for o_name, oracle in oracles.items():
                ev = oracle.evaluate(
                    axis=spec.axis,
                    victim_ctx=spec.victim_ctx,
                    attacker_ctx=spec.attacker_ctx,
                    victim_resp=v_obs,
                    attacker_resp=a_obs,
                    anon_resp=anon_obs,
                    peer_self_resp=peer_resp,
                )
                raw_evals[o_name].append((meta, ev))
                case_row["oracles"][o_name] = ev.verdict.value
            per_case.append(case_row)

        for meta, wspec in write_scenarios:
            w_finding, v_pre, a_wr, v_post, p_pre, p_post = verifier.verify_live_write(
                wspec, executor=executor
            )
            case_row = {
                "case_id": meta.case_id,
                "expected_vulnerable": meta.expected_vulnerable,
                "expected_verdict": meta.expected_verdict.value,
                "live_verifier_verdict": w_finding.verdict.value,
                "live_verifier_match": w_finding.verdict == meta.expected_verdict,
                "cleanup_verified": w_finding.cleanup_verified,
                "oracles": {},
            }
            for o_name, oracle in oracles.items():
                ev = oracle.evaluate_write(
                    victim_ctx=wspec.victim_ctx,
                    attacker_ctx=wspec.attacker_ctx,
                    victim_pre=v_pre,
                    attacker_write=a_wr,
                    victim_post=v_post,
                    canary_value=wspec.canary_value,
                    peer_pre=p_pre,
                    peer_post=p_post,
                    cleanup_verified=w_finding.cleanup_verified,
                )
                raw_evals[o_name].append((meta, ev))
                case_row["oracles"][o_name] = ev.verdict.value
            per_case.append(case_row)

        summary_table: dict[str, dict[str, Any]] = {}
        for o_name, results in raw_evals.items():
            tp = fp = tn = fn = abstained_on_pos = abstained_on_neg = exact_lattice = 0
            for meta, ev in results:
                if ev.verdict == meta.expected_verdict:
                    exact_lattice += 1
                pred_pos = ev.verdict.is_confirmed_vulnerability
                if meta.expected_vulnerable:
                    if pred_pos:
                        tp += 1
                    elif ev.verdict.is_abstention:
                        abstained_on_pos += 1
                    else:
                        fn += 1
                else:
                    if pred_pos:
                        fp += 1
                    elif ev.verdict.is_safe_negated:
                        tn += 1
                    else:
                        abstained_on_neg += 1

            total_pos = tp + fn + abstained_on_pos
            total_neg = fp + tn + abstained_on_neg
            precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
            recall = round(tp / total_pos, 4) if total_pos > 0 else None
            f1 = (
                round(2 * precision * recall / (precision + recall), 4)
                if (precision is not None and recall is not None and (precision + recall) > 0)
                else (0.0 if (total_pos > 0 and tp == 0) else None)
            )
            fpr = round(fp / total_neg, 4) if total_neg > 0 else None
            summary_table[o_name] = {
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "abstained_on_pos": abstained_on_pos,
                "abstained_on_neg": abstained_on_neg,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "fpr": fpr,
                "exact_lattice_matches": exact_lattice,
            }

        return {
            "total_scenarios": len(scenarios) + len(write_scenarios),
            "requests_executed": executor.runtime.requests_attempted,
            "summary": summary_table,
            "cases": per_case,
        }
