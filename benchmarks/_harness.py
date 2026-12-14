"""Shared helpers for running live external authorization benchmarks."""

from __future__ import annotations

import socket
from dataclasses import asdict, dataclass
from typing import Any

from viper_authz.baselines import (
    BodySimilarityOracle,
    NaiveStatus200Oracle,
    ViperV1HeuristicOracle,
)
from viper_authz.contracts import (
    AuthorizationAxis,
    ObservedResponse,
    SubjectContext,
    Verdict,
)
from viper_authz.oracle import CSNIOracle, OracleEvaluation

ORACLE_NAMES = (
    "Naive-200",
    "Similarity-70%",
    "VIPER-v1-Heuristic",
    "VIPER-AuthZ-CSNI",
)


@dataclass(frozen=True)
class ExternalCaseResult:
    mode: str
    case_id: str
    endpoint: str
    expected_vulnerable: bool
    expected_verdict: str
    cleanup_verified: bool | None
    oracles: dict[str, str]
    csni_reason: str
    csni_proof_tier: str


@dataclass(frozen=True)
class OracleMetricSummary:
    tp: int
    fp: int
    tn: int
    fn: int
    abstained_on_pos: int
    abstained_on_neg: int
    precision: float | None
    recall: float | None
    f1: float | None
    fpr: float | None
    exact_matches: int


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def make_oracles() -> dict[str, Any]:
    return {
        "Naive-200": NaiveStatus200Oracle(),
        "Similarity-70%": BodySimilarityOracle(),
        "VIPER-v1-Heuristic": ViperV1HeuristicOracle(),
        "VIPER-AuthZ-CSNI": CSNIOracle(),
    }


def evaluate_read_case(
    *,
    mode: str,
    case_id: str,
    endpoint: str,
    axis: AuthorizationAxis,
    expected_vulnerable: bool,
    expected_verdict: Verdict,
    victim_ctx: SubjectContext,
    attacker_ctx: SubjectContext,
    victim_resp: ObservedResponse,
    attacker_resp: ObservedResponse,
    anon_resp: ObservedResponse,
    peer_self_resp: ObservedResponse | None = None,
) -> ExternalCaseResult:
    verdicts: dict[str, str] = {}
    csni_eval: OracleEvaluation | None = None
    for name, oracle in make_oracles().items():
        ev: OracleEvaluation = oracle.evaluate(
            axis=axis,
            victim_ctx=victim_ctx,
            attacker_ctx=attacker_ctx,
            victim_resp=victim_resp,
            attacker_resp=attacker_resp,
            anon_resp=anon_resp,
            peer_self_resp=peer_self_resp,
        )
        verdicts[name] = ev.verdict.value
        if name == "VIPER-AuthZ-CSNI":
            csni_eval = ev
    assert csni_eval is not None
    return ExternalCaseResult(
        mode=mode,
        case_id=case_id,
        endpoint=endpoint,
        expected_vulnerable=expected_vulnerable,
        expected_verdict=expected_verdict.value,
        cleanup_verified=None,
        oracles=verdicts,
        csni_reason=csni_eval.reason,
        csni_proof_tier=csni_eval.proof_tier.value,
    )


def evaluate_write_case(
    *,
    mode: str,
    case_id: str,
    endpoint: str,
    expected_vulnerable: bool,
    expected_verdict: Verdict,
    victim_ctx: SubjectContext,
    attacker_ctx: SubjectContext,
    victim_pre: ObservedResponse,
    attacker_write: ObservedResponse,
    victim_post: ObservedResponse,
    canary_value: str,
    peer_pre: ObservedResponse | None = None,
    peer_post: ObservedResponse | None = None,
    victim_mutated_override: bool | None = None,
    peer_mutated_override: bool | None = None,
    cleanup_verified: bool | None = None,
) -> ExternalCaseResult:
    verdicts: dict[str, str] = {}
    csni_eval: OracleEvaluation | None = None
    for name, oracle in make_oracles().items():
        if isinstance(oracle, CSNIOracle):
            ev = oracle.evaluate_write(
                victim_ctx=victim_ctx,
                attacker_ctx=attacker_ctx,
                victim_pre=victim_pre,
                attacker_write=attacker_write,
                victim_post=victim_post,
                canary_value=canary_value,
                peer_pre=peer_pre,
                peer_post=peer_post,
                victim_mutated_override=victim_mutated_override,
                peer_mutated_override=peer_mutated_override,
                cleanup_verified=cleanup_verified,
            )
            csni_eval = ev
        else:
            ev = oracle.evaluate_write(
                victim_pre=victim_pre,
                attacker_write=attacker_write,
                victim_post=victim_post,
                canary_value=canary_value,
            )
        verdicts[name] = ev.verdict.value
    assert csni_eval is not None
    return ExternalCaseResult(
        mode=mode,
        case_id=case_id,
        endpoint=endpoint,
        expected_vulnerable=expected_vulnerable,
        expected_verdict=expected_verdict.value,
        cleanup_verified=cleanup_verified,
        oracles=verdicts,
        csni_reason=csni_eval.reason,
        csni_proof_tier=csni_eval.proof_tier.value,
    )


def summarize_cases(cases: list[ExternalCaseResult]) -> dict[str, dict[str, Any]]:
    confirmed = {
        Verdict.CONFIRMED_BOLA.value,
        Verdict.CONFIRMED_BFLA.value,
        Verdict.CONFIRMED_BOLA_WRITE.value,
    }
    abstentions = {
        Verdict.UNRESOLVED_SHARED_CACHE.value,
        Verdict.UNRESOLVED_TRANSPORT.value,
        Verdict.BLOCKED_MISSING_FACT.value,
    }
    out: dict[str, dict[str, Any]] = {}
    for name in ORACLE_NAMES:
        tp = fp = tn = fn = abst_pos = abst_neg = exact = 0
        for case in cases:
            verdict_str = case.oracles[name]
            predicted_vuln = verdict_str in confirmed
            is_abst = verdict_str in abstentions
            if case.expected_vulnerable:
                if predicted_vuln:
                    tp += 1
                elif is_abst:
                    abst_pos += 1
                else:
                    fn += 1
            else:
                if predicted_vuln:
                    fp += 1
                elif is_abst:
                    abst_neg += 1
                else:
                    tn += 1
            if verdict_str == case.expected_verdict:
                exact += 1

        total_pos = tp + fn + abst_pos
        total_neg = fp + tn + abst_neg
        prec = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
        rec = round(tp / total_pos, 4) if total_pos > 0 else None
        f1 = (
            round(2 * prec * rec / (prec + rec), 4)
            if (prec is not None and rec is not None and (prec + rec) > 0)
            else (0.0 if (total_pos > 0 and tp == 0) else None)
        )
        fpr = round(fp / total_neg, 4) if total_neg > 0 else None
        out[name] = asdict(
            OracleMetricSummary(
                tp=tp,
                fp=fp,
                tn=tn,
                fn=fn,
                abstained_on_pos=abst_pos,
                abstained_on_neg=abst_neg,
                precision=prec,
                recall=rec,
                f1=f1,
                fpr=fpr,
                exact_matches=exact,
            )
        )
    return out


def _fmt_m(val: float | None) -> str:
    return f"{val:>7.3f}" if val is not None else f"{'N/A':>7}"


def print_summary_and_cases(report: dict[str, Any]) -> None:
    print(f"Benchmark Target: {report['target']}")
    if "openapi_synthesis" in report:
        oa = report["openapi_synthesis"]
        print(
            f"OpenAPI Synthesis: {oa['operations_discovered']} operations "
            f"({oa['auth_required_operations']} auth-gated), "
            f"{oa['hypotheses_synthesized']} causal hypotheses"
        )
    if "har_dynamic_synthesis" in report:
        har = report["har_dynamic_synthesis"]
        print(
            f"Dynamic HAR Synthesis: {har['operations_discovered']} operations, "
            f"{har['hypotheses_synthesized']} hypotheses, "
            f"zero_raw_value_leakage={har['zero_raw_value_leakage']}"
        )
    print(
        f"Live Execution: {report['total_cases']} evaluations "
        f"({report['total_http_requests']} HTTP requests), "
        f"all_cleanups_verified={report['all_cleanups_verified']}"
    )
    print()
    print(
        f"{'Oracle':<22} {'TP':>3} {'FP':>3} {'TN':>3} {'FN':>3} {'Abst':>4} "
        f"{'Prec':>7} {'Rec':>7} {'F1':>7} {'FPR':>7} {'Exact':>7}"
    )
    for name, s in report["summary_combined"].items():
        abst = s["abstained_on_pos"] + s["abstained_on_neg"]
        print(
            f"{name:<22} {s['tp']:>3} {s['fp']:>3} {s['tn']:>3} {s['fn']:>3} {abst:>4} "
            f"{_fmt_m(s['precision'])} {_fmt_m(s['recall'])} {_fmt_m(s['f1'])} "
            f"{_fmt_m(s['fpr'])} {s['exact_matches']:>4}/{report['total_cases']}"
        )
    print()
    for c in report["cases"]:
        cleanup = f" cleanup={c['cleanup_verified']}" if c["cleanup_verified"] is not None else ""
        print(
            f"  [{c['mode']:<12}] {c['endpoint']:<34} expected={c['expected_verdict']:<26} "
            f"CSNI={c['oracles']['VIPER-AuthZ-CSNI']:<26} "
            f"Naive={c['oracles']['Naive-200']:<21} "
            f"v1={c['oracles']['VIPER-v1-Heuristic']}{cleanup}"
        )
