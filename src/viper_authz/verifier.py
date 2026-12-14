"""End-to-end CSNI verification orchestrator (trace bundles, HAR import, & CI replay)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .contracts import (
    ActorRole,
    AuthorizationAxis,
    ExactReplayRequest,
    InsertionLocusV1,
    ObservedResponse,
    OperationRecordV1,
    ScopePolicy,
    SubjectContext,
    TargetWorkPolicy,
    Verdict,
    VerificationFinding,
)
from .operation_binding import (
    discover_private_object_reference_path,
    extract_private_binding_value,
    inject_private_binding_value,
)
from .operation_graph import (
    build_object_read_vertical,
    build_operation_record,
    build_private_binding_slot,
)
from .oracle import CSNIOracle, OracleEvaluation
from .privacy import redact_public_payload, redact_public_url
from .replay import ExactReplayExecutor, ExactReplayUnavailable


@dataclass(frozen=True)
class LiveScenarioSpec:
    """Declarative specification for one live causal read authorization test."""

    case_id: str
    axis: AuthorizationAxis
    victim_ctx: SubjectContext
    attacker_ctx: SubjectContext
    anon_ctx: SubjectContext
    consumer_request: ExactReplayRequest
    producer_request: ExactReplayRequest | None = None
    target_locus: InsertionLocusV1 | None = None
    producer_response_path: tuple[str | int, ...] | None = None
    peer_self_request: ExactReplayRequest | None = None
    victim_baseline_from_producer: bool = False
    object_type: str = "resource"
    collect_peer_self: bool = True
    require_auth: bool = False
    extra_denial_statuses: tuple[int, ...] = ()


@dataclass(frozen=True)
class LiveWriteScenarioSpec:
    """Declarative 4-phase causal write-mutation + mandatory rollback specification."""

    case_id: str
    victim_ctx: SubjectContext
    attacker_ctx: SubjectContext
    victim_read_request: ExactReplayRequest
    attacker_write_request: ExactReplayRequest
    victim_restore_request: ExactReplayRequest
    canary_value: str
    peer_read_request: ExactReplayRequest | None = None
    peer_restore_request: ExactReplayRequest | None = None
    extra_denial_statuses: tuple[int, ...] = ()


def _apply_locus_to_request(
    request: ExactReplayRequest,
    locus: InsertionLocusV1,
    value: object,
) -> ExactReplayRequest:
    parsed = urlsplit(request.url)
    if locus.location == "path":
        non_empty = [s for s in parsed.path.split("/") if s]
        res = inject_private_binding_value(locus, non_empty, value)
        if not res.ok or not isinstance(res.value, tuple):
            raise ExactReplayUnavailable(f"binding_failed:{res.reason_code}")
        new_path = "/" + "/".join(str(s) for s in res.value)
        if parsed.path.endswith("/") and not new_path.endswith("/"):
            new_path += "/"
        new_url = urlunsplit((parsed.scheme, parsed.netloc, new_path, parsed.query, ""))
        return ExactReplayRequest(
            method=request.method,
            url=new_url,
            headers=request.headers,
            body=request.body,
            content_type=request.content_type,
            exact_non_get=request.exact_non_get,
        )

    if locus.location == "query":
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        res = inject_private_binding_value(locus, pairs, value)
        if not res.ok or not isinstance(res.value, tuple):
            raise ExactReplayUnavailable(f"binding_failed:{res.reason_code}")
        from urllib.parse import urlencode

        new_query = urlencode(res.value)
        new_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, ""))
        return ExactReplayRequest(
            method=request.method,
            url=new_url,
            headers=request.headers,
            body=request.body,
            content_type=request.content_type,
            exact_non_get=request.exact_non_get,
        )

    if locus.location == "json":
        try:
            body_obj = json.loads(request.body or "{}")
        except (TypeError, ValueError) as exc:
            raise ExactReplayUnavailable("malformed_json_consumer_body") from exc
        res = inject_private_binding_value(locus, body_obj, value)
        if not res.ok:
            raise ExactReplayUnavailable(f"binding_failed:{res.reason_code}")
        return ExactReplayRequest(
            method=request.method,
            url=request.url,
            headers=request.headers,
            body=json.dumps(res.value, separators=(",", ":")),
            content_type=request.content_type or "application/json",
            exact_non_get=request.exact_non_get,
        )

    raise ExactReplayUnavailable(f"unsupported_locus:{locus.location}")


def _subject_from_dict(raw: Mapping[str, Any], default_role: ActorRole) -> SubjectContext:
    role = ActorRole(str(raw.get("role") or default_role.value).lower())
    principals = tuple(str(x) for x in (raw.get("principal_ids") or ()) if str(x).strip())
    return SubjectContext(
        role=role,
        subject_digest=str(raw.get("subject_digest") or f"subj_{role.value}"),
        principal_ids=principals,
        token=str(raw.get("token") or ""),
        cookies={str(k): str(v) for k, v in (raw.get("cookies") or {}).items()},
        headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
    )


def _response_from_dict(raw: Mapping[str, Any], default_role: ActorRole) -> ObservedResponse:
    role = ActorRole(str(raw.get("role") or default_role.value).lower())
    return ObservedResponse(
        role=role,
        status=int(raw.get("status", 0)),
        headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
        body=str(raw.get("body") or ""),
        url=str(raw.get("url") or ""),
        transport_error=str(raw.get("transport_error") or ""),
        redirect_location=str(raw.get("redirect_location") or ""),
    )


def operation_graph_from_har(har_data: Mapping[str, Any]) -> list[OperationRecordV1]:
    """Import HTTP entries from a HAR export into deduplicated value-free OperationRecords."""
    log = har_data.get("log")
    if not isinstance(log, Mapping):
        raise ValueError("HAR must contain a 'log' object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR log must contain 'entries' array")

    by_op_id: dict[str, OperationRecordV1] = {}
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
        query_names = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        raw_post = req.get("postData")
        post_data: Mapping[str, Any] = raw_post if isinstance(raw_post, Mapping) else {}
        mime = str(post_data.get("mimeType") or "")
        body_text = post_data.get("text")
        record = build_operation_record(
            endpoint=url,
            method=method,
            query_params=query_names,
            body=body_text if isinstance(body_text, str) and "json" in mime.lower() else None,
            content_type=mime,
            source_stage="har_import",
            observation="observed",
            sequence_index=idx,
        )
        by_op_id.setdefault(record.operation_id, record)
    return list(by_op_id.values())


class AuthzVerifier:
    """Orchestrates trace-bundle verification and fail-closed live causal verification."""

    def __init__(self, *, oracle: CSNIOracle | None = None) -> None:
        self.oracle = oracle or CSNIOracle()

    def verify_trace_bundle(self, bundle: Mapping[str, Any]) -> dict[str, Any]:
        """Verify offline multi-role transaction bundles without making any network requests."""
        cases = bundle.get("cases")
        if not isinstance(cases, Sequence):
            raise ValueError("trace bundle must contain a 'cases' list")

        findings: list[dict[str, Any]] = []
        counts: dict[str, int] = {}
        for idx, raw_case in enumerate(cases):
            if not isinstance(raw_case, Mapping):
                raise ValueError(f"case {idx} must be a JSON object")
            case_id = str(raw_case.get("case_id") or f"case_{idx}")
            axis = AuthorizationAxis(str(raw_case.get("axis") or "horizontal").lower())
            endpoint = str(raw_case.get("endpoint") or "http://localhost/unknown")
            method = str(raw_case.get("method") or "GET").upper()
            op_rec = build_operation_record(endpoint=endpoint, method=method, sequence_index=idx)

            raw_victim = raw_case.get("victim_subject")
            v_ctx = _subject_from_dict(
                raw_victim if isinstance(raw_victim, Mapping) else {}, ActorRole.VICTIM
            )
            raw_attacker = raw_case.get("attacker_subject")
            a_ctx = _subject_from_dict(
                raw_attacker if isinstance(raw_attacker, Mapping) else {}, ActorRole.ATTACKER
            )

            raw_resps = raw_case.get("responses")
            resps = raw_resps if isinstance(raw_resps, Mapping) else {}
            raw_v_resp = resps.get("victim")
            raw_a_resp = resps.get("attacker")
            raw_anon_resp = resps.get("anonymous")
            v_resp = _response_from_dict(
                raw_v_resp if isinstance(raw_v_resp, Mapping) else {}, ActorRole.VICTIM
            )
            a_resp = _response_from_dict(
                raw_a_resp if isinstance(raw_a_resp, Mapping) else {}, ActorRole.ATTACKER
            )
            anon_resp = _response_from_dict(
                raw_anon_resp if isinstance(raw_anon_resp, Mapping) else {}, ActorRole.ANONYMOUS
            )
            raw_peer = resps.get("peer_self")
            peer_resp = (
                _response_from_dict(raw_peer, ActorRole.PEER_SELF)
                if isinstance(raw_peer, Mapping)
                else None
            )

            raw_denials = raw_case.get("denial_statuses") or ()
            denials = tuple(int(c) for c in raw_denials)
            ev: OracleEvaluation = self.oracle.evaluate(
                axis=axis,
                victim_ctx=v_ctx,
                attacker_ctx=a_ctx,
                victim_resp=v_resp,
                attacker_resp=a_resp,
                anon_resp=anon_resp,
                peer_self_resp=peer_resp,
                require_auth=bool(raw_case.get("require_auth", False)),
                extra_denial_statuses=denials,
            )
            finding = VerificationFinding(
                case_id=case_id,
                endpoint_template=op_rec.endpoint_template,
                method=op_rec.method,
                axis=axis,
                verdict=ev.verdict,
                reason=ev.reason,
                leakage_ratio=ev.leakage_ratio,
                structural_congruence=ev.structural_congruence,
                proof_tier=ev.proof_tier,
                cleanup_verified=ev.cleanup_verified,
                matched_witness_digests=ev.matched_witness_digests,
                witness_count=ev.witness_count,
                matched_count=ev.matched_count,
                operation_id=op_rec.operation_id,
                evidence_summary=redact_public_url(endpoint),
                leaked_witnesses=ev.leaked_witnesses,
            )
            counts[ev.verdict.value] = counts.get(ev.verdict.value, 0) + 1
            redacted = redact_public_payload(asdict(finding))
            findings.append(redacted if isinstance(redacted, dict) else {})

        return {
            "schema_version": 2,
            "mode": "offline_trace_bundle",
            "total_cases": len(findings),
            "verdict_counts": counts,
            "findings": findings,
        }

    def verify_live_scenario(
        self,
        spec: LiveScenarioSpec,
        *,
        scope: ScopePolicy | None = None,
        policy: TargetWorkPolicy | None = None,
    ) -> tuple[VerificationFinding, list[OperationRecordV1]]:
        """Execute one live causal verification scenario under fail-closed replay controls."""
        executor = ExactReplayExecutor(scope=scope, policy=policy)
        return self.verify_live_scenario_with_executor(spec, executor=executor)

    def verify_live_scenario_with_executor(
        self,
        spec: LiveScenarioSpec,
        *,
        executor: ExactReplayExecutor,
    ) -> tuple[VerificationFinding, list[OperationRecordV1]]:
        finding, records, *_ = self.verify_live_with_observations(spec, executor=executor)
        return finding, records

    def verify_live_with_observations(
        self,
        spec: LiveScenarioSpec,
        *,
        executor: ExactReplayExecutor,
    ) -> tuple[
        VerificationFinding,
        list[OperationRecordV1],
        ObservedResponse | None,
        ObservedResponse | None,
        ObservedResponse | None,
        ObservedResponse | None,
    ]:
        """Verify one live causal scenario and return its 4-view response tuple."""
        consumer_base = build_operation_record(
            endpoint=spec.consumer_request.url,
            method=spec.consumer_request.method,
            body=spec.consumer_request.body,
            content_type=spec.consumer_request.content_type,
            path_param_indexes=(
                (int(spec.target_locus.path[0]),)
                if spec.target_locus and spec.target_locus.location == "path"
                else ()
            ),
            role="victim",
            auth_required=True,
            source_stage="csni_live_verifier",
        )
        records: list[OperationRecordV1] = []
        hypothesis_id = ""
        bound_consumer_req = spec.consumer_request
        peer_self_resp: ObservedResponse | None = None
        v_prod_resp: ObservedResponse | None = None

        if spec.producer_request is not None:
            if spec.target_locus is None:
                raise ExactReplayUnavailable("producer_requires_target_locus")
            prod_rec = build_operation_record(
                endpoint=spec.producer_request.url,
                method=spec.producer_request.method,
                body=spec.producer_request.body,
                content_type=spec.producer_request.content_type,
                role="victim",
                auth_required=True,
                source_stage="csni_live_verifier",
            )
            try:
                v_prod_resp = executor.send(spec.producer_request, subject=spec.victim_ctx)
            except ExactReplayUnavailable as exc:
                return (
                    self._blocked_finding(spec, consumer_base, str(exc.reason_code)),
                    [prod_rec, consumer_base],
                    None,
                    None,
                    None,
                    None,
                )

            if v_prod_resp.is_transport_failure:
                finding = VerificationFinding(
                    case_id=spec.case_id,
                    endpoint_template=consumer_base.endpoint_template,
                    method=consumer_base.method,
                    axis=spec.axis,
                    verdict=Verdict.UNRESOLVED_TRANSPORT,
                    reason=f"Producer transport failure: {v_prod_resp.transport_error}",
                    leakage_ratio=0.0,
                    structural_congruence=0.0,
                    operation_id=consumer_base.operation_id,
                )
                return finding, [prod_rec, consumer_base], v_prod_resp, None, None, None

            ref_path = spec.producer_response_path
            if ref_path is None:
                path_res = discover_private_object_reference_path(
                    v_prod_resp.body, value_kind=spec.target_locus.value_kind
                )
                if not path_res.ok or not isinstance(path_res.value, tuple):
                    return (
                        self._blocked_finding(
                            spec, consumer_base, f"producer_ref_discovery:{path_res.reason_code}"
                        ),
                        [prod_rec, consumer_base],
                        v_prod_resp,
                        None,
                        None,
                        None,
                    )
                ref_path = path_res.value

            slot = build_private_binding_slot(
                producer=prod_rec,
                producer_response_path=ref_path,
                target_locus=spec.target_locus,
                value_kind=spec.target_locus.value_kind,
            )
            ext_v = extract_private_binding_value(slot, v_prod_resp.body)
            if not ext_v.ok:
                return (
                    self._blocked_finding(
                        spec, consumer_base, f"victim_extract:{ext_v.reason_code}"
                    ),
                    [prod_rec, consumer_base],
                    v_prod_resp,
                    None,
                    None,
                    None,
                )

            up_prod, up_cons, hyp = build_object_read_vertical(
                producer=prod_rec,
                consumer=consumer_base,
                producer_response_path=ref_path,
                target_locus=spec.target_locus,
                object_type=spec.object_type,
                value_kind=spec.target_locus.value_kind,
            )
            records.extend([up_prod, up_cons])
            consumer_base = up_cons
            hypothesis_id = hyp.hypothesis_id

            try:
                bound_consumer_req = _apply_locus_to_request(
                    spec.consumer_request, spec.target_locus, ext_v.value
                )
            except ExactReplayUnavailable as exc:
                return (
                    self._blocked_finding(spec, consumer_base, exc.reason_code),
                    records,
                    v_prod_resp,
                    None,
                    None,
                    None,
                )

            if spec.collect_peer_self and spec.axis != AuthorizationAxis.VERTICAL:
                try:
                    a_prod_resp = executor.send(
                        spec.producer_request,
                        subject=spec.attacker_ctx,
                        role_override=ActorRole.PEER_SELF,
                    )
                    if not a_prod_resp.is_transport_failure and 200 <= a_prod_resp.status <= 299:
                        ext_a = extract_private_binding_value(slot, a_prod_resp.body)
                        if ext_a.ok:
                            peer_req = _apply_locus_to_request(
                                spec.consumer_request, spec.target_locus, ext_a.value
                            )
                            peer_self_resp = executor.send(
                                peer_req,
                                subject=spec.attacker_ctx,
                                role_override=ActorRole.PEER_SELF,
                            )
                except ExactReplayUnavailable:
                    peer_self_resp = None
        else:
            records.append(consumer_base)
            if spec.peer_self_request is not None and spec.axis != AuthorizationAxis.VERTICAL:
                try:
                    peer_self_resp = executor.send(
                        spec.peer_self_request,
                        subject=spec.attacker_ctx,
                        role_override=ActorRole.PEER_SELF,
                    )
                except ExactReplayUnavailable:
                    peer_self_resp = None

        try:
            victim_resp = (
                v_prod_resp
                if spec.victim_baseline_from_producer and v_prod_resp is not None
                else executor.send(bound_consumer_req, subject=spec.victim_ctx)
            )
            attacker_resp = executor.send(bound_consumer_req, subject=spec.attacker_ctx)
            anon_resp = executor.send(bound_consumer_req, subject=spec.anon_ctx)
        except ExactReplayUnavailable as exc:
            return (
                self._blocked_finding(spec, consumer_base, exc.reason_code),
                records,
                None,
                None,
                None,
                peer_self_resp,
            )

        ev = self.oracle.evaluate(
            axis=spec.axis,
            victim_ctx=spec.victim_ctx,
            attacker_ctx=spec.attacker_ctx,
            victim_resp=victim_resp,
            attacker_resp=attacker_resp,
            anon_resp=anon_resp,
            peer_self_resp=peer_self_resp,
            require_auth=spec.require_auth,
            extra_denial_statuses=spec.extra_denial_statuses,
        )
        finding = VerificationFinding(
            case_id=spec.case_id,
            endpoint_template=consumer_base.endpoint_template,
            method=consumer_base.method,
            axis=spec.axis,
            verdict=ev.verdict,
            reason=ev.reason,
            leakage_ratio=ev.leakage_ratio,
            structural_congruence=ev.structural_congruence,
            proof_tier=ev.proof_tier,
            cleanup_verified=ev.cleanup_verified,
            matched_witness_digests=ev.matched_witness_digests,
            witness_count=ev.witness_count,
            matched_count=ev.matched_count,
            operation_id=consumer_base.operation_id,
            hypothesis_id=hypothesis_id,
            evidence_summary=redact_public_url(consumer_base.endpoint_template),
            leaked_witnesses=ev.leaked_witnesses,
        )
        return finding, records, victim_resp, attacker_resp, anon_resp, peer_self_resp

    def verify_live_write(
        self,
        spec: LiveWriteScenarioSpec,
        *,
        executor: ExactReplayExecutor,
    ) -> tuple[
        VerificationFinding,
        ObservedResponse,
        ObservedResponse,
        ObservedResponse,
        ObservedResponse | None,
        ObservedResponse | None,
    ]:
        """Run Pre-Read -> Attacker-Write -> Post-Read -> Mandatory Restore verification."""
        op_rec = build_operation_record(
            endpoint=spec.attacker_write_request.url,
            method=spec.attacker_write_request.method,
            body=spec.attacker_write_request.body,
            content_type=spec.attacker_write_request.content_type,
            role="attacker",
            auth_required=True,
            source_stage="csni_live_write_verifier",
        )
        victim_pre = executor.send(spec.victim_read_request, subject=spec.victim_ctx)
        peer_pre = (
            executor.send(
                spec.peer_read_request,
                subject=spec.attacker_ctx,
                role_override=ActorRole.PEER_SELF,
            )
            if spec.peer_read_request is not None
            else None
        )
        attacker_write = executor.send(spec.attacker_write_request, subject=spec.attacker_ctx)
        victim_post = executor.send(spec.victim_read_request, subject=spec.victim_ctx)
        peer_post = (
            executor.send(
                spec.peer_read_request,
                subject=spec.attacker_ctx,
                role_override=ActorRole.PEER_SELF,
            )
            if spec.peer_read_request is not None
            else None
        )

        # Mandatory rollback whenever either subject mutated (cleanup-as-part-of-verdict).
        canary_low = spec.canary_value.strip().lower()
        cleanup_verified: bool | None = True
        if canary_low and canary_low in (victim_post.body or "").lower():
            executor.send(spec.victim_restore_request, subject=spec.victim_ctx)
            after_restore = executor.send(spec.victim_read_request, subject=spec.victim_ctx)
            cleanup_verified = (
                200 <= after_restore.status <= 299
                and canary_low not in (after_restore.body or "").lower()
            )
        elif (
            peer_post is not None
            and spec.peer_restore_request is not None
            and canary_low
            and canary_low in (peer_post.body or "").lower()
        ):
            executor.send(
                spec.peer_restore_request,
                subject=spec.attacker_ctx,
                role_override=ActorRole.PEER_SELF,
            )
            if spec.peer_read_request is not None:
                after_peer = executor.send(
                    spec.peer_read_request,
                    subject=spec.attacker_ctx,
                    role_override=ActorRole.PEER_SELF,
                )
                cleanup_verified = (
                    200 <= after_peer.status <= 299
                    and canary_low not in (after_peer.body or "").lower()
                )

        ev = self.oracle.evaluate_write(
            victim_ctx=spec.victim_ctx,
            attacker_ctx=spec.attacker_ctx,
            victim_pre=victim_pre,
            attacker_write=attacker_write,
            victim_post=victim_post,
            canary_value=spec.canary_value,
            peer_pre=peer_pre,
            peer_post=peer_post,
            cleanup_verified=cleanup_verified,
            extra_denial_statuses=spec.extra_denial_statuses,
        )
        finding = VerificationFinding(
            case_id=spec.case_id,
            endpoint_template=op_rec.endpoint_template,
            method=op_rec.method,
            axis=AuthorizationAxis.HORIZONTAL,
            verdict=ev.verdict,
            reason=ev.reason,
            leakage_ratio=ev.leakage_ratio,
            structural_congruence=ev.structural_congruence,
            proof_tier=ev.proof_tier,
            cleanup_verified=ev.cleanup_verified,
            matched_witness_digests=ev.matched_witness_digests,
            witness_count=ev.witness_count,
            matched_count=ev.matched_count,
            operation_id=op_rec.operation_id,
            evidence_summary=redact_public_url(op_rec.endpoint_template),
            leaked_witnesses=ev.leaked_witnesses,
        )
        return finding, victim_pre, attacker_write, victim_post, peer_pre, peer_post

    @staticmethod
    def _blocked_finding(
        spec: LiveScenarioSpec,
        consumer: OperationRecordV1,
        reason: str,
    ) -> VerificationFinding:
        return VerificationFinding(
            case_id=spec.case_id,
            endpoint_template=consumer.endpoint_template,
            method=consumer.method,
            axis=spec.axis,
            verdict=Verdict.BLOCKED_MISSING_FACT,
            reason=reason,
            leakage_ratio=0.0,
            structural_congruence=0.0,
            operation_id=consumer.operation_id,
        )
