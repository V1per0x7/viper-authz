"""Command-line interface for viper-authz."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .benchmark import run_ablation_benchmark
from .contracts import (
    ActorRole,
    AuthorizationAxis,
    AuthorizationHypothesisV1,
    ExactReplayRequest,
    OperationRecordV1,
    ScopePolicy,
    SubjectContext,
    VerificationFinding,
)
from .graph_synthesis import operation_graph_from_openapi, synthesize_causal_graph_from_har
from .privacy import redact_public_payload
from .sarif import findings_to_sarif
from .scenario import parse_locus, run_live_scenario_file
from .verifier import AuthzVerifier, LiveScenarioSpec, operation_graph_from_har


def _serialize_op(rec: OperationRecordV1) -> dict[str, object]:
    return {
        "operation_id": rec.operation_id,
        "method": rec.method,
        "endpoint_template": rec.endpoint_template,
        "auth_required": rec.auth_required,
        "loci": [
            {"location": loc.location, "path": list(loc.path), "value_kind": loc.value_kind}
            for loc in rec.loci
        ],
        "edge_count": len(rec.edges),
    }


def _serialize_hyp(hyp: AuthorizationHypothesisV1) -> dict[str, object]:
    return {
        "hypothesis_id": hyp.hypothesis_id,
        "axis": hyp.axis.value,
        "producer_operation_id": hyp.producer_operation_id,
        "consumer_operation_id": hyp.consumer_operation_id,
        "object_slot_id": hyp.object_slot_id,
    }


def _fmt_metric(val: object) -> str:
    if isinstance(val, (int, float)):
        return f"{val:7.3f}"
    return f"{'N/A':>7s}"


def _parse_kv_pairs(items: Sequence[str], sep: str, label: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in items:
        if sep not in raw:
            raise ValueError(f"invalid {label} {raw!r}: expected KEY{sep}VALUE")
        k, v = raw.split(sep, 1)
        out[k.strip()] = v.strip()
    return out


def _build_cli_subject(
    role: ActorRole,
    *,
    auth_val: str,
    header_items: Sequence[str],
    cookie_items: Sequence[str],
    principals: Sequence[str],
) -> SubjectContext:
    headers = _parse_kv_pairs(header_items, ":", "header")
    cookies = _parse_kv_pairs(cookie_items, "=", "cookie")
    token = ""
    raw_auth = auth_val.strip()
    if raw_auth:
        if " " in raw_auth and not raw_auth.lower().startswith("bearer "):
            headers["Authorization"] = raw_auth
        else:
            token = raw_auth
    return SubjectContext(
        role=role,
        subject_digest=f"subj_{role.value}",
        principal_ids=tuple(p.strip() for p in principals if p.strip()),
        token=token,
        cookies=cookies,
        headers=headers,
    )


def _format_finding_text(finding: MappingOrFinding) -> str:
    if isinstance(finding, VerificationFinding):
        fdict = asdict(finding)
        verdict = finding.verdict.value
        tier_str = finding.proof_tier.value
    else:
        fdict = dict(finding)
        verdict = str(fdict.get("verdict") or "")
        tier_str = str(fdict.get("proof_tier") or "tier0_no_proof")
    method = str(fdict.get("method") or "GET")
    tmpl = str(fdict.get("endpoint_template") or "/")
    lines = [
        f"{verdict}  {method} {tmpl}  [{tier_str}]",
        f"  reason: {fdict.get('reason', '')}",
    ]
    leaked = fdict.get("leaked_witnesses") or ()
    if leaked:
        lines.append("  leaked fields:")
        for item in leaked:
            if isinstance(item, dict):
                lines.append(
                    f"    {item.get('json_path')}: "
                    f"{json.dumps(item.get('redacted_value', ''))} ({item.get('digest', '')})"
                )
    return "\n".join(lines)


MappingOrFinding = VerificationFinding | dict[str, Any]


def _emit_output(text: str, out_path: Path | None) -> None:
    if out_path is not None:
        out_path.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


def _write_benchmark(args: argparse.Namespace) -> int:
    result = run_ablation_benchmark()
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    total = result["total_scenarios"]
    reqs = result["requests_executed"]
    print(f"CSNI Benchmark ({total} scenarios, {reqs} HTTP requests)")
    header = (
        f"{'Oracle':22s} {'TP':>3s} {'FP':>3s} {'TN':>3s} {'FN':>3s} {'Abst':>4s} "
        f"{'Prec':>7s} {'Rec':>7s} {'F1':>7s} {'FPR':>7s} {'Exact':>6s}"
    )
    print(header)
    for name, m in result["summary"].items():
        abst = m["abstained_on_pos"] + m["abstained_on_neg"]
        print(
            f"{name:22s} {m['tp']:3d} {m['fp']:3d} {m['tn']:3d} {m['fn']:3d} {abst:4d} "
            f"{_fmt_metric(m['precision'])} {_fmt_metric(m['recall'])} "
            f"{_fmt_metric(m['f1'])} {_fmt_metric(m['fpr'])} "
            f"{m['exact_lattice_matches']:3d}/{total}"
        )
    return 0


def _run_check(args: argparse.Namespace) -> int:
    victim = _build_cli_subject(
        ActorRole.VICTIM,
        auth_val=args.victim_auth,
        header_items=args.victim_header,
        cookie_items=args.victim_cookie,
        principals=args.victim_principal,
    )
    attacker = _build_cli_subject(
        ActorRole.ATTACKER,
        auth_val=args.attacker_auth,
        header_items=args.attacker_header,
        cookie_items=args.attacker_cookie,
        principals=args.attacker_principal,
    )
    anon = _build_cli_subject(
        ActorRole.ANONYMOUS,
        auth_val=args.anon_auth,
        header_items=args.anon_header,
        cookie_items=(),
        principals=(),
    )
    consumer = ExactReplayRequest(
        method=args.method,
        url=args.url,
        body=args.body,
        content_type=args.content_type or ("application/json" if args.body else ""),
    )
    producer = (
        ExactReplayRequest(
            method=args.producer_method,
            url=args.producer_url,
            body=args.producer_body,
            content_type="application/json" if args.producer_body else "",
        )
        if args.producer_url
        else None
    )
    peer_req = ExactReplayRequest(method=args.method, url=args.peer_url) if args.peer_url else None
    locus = parse_locus(args.locus) if args.locus else None
    spec = LiveScenarioSpec(
        case_id=args.case_id,
        axis=AuthorizationAxis(args.axis),
        victim_ctx=victim,
        attacker_ctx=attacker,
        anon_ctx=anon,
        consumer_request=consumer,
        producer_request=producer,
        target_locus=locus,
        peer_self_request=peer_req,
        require_auth=args.require_auth,
        extra_denial_statuses=tuple(int(s) for s in args.denial_status),
    )
    scope = ScopePolicy(
        allowed_hosts=tuple(args.allow_host),
        allow_loopback=not args.no_loopback,
        allow_state_changing_methods=args.allow_writes,
    )
    finding, _records = AuthzVerifier().verify_live_scenario(spec, scope=scope)
    redacted = redact_public_payload(asdict(finding))
    redacted_dict = redacted if isinstance(redacted, dict) else {}

    out_path = Path(args.output) if args.output else None
    if args.format == "sarif":
        _emit_output(json.dumps(findings_to_sarif([redacted_dict]), indent=2), out_path)
    elif args.format == "json":
        _emit_output(json.dumps(redacted_dict, indent=2), out_path)
    else:
        _emit_output(_format_finding_text(finding), out_path)

    if args.fail_on_finding and finding.verdict.is_confirmed_vulnerability:
        return 2
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="viper-authz",
        description="Causal Subject-Scoped Non-Interference (CSNI) verifier for API AuthZ.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bench = sub.add_parser("benchmark", help="Run the 24-scenario local AuthZ ablation suite.")
    p_bench.add_argument("--json", action="store_true", help="Emit full JSON metrics.")

    p_bundle = sub.add_parser("verify-bundle", help="Verify an offline multi-role trace bundle.")
    p_bundle.add_argument("path", type=Path)
    p_bundle.add_argument("--format", choices=("json", "sarif"), default="json")
    p_bundle.add_argument("-o", "--output", default="", help="Write output to a file.")

    p_live = sub.add_parser(
        "verify-live", help="Run a declarative YAML/JSON live authorization scenario suite."
    )
    p_live.add_argument("path", type=Path)
    p_live.add_argument("--format", choices=("json", "sarif", "text"), default="json")
    p_live.add_argument("-o", "--output", default="", help="Write output to a file.")
    p_live.add_argument(
        "--allow-auth-hooks",
        action="store_true",
        help="Allow shell auth_command hooks defined inside the scenario file.",
    )
    p_live.add_argument(
        "--fail-on-finding",
        action="store_true",
        help="Exit with code 2 when any confirmed vulnerability is detected.",
    )

    p_chk = sub.add_parser("check", help="Quick single-endpoint live BOLA/BFLA check.")
    p_chk.add_argument("--url", required=True, help="Target endpoint URL to test.")
    p_chk.add_argument("--method", default="GET", help="HTTP method (default: GET).")
    p_chk.add_argument(
        "--axis", choices=("horizontal", "vertical", "object_read"), default="horizontal"
    )
    p_chk.add_argument("--case-id", default="cli-check")
    p_chk.add_argument("--victim-auth", default="", help="Victim Authorization/Bearer value.")
    p_chk.add_argument("--attacker-auth", default="", help="Attacker Authorization/Bearer value.")
    p_chk.add_argument("--anon-auth", default="", help="Optional anonymous Authorization header.")
    p_chk.add_argument("--victim-header", action="append", default=[], help="Extra Key: Value")
    p_chk.add_argument("--attacker-header", action="append", default=[], help="Extra Key: Value")
    p_chk.add_argument("--anon-header", action="append", default=[], help="Extra Key: Value")
    p_chk.add_argument("--victim-cookie", action="append", default=[], help="Cookie name=value")
    p_chk.add_argument("--attacker-cookie", action="append", default=[], help="Cookie name=value")
    p_chk.add_argument("--victim-principal", action="append", default=[])
    p_chk.add_argument("--attacker-principal", action="append", default=[])
    p_chk.add_argument("--peer-url", default="", help="Peer-self URL for 4-view baseline.")
    p_chk.add_argument(
        "--producer-url", default="", help="Optional producer URL creating victim ID."
    )
    p_chk.add_argument("--producer-method", default="POST")
    p_chk.add_argument("--producer-body", default=None)
    p_chk.add_argument("--locus", default="", help="Binding locus, e.g. path:2 or query:id.")
    p_chk.add_argument("--body", default=None, help="Optional consumer request body.")
    p_chk.add_argument("--content-type", default="", help="Optional Content-Type header.")
    p_chk.add_argument("--allow-host", action="append", default=[], help="Allowlisted target host.")
    p_chk.add_argument("--no-loopback", action="store_true", help="Disable implicit loopback.")
    p_chk.add_argument("--allow-writes", action="store_true", help="Enable non-GET methods.")
    p_chk.add_argument(
        "--require-auth",
        action="store_true",
        help="Flag anonymous payload parity as confirmed_unauthenticated_exposure.",
    )
    p_chk.add_argument(
        "--denial-status",
        type=int,
        action="append",
        default=[],
        help="Extra HTTP status to treat as enforced denial (e.g. 400).",
    )
    p_chk.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_chk.add_argument("-o", "--output", default="", help="Write output to a file.")
    p_chk.add_argument("--fail-on-finding", action="store_true")

    p_har = sub.add_parser("graph-from-har", help="Extract value-free OperationGraph from HAR.")
    p_har.add_argument("path", type=Path)
    p_har.add_argument(
        "--synthesize-edges",
        action="store_true",
        help="Infer dynamic producer->consumer causal hypotheses from HAR handle provenance.",
    )

    p_oas = sub.add_parser(
        "graph-from-openapi", help="Synthesize value-free OperationGraph from OpenAPI 3.x."
    )
    p_oas.add_argument("path", type=Path)
    p_oas.add_argument("--base-url", default="", help="Override OpenAPI server base URL.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "benchmark":
        return _write_benchmark(args)

    if args.cmd == "verify-bundle":
        data = json.loads(args.path.read_text(encoding="utf-8"))
        report = AuthzVerifier().verify_trace_bundle(data)
        out_path = Path(args.output) if args.output else None
        payload = (
            findings_to_sarif(report["findings"])
            if args.format == "sarif"
            else report
        )
        _emit_output(json.dumps(payload, indent=2), out_path)
        return 0

    if args.cmd == "verify-live":
        findings, report = run_live_scenario_file(args.path, allow_auth_hooks=args.allow_auth_hooks)
        out_path = Path(args.output) if args.output else None
        if args.format == "sarif":
            _emit_output(json.dumps(findings_to_sarif(report["findings"]), indent=2), out_path)
        elif args.format == "text":
            _emit_output("\n\n".join(_format_finding_text(f) for f in findings), out_path)
        else:
            _emit_output(json.dumps(report, indent=2), out_path)
        if args.fail_on_finding and any(f.verdict.is_confirmed_vulnerability for f in findings):
            return 2
        return 0

    if args.cmd == "check":
        return _run_check(args)

    if args.cmd == "graph-from-har":
        data = json.loads(args.path.read_text(encoding="utf-8"))
        if args.synthesize_edges:
            synth = synthesize_causal_graph_from_har(data)
            out = {
                "operations": [_serialize_op(r) for r in synth.operations],
                "hypotheses": [_serialize_hyp(h) for h in synth.hypotheses],
            }
            print(json.dumps(out, indent=2))
        else:
            records = operation_graph_from_har(data)
            print(json.dumps([_serialize_op(r) for r in records], indent=2))
        return 0

    if args.cmd == "graph-from-openapi":
        text = args.path.read_text(encoding="utf-8")
        synth = operation_graph_from_openapi(text, base_url=args.base_url)
        out = {
            "operations": [_serialize_op(r) for r in synth.operations],
            "hypotheses": [_serialize_hyp(h) for h in synth.hypotheses],
        }
        print(json.dumps(out, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
