"""Command-line interface for viper-authz."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .benchmark import run_ablation_benchmark
from .contracts import AuthorizationHypothesisV1, OperationRecordV1
from .graph_synthesis import operation_graph_from_openapi, synthesize_causal_graph_from_har
from .verifier import AuthzVerifier, operation_graph_from_har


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="viper-authz",
        description="Causal Subject-Scoped Non-Interference (CSNI) verifier for API AuthZ.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bench = sub.add_parser("benchmark", help="Run the 24-scenario local AuthZ ablation suite.")
    p_bench.add_argument("--json", action="store_true", help="Emit full JSON metrics.")

    p_bundle = sub.add_parser("verify-bundle", help="Verify an offline multi-role trace bundle.")
    p_bundle.add_argument("path", type=Path)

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

    args = parser.parse_args(argv)

    if args.cmd == "benchmark":
        result = run_ablation_benchmark()
        if args.json:
            print(json.dumps(result, indent=2))
        else:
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

    if args.cmd == "verify-bundle":
        data = json.loads(args.path.read_text(encoding="utf-8"))
        report = AuthzVerifier().verify_trace_bundle(data)
        print(json.dumps(report, indent=2))
        return 0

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
