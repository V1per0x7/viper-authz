"""End-to-end tests for offline HAR/OpenAPI synthesis and the live 24-scenario benchmark."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from viper_authz.benchmark import run_ablation_benchmark
from viper_authz.verifier import AuthzVerifier, operation_graph_from_har


def test_har_import_and_offline_trace_bundle_redaction() -> None:
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.app.test/v1/orders/550e8400-e29b-41d4-a716-446655440000?secret=abc",
                    }
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.app.test/v1/orders",
                        "postData": {
                            "mimeType": "application/json",
                            "text": '{"account":{"id":"acct_12345678"}}',
                        },
                    }
                },
            ]
        }
    }
    records = operation_graph_from_har(har)
    assert len(records) == 2
    assert "550e8400" not in records[0].endpoint_template
    assert "abc" not in records[0].endpoint_template
    assert "acct_12345678" not in json.dumps([list(loc.path) for loc in records[1].loci])

    bundle = {
        "cases": [
            {
                "case_id": "offline-1",
                "axis": "horizontal",
                "endpoint": "https://api.app.test/v1/invoices/inv_9911?token=supersecret_query",
                "method": "GET",
                "victim_subject": {"role": "victim", "subject_digest": "subj_v1"},
                "attacker_subject": {"role": "attacker", "subject_digest": "subj_a1"},
                "responses": {
                    "victim": {
                        "status": 200,
                        "body": '{"iban_last4":"7788","note":"Private Tax Doc"}',
                    },
                    "attacker": {
                        "status": 200,
                        "body": '{"iban_last4":"7788","note":"Private Tax Doc"}',
                    },
                    "anonymous": {"status": 401, "body": '{"error":"unauth"}'},
                },
            }
        ]
    }
    report = AuthzVerifier().verify_trace_bundle(bundle)
    assert report["verdict_counts"] == {"confirmed_bola": 1}
    assert report["findings"][0]["proof_tier"] == "tier3_three_view_singleton"
    dumped = json.dumps(report)
    assert "supersecret_query" not in dumped
    assert "Private Tax Doc" not in dumped


def test_live_24_scenario_ablation_benchmark_and_cli(tmp_path: Path) -> None:
    report = run_ablation_benchmark()
    assert report["total_scenarios"] == 24
    summary = report["summary"]

    csni = summary["VIPER-AuthZ-CSNI"]
    assert csni["tp"] == 11
    assert csni["fp"] == 0
    assert csni["tn"] == 7
    assert csni["fn"] == 0
    assert csni["abstained_on_pos"] == 0
    assert csni["abstained_on_neg"] == 6
    assert csni["precision"] == 1.0
    assert csni["recall"] == 1.0
    assert csni["f1"] == 1.0
    assert csni["fpr"] == 0.0
    assert csni["exact_lattice_matches"] == 24

    # Verify every write scenario verified full post-test rollback cleanup
    write_cases = [c for c in report["cases"] if "cleanup_verified" in c]
    assert len(write_cases) == 3
    assert all(c["cleanup_verified"] is True for c in write_cases)

    # Prove measurable superiority over every baseline
    assert csni["f1"] > summary["Naive-200"]["f1"]
    assert csni["f1"] > summary["Similarity-70%"]["f1"]
    assert csni["f1"] > summary["VIPER-v1-Heuristic"]["f1"]
    assert csni["fpr"] < summary["Naive-200"]["fpr"]
    assert csni["fpr"] < summary["Similarity-70%"]["fpr"]
    assert csni["recall"] > summary["VIPER-v1-Heuristic"]["recall"]

    env = {"PYTHONPATH": "src", "PATH": "/usr/bin:/bin"}
    proc = subprocess.run(
        [sys.executable, "-m", "viper_authz.cli", "benchmark", "--json"],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    parsed = json.loads(proc.stdout)
    assert parsed["summary"]["VIPER-AuthZ-CSNI"]["exact_lattice_matches"] == 24

    # Exercise graph-from-openapi CLI end-to-end
    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(
        json.dumps(
            {
                "openapi": "3.0.1",
                "servers": [{"url": "https://api.cli.test"}],
                "paths": {
                    "/items": {"post": {"security": [{"bearerAuth": []}]}},
                    "/items/{id}": {"get": {"security": [{"bearerAuth": []}]}},
                },
            }
        ),
        encoding="utf-8",
    )
    oa_proc = subprocess.run(
        [sys.executable, "-m", "viper_authz.cli", "graph-from-openapi", str(spec_file)],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    oa_out = json.loads(oa_proc.stdout)
    assert len(oa_out["operations"]) == 2
    assert len(oa_out["hypotheses"]) == 1

    # Exercise graph-from-har --synthesize-edges CLI end-to-end
    har_file = tmp_path / "trace.har"
    har_file.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {"method": "POST", "url": "https://api.cli.test/docs"},
                            "response": {
                                "status": 201,
                                "content": {"text": '{"doc_id":"doc_cli_8812"}'},
                            },
                        },
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://api.cli.test/docs/doc_cli_8812",
                            },
                            "response": {"status": 200, "content": {"text": "{}"}},
                        },
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    har_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "viper_authz.cli",
            "graph-from-har",
            "--synthesize-edges",
            str(har_file),
        ],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    har_out = json.loads(har_proc.stdout)
    assert len(har_out["operations"]) == 2
    assert len(har_out["hypotheses"]) == 1
    assert "doc_cli_8812" not in har_proc.stdout
