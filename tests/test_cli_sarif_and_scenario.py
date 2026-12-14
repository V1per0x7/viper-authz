"""Tests for leaked-path diffs, SARIF export, live YAML/JSON scenarios, check CLI, and FP stress."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from viper_authz.contracts import (
    ActorRole,
    AuthorizationAxis,
    ObservedResponse,
    SubjectContext,
    Verdict,
)
from viper_authz.oracle import CSNIOracle
from viper_authz.privacy import format_json_path, mask_witness_preview
from viper_authz.replay import ExactReplayUnavailable
from viper_authz.sarif import findings_to_sarif
from viper_authz.scenario import parse_locus, parse_scenario_text, run_live_scenario_file


def test_json_path_formatting_and_witness_masking() -> None:
    assert format_json_path(("data", "order", 0, "shipping_address")) == (
        "$.data.order[0].shipping_address"
    )
    assert format_json_path(("weird key",)) == '$["weird key"]'
    assert format_json_path(()) == "$"

    assert mask_witness_preview("4821") == "****"
    assert mask_witness_preview("308 Negra Arroyo Lane") == "30***ne"
    assert mask_witness_preview("alice@example.test") == "a***@example.test"
    jwt_val = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.abcdef1234567890"
    assert "[REDACTED_JWT]" in mask_witness_preview(jwt_val)


def test_structured_leaked_witnesses_in_oracle_and_sarif() -> None:
    victim = SubjectContext(ActorRole.VICTIM, "subj_victim", principal_ids=("uid_victim",))
    attacker = SubjectContext(ActorRole.ATTACKER, "subj_attacker", principal_ids=("uid_attacker",))

    ev = CSNIOracle().evaluate(
        axis=AuthorizationAxis.HORIZONTAL,
        victim_ctx=victim,
        attacker_ctx=attacker,
        victim_resp=ObservedResponse(
            ActorRole.VICTIM,
            200,
            body=json.dumps({"data": {"order": {"shipping_address": "742 Evergreen Terrace"}}}),
        ),
        attacker_resp=ObservedResponse(
            ActorRole.ATTACKER,
            200,
            body=json.dumps({"data": {"order": {"shipping_address": "742 Evergreen Terrace"}}}),
        ),
        anon_resp=ObservedResponse(ActorRole.ANONYMOUS, 401, body='{"error":"denied"}'),
    )
    assert ev.verdict == Verdict.CONFIRMED_BOLA
    assert len(ev.leaked_witnesses) == 1
    lw = ev.leaked_witnesses[0]
    assert lw.json_path == "$.data.order.shipping_address"
    assert lw.redacted_value == "74***ce"
    assert "Evergreen" not in lw.redacted_value
    assert lw.digest.startswith("hmac-sha256:")

    sarif = findings_to_sarif(
        [
            {
                "case_id": "ord-1",
                "method": "GET",
                "endpoint_template": "https://api.test/orders/{id}",
                "axis": "horizontal",
                "verdict": "confirmed_bola",
                "reason": ev.reason,
                "proof_tier": ev.proof_tier.value,
                "leakage_ratio": ev.leakage_ratio,
                "structural_congruence": ev.structural_congruence,
                "matched_witness_digests": list(ev.matched_witness_digests),
                "leaked_witnesses": [
                    {
                        "json_path": lw.json_path,
                        "redacted_value": lw.redacted_value,
                        "digest": lw.digest,
                    }
                ],
            }
        ]
    )
    assert sarif["version"] == "2.1.0"
    res = sarif["runs"][0]["results"]
    assert len(res) == 1
    assert res[0]["ruleId"] == "VIPER-BOLA-READ"
    assert res[0]["properties"]["leaked_paths"] == ["$.data.order.shipping_address"]


def test_yaml_parser_and_locus_parser() -> None:
    yml = """
scope:
  allowed_hosts:
    - 127.0.0.1
  allow_state_changing_methods: true
subjects:
  victim:
    token: ${TEST_V_TOK}
    headers:
      X-Tenant-ID: t1
scenarios:
  - case_id: read-1
    axis: horizontal
    consumer:
      method: GET
      url: http://127.0.0.1:8080/orders/1
"""
    parsed = parse_scenario_text(yml)
    assert parsed["scope"]["allow_state_changing_methods"] is True
    assert parsed["subjects"]["victim"]["headers"]["X-Tenant-ID"] == "t1"
    assert parsed["scenarios"][0]["consumer"]["method"] == "GET"

    loc_p = parse_locus("path:2")
    assert loc_p.location == "path" and loc_p.path == (2,)
    loc_q = parse_locus("query:order_id")
    assert loc_q.location == "query" and loc_q.path == ("order_id",)
    loc_j = parse_locus("json:data.order.id")
    assert loc_j.location == "json" and loc_j.path == ("data", "order", "id")


def _start_demo_api() -> tuple[ThreadingHTTPServer, str, dict[str, str]]:
    state = {"secret_note": "Victim Private Note 9182"}

    class _Demo(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, code: int, body: Any, hdrs: dict[str, str] | None = None) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (hdrs or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            if self.path == "/login":
                u = body.get("user")
                self._send(
                    200,
                    {"auth": {"token": f"jwt-{u}"}},
                    hdrs={"Set-Cookie": f"sid=cook-{u}; HttpOnly"},
                )
                return
            if self.path == "/api/orders":
                auth = self.headers.get("Authorization", "")
                oid = "ord-alice-1" if "jwt-alice" in auth else "ord-bob-2"
                self._send(201, {"order": {"id": oid}})
                return
            self._send(404, {"error": "not found"})

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "")
            tenant = self.headers.get("X-Tenant-ID", "")
            if not auth or tenant not in {"tenant-a", "tenant-b"}:
                self._send(401, {"error": "unauthorized"})
                return
            if self.path == "/api/orders/ord-alice-1":
                self._send(
                    200,
                    {
                        "data": {
                            "order": {"shipping_address": "100 Main St Apt 4B", "id": "ord-alice-1"}
                        }
                    },
                )
                return
            if self.path == "/api/orders/ord-bob-2":
                self._send(
                    200,
                    {"data": {"order": {"shipping_address": "200 Oak Ave", "id": "ord-bob-2"}}},
                )
                return
            if self.path == "/api/notes/alice":
                self._send(200, {"owner": "alice", "note": state["secret_note"]})
                return
            self._send(404, {"error": "not found"})

        def do_PUT(self) -> None:
            auth = self.headers.get("Authorization", "")
            if not auth:
                self._send(401, {"error": "unauthorized"})
                return
            n = int(self.headers.get("Content-Length", "0") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            if self.path == "/api/notes/alice":
                state["secret_note"] = str(body.get("note") or state["secret_note"])
                self._send(200, {"owner": "alice", "note": state["secret_note"]})
                return
            self._send(404, {"error": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Demo)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}", state


def test_verify_live_cli_check_cli_and_sarif_e2e(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv, base, state = _start_demo_api()
    try:
        # 1. Fail-closed check for auth_command without --allow-auth-hooks
        hook_yml = tmp_path / "hook.yml"
        hook_yml.write_text(
            f"""
subjects:
  victim:
    auth_command: echo tok-v
  attacker:
    token: tok-a
scenarios:
  - case_id: s1
    consumer:
      method: GET
      url: {base}/api/orders/ord-alice-1
""",
            encoding="utf-8",
        )
        with pytest.raises(ExactReplayUnavailable, match="auth_command_requires_allow_auth_hooks"):
            run_live_scenario_file(hook_yml, allow_auth_hooks=False)

        # 2. Full YAML live scenario with login step, custom headers, read & write rollback
        monkeypatch.setenv("DEMO_TENANT_B", "tenant-b")
        scen_yml = tmp_path / "scenario.yml"
        scen_yml.write_text(
            f"""
scope:
  allowed_hosts:
    - 127.0.0.1
  allow_state_changing_methods: true
subjects:
  victim:
    principal_ids:
      - alice
    headers:
      X-Tenant-ID: tenant-a
    login:
      method: POST
      url: {base}/login
      token_path: $.auth.token
      body:
        user: alice
  attacker:
    principal_ids:
      - bob
    headers:
      X-Tenant-ID: ${{DEMO_TENANT_B}}
    login:
      method: POST
      url: {base}/login
      token_path: $.auth.token
      body:
        user: bob
scenarios:
  - case_id: demo-bola-read
    axis: horizontal
    producer:
      method: POST
      url: {base}/api/orders
      body: {{}}
    consumer:
      method: GET
      url: {base}/api/orders/ord-alice-1
    target_locus: path:2
  - case_id: demo-bola-write
    type: write
    canary: CanaryNote99123
    victim_read:
      method: GET
      url: {base}/api/notes/alice
    attacker_write:
      method: PUT
      url: {base}/api/notes/alice
      body:
        note: CanaryNote99123
    victim_restore:
      method: PUT
      url: {base}/api/notes/alice
      body:
        note: Victim Private Note 9182
""",
            encoding="utf-8",
        )
        sarif_out = tmp_path / "out.sarif"
        env = dict(os.environ, PYTHONPATH="src")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "viper_authz.cli",
                "verify-live",
                str(scen_yml),
                "--format",
                "sarif",
                "-o",
                str(sarif_out),
                "--fail-on-finding",
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        assert proc.returncode == 2
        sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
        rules = [r["ruleId"] for r in sarif_doc["runs"][0]["results"]]
        assert rules == ["VIPER-BOLA-READ", "VIPER-BOLA-WRITE"]
        assert "$.data.order.shipping_address" in (
            sarif_doc["runs"][0]["results"][0]["properties"]["leaked_paths"]
        )
        assert "100 Main St" not in sarif_out.read_text(encoding="utf-8")
        assert state["secret_note"] == "Victim Private Note 9182"

        # 3. Quick single-endpoint `check` CLI with text diff output
        chk = subprocess.run(
            [
                sys.executable,
                "-m",
                "viper_authz.cli",
                "check",
                "--url",
                f"{base}/api/orders/ord-alice-1",
                "--peer-url",
                f"{base}/api/orders/ord-bob-2",
                "--victim-auth",
                "Bearer jwt-alice",
                "--attacker-auth",
                "Bearer jwt-bob",
                "--victim-header",
                "X-Tenant-ID: tenant-a",
                "--attacker-header",
                "X-Tenant-ID: tenant-b",
                "--fail-on-finding",
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        assert chk.returncode == 2
        assert "confirmed_bola" in chk.stdout
        assert "$.data.order.shipping_address" in chk.stdout
        assert "100 Main St" not in chk.stdout

        # 4. Opt-in auth_command hook works when --allow-auth-hooks is passed
        monkeypatch.setenv("PYTHONPATH", "src")
        hook_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "viper_authz.cli",
                "verify-live",
                str(hook_yml),
                "--allow-auth-hooks",
            ],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        hook_rep = json.loads(hook_proc.stdout)
        assert hook_rep["total_cases"] == 1

        # 5. verify-bundle --format sarif end-to-end
        bundle_file = tmp_path / "bundle.json"
        bundle_file.write_text(
            json.dumps(
                {
                    "cases": [
                        {
                            "case_id": "b1",
                            "axis": "horizontal",
                            "endpoint": "https://api.test/users/42",
                            "method": "GET",
                            "responses": {
                                "victim": {
                                    "status": 200,
                                    "body": '{"secret":"Private Token 88"}',
                                },
                                "attacker": {
                                    "status": 200,
                                    "body": '{"secret":"Private Token 88"}',
                                },
                                "anonymous": {"status": 401, "body": "{}"},
                            },
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        bun_sarif = subprocess.run(
            [
                sys.executable,
                "-m",
                "viper_authz.cli",
                "verify-bundle",
                str(bundle_file),
                "--format",
                "sarif",
            ],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        bun_doc = json.loads(bun_sarif.stdout)
        assert bun_doc["runs"][0]["results"][0]["ruleId"] == "VIPER-BOLA-READ"
        assert "Private Token 88" not in bun_sarif.stdout
    finally:
        srv.shutdown()
        srv.server_close()


def test_fp_stress_suite_zero_false_positives() -> None:
    bench_dir = str(Path(__file__).resolve().parent.parent / "benchmarks")
    if bench_dir not in sys.path:
        sys.path.insert(0, bench_dir)
    from fp_stress import run_fp_stress_benchmark

    rep = run_fp_stress_benchmark()
    csni = rep["summary_combined"]["VIPER-AuthZ-CSNI"]
    assert rep["total_cases"] == 12
    assert rep["all_cleanups_verified"] is True
    assert csni["fp"] == 0
    assert csni["fpr"] == 0.0
    assert csni["exact_matches"] == 12
    assert csni["fpr"] < rep["summary_combined"]["Naive-200"]["fpr"]
    assert csni["fpr"] < rep["summary_combined"]["Similarity-70%"]["fpr"]
