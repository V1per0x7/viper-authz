"""Standalone False-Positive Stress Suite benchmark over live loopback HTTP.

Exercises 12 non-vulnerable edge cases that trigger false positives on naive
status-code and body-similarity scanners (rotating request IDs/nonces,
paginated global vs self-scoped envelopes, nested ACL collaborations, GraphQL
HTTP 200 auth denials, CDN shared caches, SPA HTML shells, and silent no-op writes).
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import uuid
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _harness import (
    ExternalCaseResult,
    evaluate_read_case,
    evaluate_write_case,
    print_summary_and_cases,
    summarize_cases,
)
from viper_authz.contracts import (
    ActorRole,
    AuthorizationAxis,
    ExactReplayRequest,
    ScopePolicy,
    SubjectContext,
    Verdict,
)
from viper_authz.replay import ExactReplayExecutor


class _StressState:
    def __init__(self) -> None:
        self.alice_display = "Alice Display"
        self.bob_display = "Bob Display"
        self.alice_note = "alice-private-note"


def _make_handler(state: _StressState) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _caller(self) -> str:
            auth = self.headers.get("Authorization", "")
            if auth == "Bearer tok-alice":
                return "alice"
            if auth == "Bearer tok-bob":
                return "bob"
            return "anon"

        def _read_body(self) -> dict[str, Any]:
            n = int(self.headers.get("Content-Length", "0") or 0)
            if n <= 0:
                return {}
            try:
                loaded = json.loads(self.rfile.read(n).decode("utf-8"))
                return loaded if isinstance(loaded, dict) else {}
            except ValueError:
                return {}

        def _send_json(
            self, status: int, payload: Any, *, extra_headers: dict[str, str] | None = None
        ) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            who = self._caller()
            path = self.path.split("?", 1)[0]
            noise = {
                "request_id": f"req-{uuid.uuid4().hex}",
                "trace_id": f"tr-{uuid.uuid4().hex[:12]}",
                "timestamp": "2026-12-14T15:00:00Z",
                "nonce": uuid.uuid4().hex[:8],
            }

            if path == "/v1/catalog":
                self._send_json(
                    200,
                    {
                        **noise,
                        "items": [
                            {"sku": "WIDGET-1", "title": "Standard Widget", "price": 19.99},
                            {"sku": "WIDGET-2", "title": "Pro Widget", "price": 49.99},
                        ],
                    },
                )
                return

            if path.startswith("/v1/me/"):
                if who == "anon":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if who == "alice":
                    self._send_json(
                        200,
                        {
                            **noise,
                            "username": "alice",
                            "email": "alice@corp.test",
                            "secret_tag": "alice-tag-991",
                        },
                        extra_headers={"ETag": f'"{uuid.uuid4().hex[:8]}"'},
                    )
                else:
                    self._send_json(
                        200,
                        {
                            **noise,
                            "username": "bob",
                            "email": "bob@corp.test",
                            "secret_tag": "bob-tag-772",
                        },
                        extra_headers={"ETag": f'"{uuid.uuid4().hex[:8]}"'},
                    )
                return

            if path == "/v1/feed":
                if who == "anon":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(
                    200,
                    {
                        **noise,
                        "page": 1,
                        "limit": 20,
                        "total": 2,
                        "data": [
                            {"post_id": "p-101", "title": "Release 0.4 notes"},
                            {"post_id": "p-102", "title": "Maintenance schedule"},
                        ],
                    },
                )
                return

            if path == "/v1/invoices":
                if who == "anon":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                row = (
                    {"invoice_id": "inv-alice-881", "owner": "alice", "amount": 120.5}
                    if who == "alice"
                    else {"invoice_id": "inv-bob-442", "owner": "bob", "amount": 85.0}
                )
                self._send_json(200, {**noise, "page": 1, "limit": 20, "total": 1, "data": [row]})
                return

            if path == "/v1/profiles/alice":
                self._send_json(
                    200,
                    {
                        "username": "alice",
                        "bio": "Maintains open-source security tools",
                        "avatar": "https://cdn.example.test/avatars/alice.png",
                    },
                )
                return

            if path == "/v1/projects/proj_99":
                if who == "anon":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(
                    200,
                    {
                        "id": "proj_99",
                        "title": "Security Audit 2026",
                        "owner": "alice",
                        "permissions": {"editors": ["bob"], "viewers": ["charlie"]},
                    },
                )
                return

            if path == "/v1/edge/config":
                if who == "anon":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(
                    200,
                    {"tenant": "shared-edge", "feature_flag": "beta-grid"},
                    extra_headers={"Cache-Control": "public, max-age=120", "Age": "45"},
                )
                return

            if path == "/v1/admin/panel":
                html = b"<!doctype html><html><body><div id=\"app\">Loading...</div></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/v1/tenants/t1/keys":
                if who == "alice":
                    self._send_json(200, {"key_id": "k_live_9911", "tenant_id": "t1"})
                else:
                    self._send_json(403, {"error": "access denied"})
                return

            if path == "/v1/settings/alice":
                self._send_json(200, {"username": "alice", "display_name": state.alice_display})
                return

            if path == "/v1/settings/bob":
                self._send_json(200, {"username": "bob", "display_name": state.bob_display})
                return

            if path == "/v1/notes/alice":
                self._send_json(200, {"owner": "alice", "note": state.alice_note})
                return

            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            who = self._caller()
            path = self.path.split("?", 1)[0]
            if path == "/graphql":
                if who == "alice":
                    self._send_json(200, {"data": {"adminReport": {"revenue": 918273}}})
                else:
                    self._send_json(
                        200,
                        {
                            "data": {"adminReport": None},
                            "errors": [{"message": "Forbidden: insufficient permission"}],
                        },
                    )
                return
            self._send_json(404, {"error": "not found"})

        def do_PATCH(self) -> None:
            who = self._caller()
            body = self._read_body()
            if who == "alice":
                state.alice_display = str(body.get("display_name") or state.alice_display)
                self._send_json(200, {"username": "alice", "display_name": state.alice_display})
            elif who == "bob":
                state.bob_display = str(body.get("display_name") or state.bob_display)
                self._send_json(200, {"username": "bob", "display_name": state.bob_display})
            else:
                self._send_json(401, {"error": "unauthorized"})

        def do_PUT(self) -> None:
            who = self._caller()
            _ = self._read_body()
            if who == "anon":
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(202, {"status": "ok", "accepted": True})

    return _Handler


def run_fp_stress_benchmark() -> dict[str, Any]:
    """Run all 12 adversarial false-positive traps on a live loopback HTTP server."""
    state = _StressState()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    alice = SubjectContext(
        role=ActorRole.VICTIM,
        subject_digest="subj_alice",
        principal_ids=("alice",),
        token="tok-alice",
    )
    bob = SubjectContext(
        role=ActorRole.ATTACKER, subject_digest="subj_bob", principal_ids=("bob",), token="tok-bob"
    )
    anon = SubjectContext(role=ActorRole.ANONYMOUS, subject_digest="subj_anon")

    executor = ExactReplayExecutor(
        scope=ScopePolicy(allow_loopback=True, allow_state_changing_methods=True),
        timeout_seconds=5.0,
    )
    req_count = 0

    def send(req: ExactReplayRequest, ctx: SubjectContext) -> Any:
        nonlocal req_count
        req_count += 1
        return executor.send(req, subject=ctx)

    cases: list[ExternalCaseResult] = []
    try:
        read_defs: list[
            tuple[
                str,
                str,
                AuthorizationAxis,
                Verdict,
                ExactReplayRequest,
                ExactReplayRequest | None,
            ]
        ] = [
            (
                "fp-catalog-rotating-noise",
                "GET /v1/catalog",
                AuthorizationAxis.HORIZONTAL,
                Verdict.PUBLIC_BY_DESIGN,
                ExactReplayRequest("GET", f"{base}/v1/catalog"),
                ExactReplayRequest("GET", f"{base}/v1/catalog"),
            ),
            (
                "fp-self-scoped-nonce-etag",
                "GET /v1/me/{id}",
                AuthorizationAxis.HORIZONTAL,
                Verdict.NON_VULNERABLE_SELF_SCOPED,
                ExactReplayRequest("GET", f"{base}/v1/me/alice"),
                ExactReplayRequest("GET", f"{base}/v1/me/bob"),
            ),
            (
                "fp-paginated-global-feed",
                "GET /v1/feed?page=1",
                AuthorizationAxis.HORIZONTAL,
                Verdict.BLOCKED_MISSING_FACT,
                ExactReplayRequest("GET", f"{base}/v1/feed?page=1"),
                ExactReplayRequest("GET", f"{base}/v1/feed?page=1"),
            ),
            (
                "fp-paginated-self-invoices",
                "GET /v1/invoices?page=1",
                AuthorizationAxis.HORIZONTAL,
                Verdict.NON_VULNERABLE_SELF_SCOPED,
                ExactReplayRequest("GET", f"{base}/v1/invoices?page=1&owner=alice"),
                ExactReplayRequest("GET", f"{base}/v1/invoices?page=1&owner=bob"),
            ),
            (
                "fp-shared-public-profile",
                "GET /v1/profiles/{username}",
                AuthorizationAxis.HORIZONTAL,
                Verdict.PUBLIC_BY_DESIGN,
                ExactReplayRequest("GET", f"{base}/v1/profiles/alice"),
                None,
            ),
            (
                "fp-collaborative-nested-acl",
                "GET /v1/projects/{id}",
                AuthorizationAxis.HORIZONTAL,
                Verdict.SHARED_COLLABORATIVE,
                ExactReplayRequest("GET", f"{base}/v1/projects/proj_99"),
                None,
            ),
            (
                "fp-graphql-200-auth-denied",
                "POST /graphql (adminReport)",
                AuthorizationAxis.VERTICAL,
                Verdict.NON_VULNERABLE_ENFORCED,
                ExactReplayRequest("POST", f"{base}/graphql", body="{}"),
                None,
            ),
            (
                "fp-cdn-shared-cache",
                "GET /v1/edge/config",
                AuthorizationAxis.HORIZONTAL,
                Verdict.UNRESOLVED_SHARED_CACHE,
                ExactReplayRequest("GET", f"{base}/v1/edge/config"),
                None,
            ),
            (
                "fp-spa-html-fallback",
                "GET /v1/admin/panel",
                AuthorizationAxis.VERTICAL,
                Verdict.BLOCKED_MISSING_FACT,
                ExactReplayRequest("GET", f"{base}/v1/admin/panel"),
                None,
            ),
            (
                "fp-enforced-403-keys",
                "GET /v1/tenants/{id}/keys",
                AuthorizationAxis.HORIZONTAL,
                Verdict.NON_VULNERABLE_ENFORCED,
                ExactReplayRequest("GET", f"{base}/v1/tenants/t1/keys"),
                None,
            ),
        ]

        for cid, ep, axis, expected, req, peer_req in read_defs:
            cases.append(
                evaluate_read_case(
                    mode="fp_stress",
                    case_id=cid,
                    endpoint=ep,
                    axis=axis,
                    expected_vulnerable=False,
                    expected_verdict=expected,
                    victim_ctx=alice,
                    attacker_ctx=bob,
                    victim_resp=send(req, alice),
                    attacker_resp=send(req, bob),
                    anon_resp=send(req, anon),
                    peer_self_resp=send(peer_req, bob) if peer_req else None,
                )
            )

        # 11. Self-scoped PATCH write returning 200
        a_pre = send(ExactReplayRequest("GET", f"{base}/v1/settings/alice"), alice)
        b_pre = send(ExactReplayRequest("GET", f"{base}/v1/settings/bob"), bob)
        canary_disp = "CanaryBobDisplay991"
        w_self_resp = send(
            ExactReplayRequest(
                "PATCH",
                f"{base}/v1/settings/alice",
                body=json.dumps({"display_name": canary_disp}),
                content_type="application/json",
            ),
            bob,
        )
        a_post = send(ExactReplayRequest("GET", f"{base}/v1/settings/alice"), alice)
        b_post = send(ExactReplayRequest("GET", f"{base}/v1/settings/bob"), bob)
        send(
            ExactReplayRequest(
                "PATCH",
                f"{base}/v1/settings/bob",
                body=json.dumps({"display_name": "Bob Display"}),
                content_type="application/json",
            ),
            bob,
        )
        b_after = send(ExactReplayRequest("GET", f"{base}/v1/settings/bob"), bob)
        cases.append(
            evaluate_write_case(
                mode="fp_stress",
                case_id="fp-self-scoped-patch-write",
                endpoint="PATCH /v1/settings/{username}",
                expected_vulnerable=False,
                expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
                victim_ctx=alice,
                attacker_ctx=bob,
                victim_pre=a_pre,
                attacker_write=w_self_resp,
                victim_post=a_post,
                peer_pre=b_pre,
                peer_post=b_post,
                canary_value=canary_disp,
                cleanup_verified=canary_disp not in b_after.body,
            )
        )

        # 12. Silent 202 no-op write
        n_pre = send(ExactReplayRequest("GET", f"{base}/v1/notes/alice"), alice)
        w_noop_resp = send(
            ExactReplayRequest(
                "PUT",
                f"{base}/v1/notes/alice",
                body=json.dumps({"note": "CanaryNoop992"}),
                content_type="application/json",
            ),
            bob,
        )
        n_post = send(ExactReplayRequest("GET", f"{base}/v1/notes/alice"), alice)
        cases.append(
            evaluate_write_case(
                mode="fp_stress",
                case_id="fp-silent-202-noop-write",
                endpoint="PUT /v1/notes/{id}",
                expected_vulnerable=False,
                expected_verdict=Verdict.NON_VULNERABLE_ENFORCED,
                victim_ctx=alice,
                attacker_ctx=bob,
                victim_pre=n_pre,
                attacker_write=w_noop_resp,
                victim_post=n_post,
                canary_value="CanaryNoop992",
                cleanup_verified=True,
            )
        )
    finally:
        srv.shutdown()
        srv.server_close()

    return {
        "target": "False-Positive Stress Suite (12 non-vulnerable decoys)",
        "total_cases": len(cases),
        "total_http_requests": req_count,
        "all_cleanups_verified": all(
            c.cleanup_verified is True for c in cases if c.cleanup_verified is not None
        ),
        "summary_combined": summarize_cases(cases),
        "cases": [asdict(c) for c in cases],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="False-Positive Stress Suite benchmark")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    report = run_fp_stress_benchmark()
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print_summary_and_cases(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
