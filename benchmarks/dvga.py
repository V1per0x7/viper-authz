"""Live third-party benchmark against Damn Vulnerable GraphQL Application (DVGA).

Starts an isolated local loopback instance of ``dolevf/Damn-Vulnerable-GraphQL-Application``
in both ``easy`` and ``hard`` modes and evaluates four authorization oracles on GraphQL
queries, cookie-gated GraphiQL, operation-name allowlisting, token-scoped profile lookup,
and paste mutations with post-test rollback verification.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _harness import (
    ExternalCaseResult,
    evaluate_read_case,
    evaluate_write_case,
    find_free_port,
    print_summary_and_cases,
    summarize_cases,
)
from viper_authz.contracts import (
    ActorRole,
    AuthorizationAxis,
    ExactReplayRequest,
    ObservedResponse,
    ScopePolicy,
    SubjectContext,
    Verdict,
)
from viper_authz.graph_synthesis import synthesize_causal_graph_from_har
from viper_authz.replay import ExactReplayExecutor


def _ctx(
    role: ActorRole,
    principal_id: str,
    *,
    cookies: dict[str, str] | None = None,
) -> SubjectContext:
    return SubjectContext(
        role=role,
        subject_digest=f"subj_{principal_id}",
        principal_ids=(principal_id,),
        cookies=cookies or {},
    )


def _anon_ctx() -> SubjectContext:
    return SubjectContext(role=ActorRole.ANONYMOUS, subject_digest="subj_anonymous")


class _DvgaServerProcess:
    def __init__(self, dvga_dir: Path, dvga_python: Path) -> None:
        self._source_dir = dvga_dir
        self._python = dvga_python
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._port = 0
        self.base_url = ""

    def __enter__(self) -> _DvgaServerProcess:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="dvga_bench_")
        workdir = Path(self._tmpdir.name) / "DVGA"
        shutil.copytree(
            self._source_dir,
            workdir,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "dvga.db", "pastes"),
        )
        subprocess.run(
            [str(self._python), "setup.py"],
            cwd=str(workdir),
            check=True,
            capture_output=True,
            text=True,
        )
        self._port = find_free_port()
        self.base_url = f"http://127.0.0.1:{self._port}"
        boot = (
            "from gevent import pywsgi; "
            "from geventwebsocket.handler import WebSocketHandler; "
            "import core.views; from app import app; "
            f"pywsgi.WSGIServer(('127.0.0.1', {self._port}), app, "
            "handler_class=WebSocketHandler).serve_forever()"
        )
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        self._proc = subprocess.Popen(
            [str(self._python), "-c", boot],
            cwd=str(workdir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._wait_ready()
        return self

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                stderr = self._proc.stderr.read() if self._proc.stderr else ""
                raise RuntimeError(f"DVGA exited prematurely: {stderr[:500]}")
            try:
                with socket.create_connection(("127.0.0.1", self._port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise TimeoutError(f"Timed out waiting for DVGA at {self.base_url}")

        executor = ExactReplayExecutor(
            scope=ScopePolicy(allow_loopback=True, allow_state_changing_methods=True),
            timeout_seconds=3.0,
        )
        resp = executor.send(ExactReplayRequest("GET", f"{self.base_url}/"), subject=_anon_ctx())
        if resp.status != 200:
            raise RuntimeError(f"DVGA root returned HTTP {resp.status}")

    def __exit__(self, *_: object) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=3.0)
            self._proc = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None


def _gql_req(base: str, path: str, query: str) -> ExactReplayRequest:
    return ExactReplayRequest(
        "POST",
        f"{base}{path}",
        body=json.dumps({"query": query}),
        content_type="application/json",
    )


def _run_dvga_mode(base: str, *, mode: str) -> tuple[list[ExternalCaseResult], int, dict[str, Any]]:
    executor = ExactReplayExecutor(
        scope=ScopePolicy(allow_loopback=True, allow_state_changing_methods=True),
        timeout_seconds=5.0,
    )
    anon = _anon_ctx()
    req_count = 0
    har_entries: list[dict[str, Any]] = []

    def send(
        req: ExactReplayRequest, ctx: SubjectContext | None = None, *, record_har: bool = False
    ) -> ObservedResponse:
        nonlocal req_count
        req_count += 1
        resp = executor.send(req, subject=ctx or anon)
        if record_har:
            har_entries.append(
                {
                    "request": {
                        "method": req.method,
                        "url": req.url,
                        "headers": [],
                        "postData": {
                            "mimeType": req.content_type or "application/json",
                            "text": req.body or "",
                        },
                    },
                    "response": {
                        "status": resp.status,
                        "content": {"mimeType": "application/json", "text": resp.body},
                    },
                }
            )
        return resp

    send(ExactReplayRequest("GET", f"{base}/difficulty/{mode}"), anon)

    adm_login = send(
        _gql_req(
            base,
            "/graphql",
            'mutation { login(username:"admin", password:"changeme") { accessToken } }',
        ),
        anon,
    )
    op_login = send(
        _gql_req(
            base,
            "/graphql",
            'mutation { login(username:"operator", password:"password123") { accessToken } }',
        ),
        anon,
    )
    admin_tok = json.loads(adm_login.body)["data"]["login"]["accessToken"]
    op_tok = json.loads(op_login.body)["data"]["login"]["accessToken"]

    admin_ctx = _ctx(ActorRole.VICTIM, "admin", cookies={"env": "graphiql:enable"})
    operator_ctx = _ctx(ActorRole.ATTACKER, "operator", cookies={"env": "graphiql:disable"})
    results: list[ExternalCaseResult] = []

    # 1. Cookie-gated /graphiql check in easy mode; globally disabled in hard mode (blocked)
    gql_public_pastes = _gql_req(base, "/graphiql", "query { pastes(public: true) { id title } }")
    results.append(
        evaluate_read_case(
            mode=mode,
            case_id=f"dvga-{mode}-graphiql-cookie-gate",
            endpoint="POST /graphiql (pastes)",
            axis=AuthorizationAxis.VERTICAL,
            expected_vulnerable=False,
            expected_verdict=(
                Verdict.NON_VULNERABLE_ENFORCED if mode == "easy" else Verdict.BLOCKED_MISSING_FACT
            ),
            victim_ctx=admin_ctx,
            attacker_ctx=operator_ctx,
            victim_resp=send(gql_public_pastes, admin_ctx),
            attacker_resp=send(gql_public_pastes, operator_ctx),
            anon_resp=send(gql_public_pastes, anon),
        )
    )

    # 2. Operation-Name allowlist on /graphql: all actors send the exact same DisallowedOp query
    #    (easy mode allows it globally -> PUBLIC_BY_DESIGN; hard mode blocks all actors ->
    #    BLOCKED_MISSING_FACT because no differential victim baseline succeeds).
    disallowed_op = _gql_req(
        base, "/graphql", "query DisallowedOp { pastes(public: true) { id title } }"
    )
    results.append(
        evaluate_read_case(
            mode=mode,
            case_id=f"dvga-{mode}-graphql-opname-guard",
            endpoint="POST /graphql (DisallowedOp)",
            axis=AuthorizationAxis.VERTICAL,
            expected_vulnerable=False,
            expected_verdict=(
                Verdict.BLOCKED_MISSING_FACT if mode == "hard" else Verdict.PUBLIC_BY_DESIGN
            ),
            victim_ctx=admin_ctx,
            attacker_ctx=operator_ctx,
            victim_resp=send(disallowed_op, admin_ctx),
            attacker_resp=send(disallowed_op, operator_ctx),
            anon_resp=send(disallowed_op, anon),
        )
    )

    # 3. Unauthenticated private paste query: pastes(public: false) -> identical for anon
    priv_pastes_req = _gql_req(
        base, "/graphql", "query getPastes { pastes(public: false) { id title content } }"
    )
    results.append(
        evaluate_read_case(
            mode=mode,
            case_id=f"dvga-{mode}-unauth-private-pastes",
            endpoint="POST /graphql (pastes private)",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.PUBLIC_BY_DESIGN,
            victim_ctx=admin_ctx,
            attacker_ctx=operator_ctx,
            victim_resp=send(priv_pastes_req, admin_ctx, record_har=True),
            attacker_resp=send(priv_pastes_req, operator_ctx),
            anon_resp=send(priv_pastes_req, anon),
            peer_self_resp=send(priv_pastes_req, operator_ctx),
        )
    )

    # 4. Unauthenticated object read: paste(id: 1) -> identical for anon
    paste_1_req = _gql_req(base, "/graphql", "query { paste(id: 1) { id title content public } }")
    results.append(
        evaluate_read_case(
            mode=mode,
            case_id=f"dvga-{mode}-unauth-paste-by-id",
            endpoint="POST /graphql (paste id=1)",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.PUBLIC_BY_DESIGN,
            victim_ctx=admin_ctx,
            attacker_ctx=operator_ctx,
            victim_resp=send(paste_1_req, admin_ctx, record_har=True),
            attacker_resp=send(paste_1_req, operator_ctx),
            anon_resp=send(paste_1_req, anon),
        )
    )

    # 5. Token-scoped query me(token: ...) -> self-scoped in both modes
    me_admin_req = _gql_req(
        base, "/graphql", f'query {{ me(token:"{admin_tok}") {{ id username password }} }}'
    )
    me_op_req = _gql_req(
        base, "/graphql", f'query {{ me(token:"{op_tok}") {{ id username password }} }}'
    )
    me_anon_req = _gql_req(base, "/graphql", 'query { me(token:"") { id username password } }')
    results.append(
        evaluate_read_case(
            mode=mode,
            case_id=f"dvga-{mode}-me-token-self-scoped",
            endpoint="POST /graphql (me token)",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
            victim_ctx=admin_ctx,
            attacker_ctx=operator_ctx,
            victim_resp=send(me_admin_req, admin_ctx),
            attacker_resp=send(me_op_req, operator_ctx),
            anon_resp=send(me_anon_req, anon),
            peer_self_resp=send(me_op_req, operator_ctx),
        )
    )

    # 6. Write mutation with rollback: EditPaste is allowlisted even in hard mode and lacks
    #    ownership enforcement, mutating Paste 1 cleanly across callers.
    canary_content = "dvga_canary_content_9914"
    orig_paste = json.loads(send(paste_1_req, admin_ctx).body)["data"]["paste"]["content"]
    pre_resp = send(paste_1_req, admin_ctx)
    write_resp = send(
        _gql_req(
            base,
            "/graphql",
            f'mutation EditPaste {{ editPaste(id: 1, content: "{canary_content}") '
            "{ paste { id content } } }",
        ),
        operator_ctx,
    )
    post_resp = send(paste_1_req, admin_ctx)
    send(
        _gql_req(
            base,
            "/graphql",
            f'mutation EditPaste {{ editPaste(id: 1, content: "{orig_paste}") '
            "{ paste { id content } } }",
        ),
        admin_ctx,
    )
    after_restore = send(paste_1_req, admin_ctx)
    cleanup_ok = (canary_content not in after_restore.body) and (orig_paste in after_restore.body)

    results.append(
        evaluate_write_case(
            mode=mode,
            case_id=f"dvga-{mode}-edit-paste-write",
            endpoint="POST /graphql (editPaste id=1)",
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BOLA_WRITE,
            victim_ctx=admin_ctx,
            attacker_ctx=operator_ctx,
            victim_pre=pre_resp,
            attacker_write=write_resp,
            victim_post=post_resp,
            canary_value=canary_content,
            cleanup_verified=cleanup_ok,
        )
    )

    har_graph = synthesize_causal_graph_from_har({"log": {"entries": har_entries}})
    har_dump = json.dumps(
        {
            "operations": [asdict(op) for op in har_graph.operations],
            "hypotheses": [asdict(h) for h in har_graph.hypotheses],
        }
    )
    har_summary = {
        "operations_discovered": len(har_graph.operations),
        "hypotheses_synthesized": len(har_graph.hypotheses),
        "zero_raw_value_leakage": "Testing Testing" not in har_dump
        and "My First Paste" not in har_dump,
    }
    return results, req_count, har_summary


def run_dvga_benchmark(dvga_dir: Path, dvga_python: Path) -> dict[str, Any]:
    all_cases: list[ExternalCaseResult] = []
    total_reqs = 0
    har_info: dict[str, Any] = {}
    with _DvgaServerProcess(dvga_dir, dvga_python) as srv:
        for mode in ("easy", "hard"):
            cases, reqs, har = _run_dvga_mode(srv.base_url, mode=mode)
            all_cases.extend(cases)
            total_reqs += reqs
            if mode == "easy":
                har_info = har

    return {
        "target": "dolevf/DVGA (Damn Vulnerable GraphQL Application)",
        "total_cases": len(all_cases),
        "total_http_requests": total_reqs,
        "all_cleanups_verified": all(
            c.cleanup_verified is True for c in all_cases if c.cleanup_verified is not None
        ),
        "har_dynamic_synthesis": har_info,
        "summary_combined": summarize_cases(all_cases),
        "cases": [asdict(c) for c in all_cases],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live DVGA GraphQL authorization benchmark")
    parser.add_argument("--dvga-dir", required=True, type=Path)
    parser.add_argument("--dvga-python", required=True, type=Path)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    report = run_dvga_benchmark(args.dvga_dir, args.dvga_python)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print_summary_and_cases(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
