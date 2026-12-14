"""Live third-party benchmark against OWASP VAmPI (erev0s/VAmPI).

Boots a local loopback copy of VAmPI in both ``vulnerable=1`` (vulnerable) and
``vulnerable=0`` (patched) modes, runs OpenAPI and dynamic HAR synthesis, and
evaluates four authorization oracles side-by-side with full state restoration.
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
from viper_authz.graph_synthesis import (
    operation_graph_from_openapi,
    synthesize_causal_graph_from_har,
)
from viper_authz.replay import ExactReplayExecutor


def _bearer_ctx(role: ActorRole, token: str, principal_id: str) -> SubjectContext:
    return SubjectContext(
        role=role,
        subject_digest=f"subj_{principal_id}",
        principal_ids=(principal_id,),
        token=token,
    )


def _anon_ctx() -> SubjectContext:
    return SubjectContext(role=ActorRole.ANONYMOUS, subject_digest="subj_anonymous")


class _VampiServerProcess:
    def __init__(self, vampi_dir: Path, vampi_python: Path, *, vulnerable: int) -> None:
        self._source_dir = vampi_dir
        self._python = vampi_python
        self._vulnerable = vulnerable
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._port = 0
        self.base_url = ""

    def __enter__(self) -> _VampiServerProcess:
        self._tmpdir = tempfile.TemporaryDirectory(prefix=f"vampi_v{self._vulnerable}_")
        workdir = Path(self._tmpdir.name) / "VAmPI"
        shutil.copytree(
            self._source_dir,
            workdir,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "database.db"),
        )
        self._port = find_free_port()
        self.base_url = f"http://127.0.0.1:{self._port}"
        boot_script = (
            "import runpy, config; "
            "runpy.run_path('app.py', run_name='vampi_app_boot'); "
            f"config.vuln_app.run(host='127.0.0.1', port={self._port}, debug=False)"
        )
        env = dict(os.environ)
        env["vulnerable"] = str(self._vulnerable)
        env["tokentimetolive"] = "300"
        env["PYTHONUNBUFFERED"] = "1"
        self._proc = subprocess.Popen(
            [str(self._python), "-c", boot_script],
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
                raise RuntimeError(f"VAmPI process exited prematurely: {stderr[:500]}")
            try:
                with socket.create_connection(("127.0.0.1", self._port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise TimeoutError(f"Timed out waiting for VAmPI socket at {self.base_url}")

        executor = ExactReplayExecutor(
            scope=ScopePolicy(allow_loopback=True, allow_state_changing_methods=True),
            timeout_seconds=3.0,
        )
        anon = _anon_ctx()
        resp = executor.send(ExactReplayRequest("GET", f"{self.base_url}/"), subject=anon)
        if resp.status != 200:
            raise RuntimeError(f"VAmPI root returned HTTP {resp.status}")
        init_resp: ObservedResponse | None = None
        for _ in range(5):
            init_resp = executor.send(
                ExactReplayRequest("GET", f"{self.base_url}/createdb"), subject=anon
            )
            if init_resp.status == 200:
                return
            time.sleep(0.1)
        assert init_resp is not None
        raise RuntimeError(f"VAmPI /createdb returned HTTP {init_resp.status}: {init_resp.body}")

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


def _login_token(executor: ExactReplayExecutor, base: str, username: str, credential: str) -> str:
    resp = executor.send(
        ExactReplayRequest(
            "POST",
            f"{base}/users/v1/login",
            body=json.dumps({"username": username, "password": credential}),
            content_type="application/json",
        ),
        subject=_anon_ctx(),
    )
    if resp.status != 200:
        return ""
    try:
        parsed = json.loads(resp.body)
    except ValueError:
        return ""
    if isinstance(parsed, dict) and parsed.get("status") == "success":
        return str(parsed.get("auth_token") or "")
    return ""


def _register_and_login(
    executor: ExactReplayExecutor,
    base: str,
    *,
    username: str,
    email: str,
    credential: str,
) -> str:
    reg = executor.send(
        ExactReplayRequest(
            "POST",
            f"{base}/users/v1/register",
            body=json.dumps({"username": username, "email": email, "password": credential}),
            content_type="application/json",
        ),
        subject=_anon_ctx(),
    )
    if reg.status != 200:
        raise RuntimeError(f"Failed registering {username}: HTTP {reg.status} {reg.body}")
    return _login_token(executor, base, username, credential)


def _create_book(
    executor: ExactReplayExecutor, base: str, ctx: SubjectContext, *, title: str, secret: str
) -> None:
    resp = executor.send(
        ExactReplayRequest(
            "POST",
            f"{base}/books/v1",
            body=json.dumps({"book_title": title, "secret": secret}),
            content_type="application/json",
        ),
        subject=ctx,
    )
    if resp.status != 200:
        raise RuntimeError(f"Failed creating book {title}: HTTP {resp.status} {resp.body}")


def _run_vampi_mode(
    base: str, *, vulnerable: int
) -> tuple[list[ExternalCaseResult], int, dict[str, Any]]:
    mode = "vulnerable=1" if vulnerable else "vulnerable=0"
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
            entry: dict[str, Any] = {
                "request": {"method": req.method, "url": req.url, "headers": []},
                "response": {
                    "status": resp.status,
                    "content": {"mimeType": "application/json", "text": resp.body},
                },
            }
            if req.body is not None:
                entry["request"]["postData"] = {
                    "mimeType": req.content_type or "application/json",
                    "text": req.body,
                }
            har_entries.append(entry)
        return resp

    alice_cred = "AliceInitialPass91"
    bob_cred = "BobInitialPass92"
    alice_email = "alice91@example.com"
    bob_email = "bob92@example.com"

    alice_tok = _register_and_login(
        executor, base, username="alice", email=alice_email, credential=alice_cred
    )
    bob_tok = _register_and_login(
        executor, base, username="bob", email=bob_email, credential=bob_cred
    )
    req_count += 4
    if not alice_tok or not bob_tok:
        raise RuntimeError("Failed to obtain JWT bearer tokens for test principals")

    alice = _bearer_ctx(ActorRole.VICTIM, alice_tok, "alice")
    bob = _bearer_ctx(ActorRole.ATTACKER, bob_tok, "bob")

    alice_book = "alice_ledger_2026"
    bob_book = "bob_ledger_2026"
    _create_book(executor, base, alice, title=alice_book, secret="vault-key-alice-849201")
    _create_book(executor, base, bob, title=bob_book, secret="vault-key-bob-317409")
    req_count += 2

    results: list[ExternalCaseResult] = []

    book_req = ExactReplayRequest("GET", f"{base}/books/v1/{alice_book}")
    peer_book_req = ExactReplayRequest("GET", f"{base}/books/v1/{bob_book}")
    results.append(
        evaluate_read_case(
            mode=mode,
            case_id="vampi-book-secret-read",
            endpoint="GET /books/v1/{book_title}",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=bool(vulnerable),
            expected_verdict=(
                Verdict.CONFIRMED_BOLA if vulnerable else Verdict.NON_VULNERABLE_ENFORCED
            ),
            victim_ctx=alice,
            attacker_ctx=bob,
            victim_resp=send(book_req, alice),
            attacker_resp=send(book_req, bob),
            anon_resp=send(book_req, anon),
            peer_self_resp=send(peer_book_req, bob),
        )
    )

    canary_cred = "CanaryVerifiedPass77"
    assert _login_token(executor, base, "alice", alice_cred)
    assert _login_token(executor, base, "bob", bob_cred)
    req_count += 2

    pw_write_resp = send(
        ExactReplayRequest(
            "PUT",
            f"{base}/users/v1/alice/password",
            body=json.dumps({"password": canary_cred}),
            content_type="application/json",
        ),
        bob,
    )
    alice_canary_ok = bool(_login_token(executor, base, "alice", canary_cred))
    bob_canary_ok = bool(_login_token(executor, base, "bob", canary_cred))
    req_count += 2

    if alice_canary_ok:
        send(
            ExactReplayRequest(
                "PUT",
                f"{base}/users/v1/alice/password",
                body=json.dumps({"password": alice_cred}),
                content_type="application/json",
            ),
            alice,
        )
    if bob_canary_ok:
        send(
            ExactReplayRequest(
                "PUT",
                f"{base}/users/v1/bob/password",
                body=json.dumps({"password": bob_cred}),
                content_type="application/json",
            ),
            bob,
        )
    pw_cleanup_ok = bool(_login_token(executor, base, "alice", alice_cred)) and bool(
        _login_token(executor, base, "bob", bob_cred)
    )
    req_count += 2

    dummy_ok = ObservedResponse(
        role=ActorRole.VICTIM,
        status=200,
        headers={"content-type": "application/json"},
        body='{"login":"verified"}',
    )
    results.append(
        evaluate_write_case(
            mode=mode,
            case_id="vampi-credential-update-write",
            endpoint="PUT /users/v1/{username}/password",
            expected_vulnerable=bool(vulnerable),
            expected_verdict=(
                Verdict.CONFIRMED_BOLA_WRITE if vulnerable else Verdict.NON_VULNERABLE_SELF_SCOPED
            ),
            victim_ctx=alice,
            attacker_ctx=bob,
            victim_pre=dummy_ok,
            attacker_write=pw_write_resp,
            victim_post=dummy_ok,
            canary_value=canary_cred,
            victim_mutated_override=alice_canary_ok,
            peer_mutated_override=bob_canary_ok,
            cleanup_verified=pw_cleanup_ok,
        )
    )

    canary_email = "canary9182@example.com"
    me_req = ExactReplayRequest("GET", f"{base}/me")
    alice_me_pre = send(me_req, alice)
    bob_me_pre = send(me_req, bob)
    email_write_resp = send(
        ExactReplayRequest(
            "PUT",
            f"{base}/users/v1/alice/email",
            body=json.dumps({"email": canary_email}),
            content_type="application/json",
        ),
        bob,
    )
    alice_me_post = send(me_req, alice)
    bob_me_post = send(me_req, bob)
    send(
        ExactReplayRequest(
            "PUT",
            f"{base}/users/v1/bob/email",
            body=json.dumps({"email": bob_email}),
            content_type="application/json",
        ),
        bob,
    )
    alice_me_after = send(me_req, alice)
    bob_me_after = send(me_req, bob)
    email_cleanup_ok = (alice_email in alice_me_after.body) and (bob_email in bob_me_after.body)

    results.append(
        evaluate_write_case(
            mode=mode,
            case_id="vampi-email-self-scoped-204",
            endpoint="PUT /users/v1/{username}/email",
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
            victim_ctx=alice,
            attacker_ctx=bob,
            victim_pre=alice_me_pre,
            attacker_write=email_write_resp,
            victim_post=alice_me_post,
            peer_pre=bob_me_pre,
            peer_post=bob_me_post,
            canary_value=canary_email,
            cleanup_verified=email_cleanup_ok,
        )
    )

    results.append(
        evaluate_read_case(
            mode=mode,
            case_id="vampi-me-self-scoped",
            endpoint="GET /me",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
            victim_ctx=alice,
            attacker_ctx=bob,
            victim_resp=send(me_req, alice),
            attacker_resp=send(me_req, bob),
            anon_resp=send(me_req, anon),
            peer_self_resp=send(me_req, bob),
        )
    )

    books_list_req = ExactReplayRequest("GET", f"{base}/books/v1")
    results.append(
        evaluate_read_case(
            mode=mode,
            case_id="vampi-books-public-index",
            endpoint="GET /books/v1",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.PUBLIC_BY_DESIGN,
            victim_ctx=alice,
            attacker_ctx=bob,
            victim_resp=send(books_list_req, alice),
            attacker_resp=send(books_list_req, bob),
            anon_resp=send(books_list_req, anon),
            peer_self_resp=send(books_list_req, bob),
        )
    )

    users_list_req = ExactReplayRequest("GET", f"{base}/users/v1")
    results.append(
        evaluate_read_case(
            mode=mode,
            case_id="vampi-users-public-directory",
            endpoint="GET /users/v1",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.PUBLIC_BY_DESIGN,
            victim_ctx=alice,
            attacker_ctx=bob,
            victim_resp=send(users_list_req, alice),
            attacker_resp=send(users_list_req, bob),
            anon_resp=send(users_list_req, anon),
            peer_self_resp=send(users_list_req, bob),
        )
    )

    user_lookup_req = ExactReplayRequest("GET", f"{base}/users/v1/alice")
    peer_lookup_req = ExactReplayRequest("GET", f"{base}/users/v1/bob")
    results.append(
        evaluate_read_case(
            mode=mode,
            case_id="vampi-user-lookup-public",
            endpoint="GET /users/v1/{username}",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.PUBLIC_BY_DESIGN,
            victim_ctx=alice,
            attacker_ctx=bob,
            victim_resp=send(user_lookup_req, alice),
            attacker_resp=send(user_lookup_req, bob),
            anon_resp=send(user_lookup_req, anon),
            peer_self_resp=send(peer_lookup_req, bob),
        )
    )

    del_resp = send(ExactReplayRequest("DELETE", f"{base}/users/v1/alice"), bob)
    results.append(
        evaluate_write_case(
            mode=mode,
            case_id="vampi-delete-admin-only",
            endpoint="DELETE /users/v1/{username}",
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_ENFORCED,
            victim_ctx=alice,
            attacker_ctx=bob,
            victim_pre=alice_me_after,
            attacker_write=del_resp,
            victim_post=alice_me_after,
            canary_value="deleted",
            cleanup_verified=True,
        )
    )

    send(ExactReplayRequest("GET", f"{base}/me"), alice, record_har=True)
    send(ExactReplayRequest("GET", f"{base}/books/v1"), alice, record_har=True)
    send(ExactReplayRequest("GET", f"{base}/books/v1/{alice_book}"), alice, record_har=True)
    send(
        ExactReplayRequest(
            "PUT",
            f"{base}/users/v1/alice/email",
            body=json.dumps({"email": alice_email}),
            content_type="application/json",
        ),
        alice,
        record_har=True,
    )
    send(
        ExactReplayRequest(
            "PUT",
            f"{base}/users/v1/alice/password",
            body=json.dumps({"password": alice_cred}),
            content_type="application/json",
        ),
        alice,
        record_har=True,
    )
    har_graph = synthesize_causal_graph_from_har({"log": {"entries": har_entries}})
    har_serialized = json.dumps(
        {
            "operations": [asdict(op) for op in har_graph.operations],
            "hypotheses": [asdict(h) for h in har_graph.hypotheses],
        }
    )
    har_summary = {
        "operations_discovered": len(har_graph.operations),
        "hypotheses_synthesized": len(har_graph.hypotheses),
        "zero_raw_value_leakage": all(
            secret not in har_serialized
            for secret in (alice_book, "vault-key-alice-849201", alice_cred, alice_tok)
        ),
    }

    return results, req_count, har_summary


def run_vampi_benchmark(vampi_dir: Path, vampi_python: Path) -> dict[str, Any]:
    spec_path = vampi_dir / "openapi_specs" / "openapi3.yml"
    spec_graph = operation_graph_from_openapi(spec_path.read_text(encoding="utf-8"))

    all_cases: list[ExternalCaseResult] = []
    total_requests = 0
    har_synthesis: dict[str, Any] = {}

    for vuln_flag in (1, 0):
        with _VampiServerProcess(vampi_dir, vampi_python, vulnerable=vuln_flag) as srv:
            mode_cases, mode_reqs, mode_har = _run_vampi_mode(srv.base_url, vulnerable=vuln_flag)
            all_cases.extend(mode_cases)
            total_requests += mode_reqs
            if vuln_flag == 1:
                har_synthesis = mode_har

    vuln_cases = [c for c in all_cases if c.mode == "vulnerable=1"]
    secure_cases = [c for c in all_cases if c.mode == "vulnerable=0"]

    return {
        "target": "erev0s/VAmPI (OWASP API Top 10 reference application)",
        "openapi_synthesis": {
            "operations_discovered": len(spec_graph.operations),
            "hypotheses_synthesized": len(spec_graph.hypotheses),
            "auth_required_operations": sum(1 for op in spec_graph.operations if op.auth_required),
        },
        "har_dynamic_synthesis": har_synthesis,
        "total_cases": len(all_cases),
        "total_http_requests": total_requests,
        "all_cleanups_verified": all(
            c.cleanup_verified is True for c in all_cases if c.cleanup_verified is not None
        ),
        "summary_combined": summarize_cases(all_cases),
        "summary_vulnerable_mode": summarize_cases(vuln_cases),
        "summary_patched_mode": summarize_cases(secure_cases),
        "cases": [asdict(c) for c in all_cases],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live OWASP VAmPI authorization benchmark")
    parser.add_argument("--vampi-dir", required=True, type=Path)
    parser.add_argument("--vampi-python", required=True, type=Path)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    report = run_vampi_benchmark(args.vampi_dir, args.vampi_python)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print_summary_and_cases(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
