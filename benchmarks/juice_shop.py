"""Live third-party benchmark against OWASP Juice Shop.

Boots an isolated loopback copy of ``juice-shop/juice-shop`` (v20.5.0, Express + SQLite)
and evaluates four authorization oracles across BOLA-read, BOLA-write, vertical BFLA,
self-scoped user/wallet/payment endpoints, and non-standard 400 denials.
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
    token: str = "",
    cookies: dict[str, str] | None = None,
) -> SubjectContext:
    return SubjectContext(
        role=role,
        subject_digest=f"subj_{principal_id}",
        principal_ids=(principal_id,),
        token=token,
        cookies=cookies or {},
    )


def _anon_ctx() -> SubjectContext:
    return SubjectContext(role=ActorRole.ANONYMOUS, subject_digest="subj_anonymous")


class _JuiceShopServerProcess:
    def __init__(self, js_dir: Path, node_bin: Path) -> None:
        self._source_dir = js_dir
        self._node = node_bin
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._port = 0
        self.base_url = ""

    def __enter__(self) -> _JuiceShopServerProcess:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="juice_shop_bench_")
        workdir = Path(self._tmpdir.name) / "juice-shop"
        workdir.mkdir()
        for entry in self._source_dir.iterdir():
            if entry.name == "data":
                shutil.copytree(
                    entry,
                    workdir / "data",
                    ignore=shutil.ignore_patterns("*.sqlite", "*.db"),
                )
            elif entry.name in {"ftp", "logs"}:
                shutil.copytree(entry, workdir / entry.name)
            else:
                (workdir / entry.name).symlink_to(entry)
        (workdir / "logs").mkdir(exist_ok=True)

        self._port = find_free_port()
        self.base_url = f"http://127.0.0.1:{self._port}"
        env = dict(os.environ)
        env["PORT"] = str(self._port)
        env["NODE_ENV"] = "default"
        self._proc = subprocess.Popen(
            [str(self._node), "build/app.js"],
            cwd=str(workdir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._wait_ready()
        return self

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                stderr = self._proc.stderr.read() if self._proc.stderr else ""
                raise RuntimeError(f"Juice Shop exited prematurely: {stderr[:500]}")
            try:
                with socket.create_connection(("127.0.0.1", self._port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.15)
        else:
            raise TimeoutError(f"Timed out waiting for Juice Shop at {self.base_url}")

        executor = ExactReplayExecutor(
            scope=ScopePolicy(allow_loopback=True, allow_state_changing_methods=True),
            timeout_seconds=3.0,
        )
        for _ in range(40):
            resp = executor.send(
                ExactReplayRequest("GET", f"{self.base_url}/rest/admin/application-version"),
                subject=_anon_ctx(),
            )
            if resp.status == 200:
                return
            time.sleep(0.15)
        raise RuntimeError("Juice Shop /rest/admin/application-version did not become ready")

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


def _login(
    executor: ExactReplayExecutor, base: str, email: str, password: str, anon: SubjectContext
) -> dict[str, Any]:
    resp = executor.send(
        ExactReplayRequest(
            "POST",
            f"{base}/rest/user/login",
            body=json.dumps({"email": email, "password": password}),
            content_type="application/json",
        ),
        subject=anon,
    )
    if resp.status != 200:
        raise RuntimeError(f"Juice Shop login failed for {email}: HTTP {resp.status} {resp.body}")
    auth = json.loads(resp.body)["authentication"]
    assert isinstance(auth, dict)
    return auth


def _run_suite(base: str) -> tuple[list[ExternalCaseResult], int, dict[str, Any]]:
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

    adm_auth = _login(executor, base, "admin@juice-sh.op", "admin123", anon)
    jim_auth = _login(executor, base, "jim@juice-sh.op", "ncc-1701", anon)
    acc_auth = _login(executor, base, "accountant@juice-sh.op", "i am an awesome accountant", anon)
    req_count += 3

    adm_tok = str(adm_auth["token"])
    jim_tok = str(jim_auth["token"])
    acc_tok = str(acc_auth["token"])
    adm_bid = int(adm_auth["bid"])
    jim_bid = int(jim_auth["bid"])

    admin = _ctx(ActorRole.VICTIM, "admin@juice-sh.op", token=adm_tok)
    jim = _ctx(ActorRole.ATTACKER, "jim@juice-sh.op", token=jim_tok)
    accountant = _ctx(ActorRole.VICTIM, "accountant@juice-sh.op", token=acc_tok)

    admin_cookie = _ctx(ActorRole.VICTIM, "admin@juice-sh.op", cookies={"token": adm_tok})
    jim_cookie = _ctx(ActorRole.ATTACKER, "jim@juice-sh.op", cookies={"token": jim_tok})

    results: list[ExternalCaseResult] = []

    # 1. GET /rest/basket/{id} -> classic Juice Shop horizontal BOLA read
    adm_basket_req = ExactReplayRequest("GET", f"{base}/rest/basket/{adm_bid}")
    jim_basket_req = ExactReplayRequest("GET", f"{base}/rest/basket/{jim_bid}")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-basket-bola-read",
            endpoint="GET /rest/basket/{id}",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BOLA,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_resp=send(adm_basket_req, admin, record_har=True),
            attacker_resp=send(adm_basket_req, jim),
            anon_resp=send(adm_basket_req, anon),
            peer_self_resp=send(jim_basket_req, jim),
        )
    )

    # 2. GET /api/Users/{id} -> authenticated customer can read admin record
    user1_req = ExactReplayRequest("GET", f"{base}/api/Users/1")
    user2_req = ExactReplayRequest("GET", f"{base}/api/Users/2")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-users-bola-read",
            endpoint="GET /api/Users/{id}",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BOLA,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_resp=send(user1_req, admin, record_har=True),
            attacker_resp=send(user1_req, jim),
            anon_resp=send(user1_req, anon),
            peer_self_resp=send(user2_req, jim),
        )
    )

    # 3. GET /rest/user/authentication-details -> vertical BFLA exposing all sessions
    auth_det_req = ExactReplayRequest("GET", f"{base}/rest/user/authentication-details")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-auth-details-bfla",
            endpoint="GET /rest/user/authentication-details",
            axis=AuthorizationAxis.VERTICAL,
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BFLA,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_resp=send(auth_det_req, admin),
            attacker_resp=send(auth_det_req, jim),
            anon_resp=send(auth_det_req, anon),
        )
    )

    # 4. GET /api/Complaints -> customer can list all user complaints (missing role check)
    complaints_req = ExactReplayRequest("GET", f"{base}/api/Complaints")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-complaints-bfla",
            endpoint="GET /api/Complaints",
            axis=AuthorizationAxis.VERTICAL,
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BFLA,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_resp=send(complaints_req, admin),
            attacker_resp=send(complaints_req, jim),
            anon_resp=send(complaints_req, anon),
        )
    )

    # 5. GET /rest/order-history/orders -> accounting-only vertical guard (403 for customer)
    all_orders_req = ExactReplayRequest("GET", f"{base}/rest/order-history/orders")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-all-orders-bfla-enforced",
            endpoint="GET /rest/order-history/orders",
            axis=AuthorizationAxis.VERTICAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_ENFORCED,
            victim_ctx=accountant,
            attacker_ctx=jim,
            victim_resp=send(all_orders_req, accountant),
            attacker_resp=send(all_orders_req, jim),
            anon_resp=send(all_orders_req, anon),
        )
    )

    # 6. GET /api/Addresss -> self-scoped address list
    addr_list_req = ExactReplayRequest("GET", f"{base}/api/Addresss")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-addresses-self-scoped",
            endpoint="GET /api/Addresss",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_resp=send(addr_list_req, admin, record_har=True),
            attacker_resp=send(addr_list_req, jim),
            anon_resp=send(addr_list_req, anon),
            peer_self_resp=send(addr_list_req, jim),
        )
    )

    # 7. GET /api/Cards -> self-scoped payment card list
    cards_list_req = ExactReplayRequest("GET", f"{base}/api/Cards")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-cards-self-scoped",
            endpoint="GET /api/Cards",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_resp=send(cards_list_req, admin),
            attacker_resp=send(cards_list_req, jim),
            anon_resp=send(cards_list_req, anon),
            peer_self_resp=send(cards_list_req, jim),
        )
    )

    # 8. GET /rest/user/whoami -> self-scoped cookie session profile
    whoami_req = ExactReplayRequest("GET", f"{base}/rest/user/whoami")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-whoami-self-scoped",
            endpoint="GET /rest/user/whoami",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
            victim_ctx=admin_cookie,
            attacker_ctx=jim_cookie,
            victim_resp=send(whoami_req, admin_cookie),
            attacker_resp=send(whoami_req, jim_cookie),
            anon_resp=send(whoami_req, anon),
            peer_self_resp=send(whoami_req, jim_cookie),
        )
    )

    # 9. GET /api/Addresss/{id} -> Juice Shop rejects cross-user lookup with HTTP 400 (abstains)
    adm_addr_id = int(json.loads(send(addr_list_req, admin).body)["data"][0]["id"])
    jim_addr_id = int(json.loads(send(addr_list_req, jim).body)["data"][0]["id"])
    adm_addr_req = ExactReplayRequest("GET", f"{base}/api/Addresss/{adm_addr_id}")
    jim_addr_req = ExactReplayRequest("GET", f"{base}/api/Addresss/{jim_addr_id}")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-address-id-400-abstain",
            endpoint="GET /api/Addresss/{id}",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.BLOCKED_MISSING_FACT,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_resp=send(adm_addr_req, admin),
            attacker_resp=send(adm_addr_req, jim),
            anon_resp=send(adm_addr_req, anon),
            peer_self_resp=send(jim_addr_req, jim),
        )
    )

    # 10. GET /api/Cards/{id} -> HTTP 400 ownership denial (abstains)
    adm_card_id = int(json.loads(send(cards_list_req, admin).body)["data"][0]["id"])
    jim_card_id = int(json.loads(send(cards_list_req, jim).body)["data"][0]["id"])
    adm_card_req = ExactReplayRequest("GET", f"{base}/api/Cards/{adm_card_id}")
    jim_card_req = ExactReplayRequest("GET", f"{base}/api/Cards/{jim_card_id}")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-card-id-400-abstain",
            endpoint="GET /api/Cards/{id}",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.BLOCKED_MISSING_FACT,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_resp=send(adm_card_req, admin),
            attacker_resp=send(adm_card_req, jim),
            anon_resp=send(adm_card_req, anon),
            peer_self_resp=send(jim_card_req, jim),
        )
    )

    # 11. GET /api/Products -> public product catalog
    products_req = ExactReplayRequest("GET", f"{base}/api/Products")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="js-products-public",
            endpoint="GET /api/Products",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.PUBLIC_BY_DESIGN,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_resp=send(products_req, admin),
            attacker_resp=send(products_req, jim),
            anon_resp=send(products_req, anon),
            peer_self_resp=send(products_req, jim),
        )
    )

    # 12. PUT /api/BasketItems/{id} -> customer modifies item quantity in admin's basket
    adm_basket_pre = send(adm_basket_req, admin)
    jim_basket_pre = send(jim_basket_req, jim)
    first_bi = json.loads(adm_basket_pre.body)["data"]["Products"][0]["BasketItem"]
    bi_id = int(first_bi["id"])
    orig_qty = int(first_bi["quantity"])
    canary_qty = 4
    put_bi_attack = send(
        ExactReplayRequest(
            "PUT",
            f"{base}/api/BasketItems/{bi_id}",
            body=json.dumps({"quantity": canary_qty}),
            content_type="application/json",
        ),
        jim,
        record_har=True,
    )
    adm_basket_post = send(adm_basket_req, admin)
    jim_basket_post = send(jim_basket_req, jim)
    send(
        ExactReplayRequest(
            "PUT",
            f"{base}/api/BasketItems/{bi_id}",
            body=json.dumps({"quantity": orig_qty}),
            content_type="application/json",
        ),
        admin,
    )
    adm_basket_restored = send(adm_basket_req, admin)
    restored_body = json.loads(adm_basket_restored.body)
    restored_qty = int(restored_body["data"]["Products"][0]["BasketItem"]["quantity"])
    bi_cleanup_ok = restored_qty == orig_qty
    results.append(
        evaluate_write_case(
            mode="default",
            case_id="js-basketitem-bola-write",
            endpoint="PUT /api/BasketItems/{id}",
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BOLA_WRITE,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_pre=adm_basket_pre,
            attacker_write=put_bi_attack,
            victim_post=adm_basket_post,
            peer_pre=jim_basket_pre,
            peer_post=jim_basket_post,
            canary_value=str(canary_qty),
            cleanup_verified=bi_cleanup_ok,
        )
    )

    # 13. POST /api/BasketItems -> explicit Invalid BasketId check returns 401
    post_bi_resp = send(
        ExactReplayRequest(
            "POST",
            f"{base}/api/BasketItems",
            body=json.dumps({"ProductId": 1, "BasketId": adm_bid, "quantity": 1}),
            content_type="application/json",
        ),
        jim,
    )
    adm_basket_after_post = send(adm_basket_req, admin)
    results.append(
        evaluate_write_case(
            mode="default",
            case_id="js-basketitem-post-enforced",
            endpoint="POST /api/BasketItems",
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_ENFORCED,
            victim_ctx=admin,
            attacker_ctx=jim,
            victim_pre=adm_basket_restored,
            attacker_write=post_bi_resp,
            victim_post=adm_basket_after_post,
            canary_value="added",
            cleanup_verified=True,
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
        "zero_raw_value_leakage": all(
            secret not in har_dump
            for secret in (adm_tok, jim_tok, acc_tok, "admin@juice-sh.op")
        ),
    }
    return results, req_count, har_summary


def run_juice_shop_benchmark(js_dir: Path, node_bin: Path) -> dict[str, Any]:
    with _JuiceShopServerProcess(js_dir, node_bin) as srv:
        cases, reqs, har_info = _run_suite(srv.base_url)

    return {
        "target": "juice-shop/juice-shop (OWASP Juice Shop v20.5.0)",
        "har_dynamic_synthesis": har_info,
        "total_cases": len(cases),
        "total_http_requests": reqs,
        "all_cleanups_verified": all(
            c.cleanup_verified is True for c in cases if c.cleanup_verified is not None
        ),
        "summary_combined": summarize_cases(cases),
        "cases": [asdict(c) for c in cases],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live OWASP Juice Shop authorization benchmark")
    parser.add_argument("--juice-shop-dir", required=True, type=Path)
    parser.add_argument("--node-bin", default=Path("node"), type=Path)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    report = run_juice_shop_benchmark(args.juice_shop_dir, args.node_bin)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print_summary_and_cases(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
