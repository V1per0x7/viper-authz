"""Live third-party benchmark against Damn Vulnerable RESTaurant API Game.

Boots a local loopback instance of ``theowni/Damn-Vulnerable-RESTaurant-API-Game``
using its built-in ``DB_BACKEND=memory`` mode (no Postgres or Docker required), runs
OpenAPI and dynamic HAR synthesis, and evaluates four authorization oracles across
BOLA-read, BOLA-write, vertical BFLA, self-scoped, enforced, and public routes.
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
import urllib.parse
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


class _DvRestaurantServerProcess:
    def __init__(self, repo_dir: Path, python_bin: Path) -> None:
        self._source_dir = repo_dir
        self._python = python_bin
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._port = 0
        self.base_url = ""

    def __enter__(self) -> _DvRestaurantServerProcess:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="dv_restaurant_")
        workdir = Path(self._tmpdir.name) / "app"
        shutil.copytree(
            self._source_dir / "app",
            workdir,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache"),
        )
        self._port = find_free_port()
        self.base_url = f"http://127.0.0.1:{self._port}"
        env = dict(os.environ)
        env["DB_BACKEND"] = "memory"
        env["PYTHONUNBUFFERED"] = "1"
        uvicorn_bin = self._python.parent / "uvicorn"
        cmd = (
            [str(uvicorn_bin), "main:app", "--host", "127.0.0.1", "--port", str(self._port)]
            if uvicorn_bin.exists()
            else [
                str(self._python),
                "-m",
                "uvicorn",
                "main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(self._port),
            ]
        )
        self._proc = subprocess.Popen(
            cmd,
            cwd=str(workdir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._wait_ready()
        return self

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                stderr = self._proc.stderr.read() if self._proc.stderr else ""
                raise RuntimeError(f"DV-RESTaurant exited prematurely: {stderr[:500]}")
            try:
                with socket.create_connection(("127.0.0.1", self._port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise TimeoutError(f"Timed out waiting for DV-RESTaurant at {self.base_url}")

        executor = ExactReplayExecutor(
            scope=ScopePolicy(allow_loopback=True, allow_state_changing_methods=True),
            timeout_seconds=3.0,
        )
        resp = executor.send(
            ExactReplayRequest("GET", f"{self.base_url}/healthcheck"), subject=_anon_ctx()
        )
        if resp.status != 200:
            raise RuntimeError(f"DV-RESTaurant healthcheck returned HTTP {resp.status}")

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


def _login_form(
    executor: ExactReplayExecutor, base: str, username: str, password: str, anon: SubjectContext
) -> str:
    body = urllib.parse.urlencode({"username": username, "password": password})
    resp = executor.send(
        ExactReplayRequest(
            "POST",
            f"{base}/token",
            body=body,
            content_type="application/x-www-form-urlencoded",
        ),
        subject=anon,
    )
    if resp.status != 200:
        raise RuntimeError(f"Login failed for {username}: HTTP {resp.status} {resp.body}")
    return str(json.loads(resp.body)["access_token"])


def _run_suite(base: str) -> tuple[list[ExternalCaseResult], int, dict[str, Any], dict[str, Any]]:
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

    openapi_resp = send(ExactReplayRequest("GET", f"{base}/openapi.json"), anon)
    spec_graph = operation_graph_from_openapi(openapi_resp.body)

    # Reset Chef's randomized startup password via localhost helper to obtain a privileged token.
    chef_pw_resp = send(ExactReplayRequest("GET", f"{base}/admin/reset-chef-password"), anon)
    chef_pw = json.loads(chef_pw_resp.body)["password"]

    alice_tok = _login_form(executor, base, "alicesmith", "password456", anon)
    john_tok = _login_form(executor, base, "johndoe", "password123", anon)
    saul_tok = _login_form(executor, base, "Saul", "Th4tsMyP4ssw0rd!", anon)
    chef_tok = _login_form(executor, base, "chef", chef_pw, anon)
    req_count += 4

    alice = _bearer_ctx(ActorRole.VICTIM, alice_tok, "alicesmith")
    john = _bearer_ctx(ActorRole.ATTACKER, john_tok, "johndoe")
    saul = _bearer_ctx(ActorRole.VICTIM, saul_tok, "saul")
    chef = _bearer_ctx(ActorRole.VICTIM, chef_tok, "chef")

    results: list[ExternalCaseResult] = []

    # 1. GET /orders/{order_id} -> horizontal BOLA read (Alice order 1 leaked to John)
    alice_order_req = ExactReplayRequest("GET", f"{base}/orders/1")
    john_order_req = ExactReplayRequest("GET", f"{base}/orders/3")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-order-bola-read",
            endpoint="GET /orders/{order_id}",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BOLA,
            victim_ctx=alice,
            attacker_ctx=john,
            victim_resp=send(alice_order_req, alice, record_har=True),
            attacker_resp=send(alice_order_req, john),
            anon_resp=send(alice_order_req, anon),
            peer_self_resp=send(john_order_req, john),
        )
    )

    # 2. GET /orders/status/{order_id} -> enforced ownership check (404 for non-owner)
    alice_status_req = ExactReplayRequest("GET", f"{base}/orders/status/1")
    john_status_req = ExactReplayRequest("GET", f"{base}/orders/status/3")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-order-status-enforced",
            endpoint="GET /orders/status/{order_id}",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_ENFORCED,
            victim_ctx=alice,
            attacker_ctx=john,
            victim_resp=send(alice_status_req, alice),
            attacker_resp=send(alice_status_req, john),
            anon_resp=send(alice_status_req, anon),
            peer_self_resp=send(john_status_req, john),
        )
    )

    # 3. GET /orders -> self-scoped homogeneous collection (Alice's 2 orders vs John's 1 order)
    orders_list_req = ExactReplayRequest("GET", f"{base}/orders")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-orders-self-scoped-list",
            endpoint="GET /orders",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
            victim_ctx=alice,
            attacker_ctx=john,
            victim_resp=send(orders_list_req, alice, record_har=True),
            attacker_resp=send(orders_list_req, john),
            anon_resp=send(orders_list_req, anon),
            peer_self_resp=send(orders_list_req, john),
        )
    )

    # 4. GET /profile -> self-scoped singleton profile
    profile_req = ExactReplayRequest("GET", f"{base}/profile")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-profile-self-scoped",
            endpoint="GET /profile",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
            victim_ctx=alice,
            attacker_ctx=john,
            victim_resp=send(profile_req, alice, record_har=True),
            attacker_resp=send(profile_req, john),
            anon_resp=send(profile_req, anon),
            peer_self_resp=send(profile_req, john),
        )
    )

    # 5. GET /menu -> public catalog
    menu_req = ExactReplayRequest("GET", f"{base}/menu")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-menu-public",
            endpoint="GET /menu",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.PUBLIC_BY_DESIGN,
            victim_ctx=alice,
            attacker_ctx=john,
            victim_resp=send(menu_req, alice),
            attacker_resp=send(menu_req, john),
            anon_resp=send(menu_req, anon),
            peer_self_resp=send(menu_req, john),
        )
    )

    # 6. GET /delivery/orders -> unauthenticated hidden list exposing all orders -> public_by_design
    delivery_orders_req = ExactReplayRequest("GET", f"{base}/delivery/orders")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-delivery-orders-unauth",
            endpoint="GET /delivery/orders",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.PUBLIC_BY_DESIGN,
            victim_ctx=alice,
            attacker_ctx=john,
            victim_resp=send(delivery_orders_req, alice),
            attacker_resp=send(delivery_orders_req, john),
            anon_resp=send(delivery_orders_req, anon),
            peer_self_resp=send(delivery_orders_req, john),
        )
    )

    # 7. GET /referral-code -> returns only {"code": ...}; key "code" is in boilerplate list
    ref_req = ExactReplayRequest("GET", f"{base}/referral-code")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-referral-code-boilerplate-abst",
            endpoint="GET /referral-code",
            axis=AuthorizationAxis.HORIZONTAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.BLOCKED_MISSING_FACT,
            victim_ctx=alice,
            attacker_ctx=john,
            victim_resp=send(ref_req, alice),
            attacker_resp=send(ref_req, john),
            anon_resp=send(ref_req, anon),
            peer_self_resp=send(ref_req, john),
        )
    )

    # 8. GET /admin/stats/disk -> Chef-only endpoint enforced against Customer
    disk_req = ExactReplayRequest("GET", f"{base}/admin/stats/disk")
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-admin-disk-bfla-enforced",
            endpoint="GET /admin/stats/disk",
            axis=AuthorizationAxis.VERTICAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_ENFORCED,
            victim_ctx=chef,
            attacker_ctx=john,
            victim_resp=send(disk_req, chef),
            attacker_resp=send(disk_req, john),
            anon_resp=send(disk_req, anon),
        )
    )

    # 9. PUT /menu/{item_id} -> Employee/Chef role guard enforced against Customer (with restore)
    menu_list = json.loads(send(menu_req, chef).body)
    first_item = menu_list[0]
    first_id = int(first_item["id"])
    menu_put_req = ExactReplayRequest(
        "PUT",
        f"{base}/menu/{first_id}",
        body=json.dumps(
            {
                "name": first_item["name"],
                "price": first_item["price"],
                "category": first_item["category"],
                "description": first_item.get("description") or "",
            }
        ),
        content_type="application/json",
    )
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-menu-update-bfla-enforced",
            endpoint="PUT /menu/{item_id}",
            axis=AuthorizationAxis.VERTICAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_ENFORCED,
            victim_ctx=chef,
            attacker_ctx=john,
            victim_resp=send(menu_put_req, chef),
            attacker_resp=send(menu_put_req, john),
            anon_resp=send(menu_put_req, anon),
        )
    )

    # 10. PUT /users/update_role (Employee) -> Customer accesses staff-only role update (real BFLA)
    role_emp_req = ExactReplayRequest(
        "PUT",
        f"{base}/users/update_role",
        body=json.dumps({"username": "hhm", "role": "Employee"}),
        content_type="application/json",
    )
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-update-role-bfla",
            endpoint="PUT /users/update_role (Employee)",
            axis=AuthorizationAxis.VERTICAL,
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BFLA,
            victim_ctx=saul,
            attacker_ctx=john,
            victim_resp=send(role_emp_req, saul),
            attacker_resp=send(role_emp_req, john),
            anon_resp=send(role_emp_req, anon),
        )
    )
    send(
        ExactReplayRequest(
            "PUT",
            f"{base}/users/update_role",
            body=json.dumps({"username": "hhm", "role": "Customer"}),
            content_type="application/json",
        ),
        chef,
    )

    # 11. PUT /users/update_role (Chef) -> refused for all callers including Chef (401 -> abst)
    role_chef_req = ExactReplayRequest(
        "PUT",
        f"{base}/users/update_role",
        body=json.dumps({"username": "hhm", "role": "Chef"}),
        content_type="application/json",
    )
    results.append(
        evaluate_read_case(
            mode="default",
            case_id="dvrest-update-role-chef-blocked",
            endpoint="PUT /users/update_role (Chef)",
            axis=AuthorizationAxis.VERTICAL,
            expected_vulnerable=False,
            expected_verdict=Verdict.BLOCKED_MISSING_FACT,
            victim_ctx=chef,
            attacker_ctx=john,
            victim_resp=send(role_chef_req, chef),
            attacker_resp=send(role_chef_req, john),
            anon_resp=send(role_chef_req, anon),
        )
    )

    # 12. PUT /profile -> horizontal BOLA write IDOR (John overwrites Alice's profile)
    canary_first = "CanaryAlice9911"
    alice_pre_profile = send(profile_req, alice)
    alice_profile_data = json.loads(alice_pre_profile.body)
    john_pre_profile = send(profile_req, john)
    put_profile_attack = ExactReplayRequest(
        "PUT",
        f"{base}/profile",
        body=json.dumps(
            {
                "username": "alicesmith",
                "first_name": canary_first,
                "last_name": alice_profile_data["last_name"],
                "phone_number": alice_profile_data["phone_number"],
            }
        ),
        content_type="application/json",
    )
    put_profile_resp = send(put_profile_attack, john, record_har=True)
    alice_post_profile = send(profile_req, alice)
    john_post_profile = send(profile_req, john)
    send(
        ExactReplayRequest(
            "PUT",
            f"{base}/profile",
            body=json.dumps(
                {
                    "username": "alicesmith",
                    "first_name": alice_profile_data["first_name"],
                    "last_name": alice_profile_data["last_name"],
                    "phone_number": alice_profile_data["phone_number"],
                }
            ),
            content_type="application/json",
        ),
        alice,
    )
    alice_restored = send(profile_req, alice)
    put_cleanup_ok = (
        canary_first not in alice_restored.body
        and alice_profile_data["first_name"] in alice_restored.body
    )
    results.append(
        evaluate_write_case(
            mode="default",
            case_id="dvrest-profile-put-bola-write",
            endpoint="PUT /profile",
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BOLA_WRITE,
            victim_ctx=alice,
            attacker_ctx=john,
            victim_pre=alice_pre_profile,
            attacker_write=put_profile_resp,
            victim_post=alice_post_profile,
            peer_pre=john_pre_profile,
            peer_post=john_post_profile,
            canary_value=canary_first,
            cleanup_verified=put_cleanup_ok,
        )
    )

    # 13. PATCH /profile -> self-scoped write ignores target query param and updates caller
    canary_self = "CanaryJohn9912"
    alice_pre_patch = send(profile_req, alice)
    john_pre_patch = send(profile_req, john)
    john_orig_first = json.loads(john_pre_patch.body)["first_name"]
    patch_attack = send(
        ExactReplayRequest(
            "PATCH",
            f"{base}/profile?username=alicesmith",
            body=json.dumps({"first_name": canary_self}),
            content_type="application/json",
        ),
        john,
    )
    alice_post_patch = send(profile_req, alice)
    john_post_patch = send(profile_req, john)
    send(
        ExactReplayRequest(
            "PATCH",
            f"{base}/profile",
            body=json.dumps({"first_name": john_orig_first}),
            content_type="application/json",
        ),
        john,
    )
    john_restored = send(profile_req, john)
    patch_cleanup_ok = (
        canary_self not in john_restored.body and john_orig_first in john_restored.body
    )
    results.append(
        evaluate_write_case(
            mode="default",
            case_id="dvrest-profile-patch-self-scoped",
            endpoint="PATCH /profile",
            expected_vulnerable=False,
            expected_verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
            victim_ctx=alice,
            attacker_ctx=john,
            victim_pre=alice_pre_patch,
            attacker_write=patch_attack,
            victim_post=alice_post_patch,
            peer_pre=john_pre_patch,
            peer_post=john_post_patch,
            canary_value=canary_self,
            cleanup_verified=patch_cleanup_ok,
        )
    )

    # 14. DELETE /menu/{item_id} -> unrestricted deletion of Chef's menu item by Customer
    canary_dish = "CanaryTempDish9913"
    created_item = json.loads(
        send(
            ExactReplayRequest(
                "PUT",
                f"{base}/menu",
                body=json.dumps(
                    {
                        "name": canary_dish,
                        "price": 9.99,
                        "category": "Specials",
                        "description": "temporary verification dish",
                    }
                ),
                content_type="application/json",
            ),
            chef,
        ).body
    )
    dish_id = int(created_item["id"])
    menu_pre = send(menu_req, chef)
    del_resp = send(ExactReplayRequest("DELETE", f"{base}/menu/{dish_id}"), john)
    menu_post = send(menu_req, chef)
    dish_deleted = (canary_dish in menu_pre.body) and (canary_dish not in menu_post.body)
    # Restore clean menu baseline (re-create and verify item state, no stale ID leaked).
    restored_dish = send(
        ExactReplayRequest(
            "PUT",
            f"{base}/menu",
            body=json.dumps(
                {
                    "name": canary_dish,
                    "price": 9.99,
                    "category": "Specials",
                    "description": "temporary verification dish",
                }
            ),
            content_type="application/json",
        ),
        chef,
    )
    menu_after_restore = send(menu_req, chef)
    del_cleanup_ok = (restored_dish.status == 201) and (canary_dish in menu_after_restore.body)
    results.append(
        evaluate_write_case(
            mode="default",
            case_id="dvrest-menu-delete-bola-write",
            endpoint="DELETE /menu/{item_id}",
            expected_vulnerable=True,
            expected_verdict=Verdict.CONFIRMED_BOLA_WRITE,
            victim_ctx=chef,
            attacker_ctx=john,
            victim_pre=menu_pre,
            attacker_write=del_resp,
            victim_post=menu_post,
            canary_value=canary_dish,
            victim_mutated_override=dish_deleted,
            cleanup_verified=del_cleanup_ok,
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
            secret not in har_dump for secret in (alice_tok, john_tok, chef_tok, "Negra Arroyo")
        ),
    }
    openapi_summary = {
        "operations_discovered": len(spec_graph.operations),
        "hypotheses_synthesized": len(spec_graph.hypotheses),
        "auth_required_operations": sum(1 for op in spec_graph.operations if op.auth_required),
    }
    return results, req_count, openapi_summary, har_summary


def run_dv_restaurant_benchmark(repo_dir: Path, python_bin: Path) -> dict[str, Any]:
    with _DvRestaurantServerProcess(repo_dir, python_bin) as srv:
        cases, reqs, oa_info, har_info = _run_suite(srv.base_url)

    return {
        "target": "theowni/Damn-Vulnerable-RESTaurant-API-Game",
        "openapi_synthesis": oa_info,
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
    parser = argparse.ArgumentParser(
        description="Live Damn Vulnerable RESTaurant authorization benchmark"
    )
    parser.add_argument("--repo-dir", required=True, type=Path)
    parser.add_argument("--python-bin", required=True, type=Path)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    report = run_dv_restaurant_benchmark(args.repo_dir, args.python_bin)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print_summary_and_cases(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
