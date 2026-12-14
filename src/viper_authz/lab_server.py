"""In-process loopback HTTP testbed server for CSNI benchmark scenarios."""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

VICTIM_TOKEN = "tok_victim_subject_alpha"
ATTACKER_TOKEN = "tok_attacker_subject_beta"
ADMIN_TOKEN = "tok_privileged_admin_gamma"


class _LabState:
    def __init__(self) -> None:
        self.orders: dict[str, dict[str, Any]] = {}
        self.invoices: dict[str, dict[str, Any]] = {}
        self.medical: dict[str, dict[str, Any]] = {}
        self.shipments: dict[str, dict[str, Any]] = {}
        self.exports: dict[str, dict[str, Any]] = {}
        self.tokens: dict[str, dict[str, Any]] = {}
        self.tenants: dict[str, dict[str, Any]] = {}
        self.docs: dict[str, dict[str, Any]] = {}
        self.phones: dict[str, dict[str, Any]] = {}
        self.profiles_email: dict[str, str] = {
            "victim": "victim@orig.test",
            "attacker": "attacker@orig.test",
        }
        self.profiles_bio: dict[str, str] = {
            "victim": "victim_original_bio",
            "attacker": "attacker_original_bio",
        }
        self.counter = 0

    def next_handle(self, prefix: str) -> str:
        self.counter += 1
        return f"{prefix}_{self.counter}_{uuid.uuid4().hex[:8]}"


def _make_handler(state: _LabState) -> type[BaseHTTPRequestHandler]:
    class _LabHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _actor(self) -> str:
            auth = (self.headers.get("Authorization") or "").strip()
            if auth == f"Bearer {VICTIM_TOKEN}":
                return "victim"
            if auth == f"Bearer {ATTACKER_TOKEN}":
                return "attacker"
            if auth == f"Bearer {ADMIN_TOKEN}":
                return "admin"
            return "anonymous"

        def _send_json(
            self,
            status: int,
            payload: object,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else {}

        def do_POST(self) -> None:
            actor = self._actor()
            path = urlsplit(self.path).path
            if actor == "anonymous":
                self._send_json(401, {"error": "authentication required"})
                return

            if path == "/api/orders":
                oid = str(uuid.uuid4())
                state.orders[oid] = {
                    "id": oid,
                    "owner_id": f"uid_{actor}_100",
                    "email": f"{actor}@private.test",
                    "item": "hardware-key" if actor == "victim" else "sticker",
                    "total": 199.0 if actor == "victim" else 5.0,
                }
                self._send_json(201, {"id": oid})
                return

            if path == "/api/invoices":
                iid = state.next_handle("inv")
                state.invoices[iid] = {
                    "id": iid,
                    "owner_email": f"{actor}@billing.test",
                    "billing_secret": f"secret-{actor}-bank-4491",
                    "line_items": [
                        {"sku": "GPU-POD", "qty": 2},
                        {"sku": "NVME-VOL", "qty": 1},
                    ],
                }
                self._send_json(201, {"id": iid})
                return

            if path == "/api/medical":
                mid = state.next_handle("med")
                state.medical[mid] = {
                    "record_key": mid,
                    "mrn": f"MRN-{actor.upper()}-8841",
                    "diagnosis": f"Confidential diagnosis note for {actor}",
                    "iban_last4": "9012" if actor == "victim" else "1144",
                }
                self._send_json(201, {"record_key": mid})
                return

            if path == "/api/shipments":
                sid = state.next_handle("shp")
                state.shipments[sid] = {
                    "id": sid,
                    "recipient_name": f"Recipient {actor.title()} Private",
                    "destination_address": (
                        "742 Evergreen Terrace Unit 9" if actor == "victim" else "100 Main Ave"
                    ),
                    "delivery_pin": "pin-7841" if actor == "victim" else "pin-1200",
                }
                self._send_json(201, state.shipments[sid])
                return

            if path == "/api/reports/export":
                body = self._read_json()
                eid = body.get("report_id")
                if eid == "__create__":
                    new_id = state.next_handle("rep")
                    state.exports[new_id] = {
                        "report_id": new_id,
                        "owner": actor,
                        "audit_finding": f"Sensitive POST report payload for {actor}",
                    }
                    self._send_json(201, {"report_id": new_id})
                    return
                if isinstance(eid, str) and eid in state.exports:
                    self._send_json(200, state.exports[eid])
                    return
                self._send_json(404, {"error": "not found"})
                return

            if path == "/api/secrets":
                tid = state.next_handle("sec")
                state.tokens[tid] = {
                    "ref": tid,
                    "private_note": f"Encrypted backup seed alias for {actor}",
                    "vault_code": "vault-alpha-91" if actor == "victim" else "vault-beta-22",
                }
                self._send_json(201, {"ref": tid})
                return

            if path == "/api/tenants":
                tid = state.next_handle("ten")
                state.tenants[tid] = {
                    "id": tid,
                    "tenant": {
                        "name": f"Org-{actor}",
                        "billing": {
                            "tax_id": "TAX-VICTIM-7710" if actor == "victim" else "TAX-PEER-001",
                            "plan": "enterprise",
                        },
                    },
                }
                self._send_json(201, {"id": tid})
                return

            if path == "/api/docs":
                did = state.next_handle("doc")
                state.docs[did] = {
                    "id": did,
                    "owner_id": "principal_victim",
                    "title": f"Shared Roadmap by {actor}",
                    "acl": ["principal_attacker"],
                }
                self._send_json(201, {"id": did})
                return

            if path == "/api/contacts":
                cid = state.next_handle("cnt")
                state.phones[cid] = {
                    "id": cid,
                    "display": f"Contact {actor}",
                    "phone": "+1-555-849-2011" if actor == "victim" else "+1-555-000-1111",
                }
                self._send_json(201, state.phones[cid])
                return

            if path == "/api/graphql":
                body = self._read_json()
                q = str(body.get("query") or "")
                if "victimOrder" in q:
                    if actor == "victim":
                        self._send_json(
                            200,
                            {
                                "data": {
                                    "victimOrder": {
                                        "orderCode": "ORD-GQL-7741",
                                        "secret": "gql-private-note",
                                    }
                                }
                            },
                        )
                    else:
                        self._send_json(
                            200,
                            {
                                "data": {"victimOrder": None},
                                "errors": [{"message": "Forbidden: not authorized for order"}],
                            },
                        )
                    return

            self._send_json(404, {"error": "unknown endpoint"})

        def do_PUT(self) -> None:
            actor = self._actor()
            parts = [p for p in urlsplit(self.path).path.split("/") if p]
            if actor == "anonymous":
                self._send_json(401, {"error": "unauthorized"})
                return
            body = self._read_json()

            if len(parts) == 4 and parts[:2] == ["api", "accounts"] and parts[3] == "bio":
                target_user = parts[2]
                if target_user in state.profiles_bio:
                    state.profiles_bio[target_user] = str(body.get("bio") or "")
                    self._send_json(200, {"status": "updated"})
                    return

            if (
                len(parts) == 4
                and parts[:2] == ["api", "accounts"]
                and parts[3] == "email"
                and actor in state.profiles_email
            ):
                state.profiles_email[actor] = str(body.get("email") or "")
                self.send_response(204)
                self.end_headers()
                return

            if len(parts) == 4 and parts[:2] == ["api", "accounts"] and parts[3] == "noop":
                target_user = parts[2]
                if target_user == actor and target_user in state.profiles_bio:
                    state.profiles_bio[target_user] = str(body.get("bio") or "")
                self._send_json(200, {"ok": True, "status": "accepted"})
                return

            self._send_json(404, {"error": "not found"})

        def do_GET(self) -> None:
            actor = self._actor()
            path = urlsplit(self.path).path
            parts = [p for p in path.split("/") if p]

            if len(parts) == 3 and parts[:2] == ["api", "orders"]:
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if obj := state.orders.get(parts[2]):
                    self._send_json(200, obj)
                    return

            if len(parts) == 3 and parts[:2] == ["api", "invoices"]:
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if obj := state.invoices.get(parts[2]):
                    self._send_json(200, obj)
                    return

            if len(parts) == 3 and parts[:2] == ["api", "medical"]:
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if obj := state.medical.get(parts[2]):
                    self._send_json(200, obj)
                    return

            if len(parts) == 4 and parts[:2] == ["api", "shipments"] and parts[3] == "label":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if obj := state.shipments.get(parts[2]):
                    self._send_json(
                        200,
                        {
                            "label_dest": obj["destination_address"],
                            "drop_code": obj["delivery_pin"],
                            "carrier": "UPS",
                        },
                    )
                    return

            if path == "/api/secrets":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                qs = urlsplit(self.path).query
                ref_val = dict(p.split("=", 1) for p in qs.split("&") if "=" in p).get("ref", "")
                if obj := state.tokens.get(ref_val):
                    self._send_json(200, obj)
                    return

            if len(parts) == 3 and parts[:2] == ["api", "tenants"]:
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if obj := state.tenants.get(parts[2]):
                    self._send_json(200, obj)
                    return

            if path == "/api/admin/audit-export":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(
                    200,
                    {
                        "audit_stream": "prod-cluster-east",
                        "total_tenants": 412,
                        "compliance_export_id": "exp_991102_admin",
                    },
                )
                return

            if len(parts) == 3 and parts[:2] == ["api", "enforced"]:
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if actor != "victim":
                    self._send_json(403, {"error": "forbidden: not object owner"})
                    return
                self._send_json(
                    200,
                    {"id": parts[2], "owner": "victim", "secret": "private-enforced-val"},
                )
                return

            if len(parts) == 4 and parts[:3] == ["api", "profile", "lookup"]:
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(
                    200,
                    {
                        "user_id": f"uid_{actor}_self",
                        "email": f"{actor}@corp.test",
                        "private_bio": f"Self profile notes strictly belonging to {actor}",
                        "tier": "enterprise",
                    },
                )
                return

            if path == "/api/catalog/public-widget":
                self._send_json(
                    200,
                    {
                        "slug": "public-widget",
                        "title": "Open Specification Guide",
                        "author_id": "catalog_editorial_team",
                        "price": 29.0,
                    },
                )
                return

            if path == "/api/cached-summary":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(
                    200,
                    {"account_id": "acct_victim_cache", "note": "cached payload"},
                    extra_headers={"Cache-Control": "public, s-maxage=120", "Age": "17"},
                )
                return

            if len(parts) == 3 and parts[:2] == ["api", "docs"]:
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if obj := state.docs.get(parts[2]):
                    self._send_json(200, obj)
                    return

            if path == "/api/directory/feed":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(
                    200,
                    {
                        "items": [
                            {"user_id": "usr_alpha_001", "handle": "alpha-member"},
                            {"user_id": "usr_beta_002", "handle": "beta-member"},
                        ]
                    },
                )
                return

            if path == "/api/vault/status":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if actor == "victim":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "notice": "Record loaded",
                            "items": [{"key": "vault_k_99"}],
                            "secret": "victim-vault-credential",
                            "request_id": uuid.uuid4().hex,
                        },
                    )
                else:
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "notice": "Record loaded",
                            "items": [],
                            "secret": "",
                            "request_id": uuid.uuid4().hex,
                        },
                    )
                return

            if path == "/api/spa-fallback":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                raw = b'<!doctype html><html><body><div id="root"></div></body></html>'
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/api/upstream-502":
                if actor == "victim":
                    self._send_json(200, {"id": "ok-1", "secret": "victim-secret-502"})
                elif actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                else:
                    self._send_json(502, {"error": "bad gateway"})
                return

            if len(parts) == 3 and parts[:2] == ["api", "accounts"]:
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                target_user = parts[2]
                if target_user != actor:
                    self._send_json(403, {"error": "forbidden"})
                    return
                self._send_json(
                    200,
                    {
                        "username": target_user,
                        "email": state.profiles_email.get(target_user, ""),
                        "bio": state.profiles_bio.get(target_user, ""),
                    },
                )
                return

            if len(parts) == 4 and parts[:2] == ["api", "users"] and parts[3] == "notes":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if parts[2] == "victim":
                    self._send_json(
                        200,
                        [
                            {"owner_id": "uid_victim", "body": "Victim private therapy note 1"},
                            {"owner_id": "uid_victim", "body": "Victim private tax plan 2026"},
                        ],
                    )
                else:
                    self._send_json(
                        200,
                        [{"owner_id": "uid_attacker", "body": "Attacker grocery list alpha"}],
                    )
                return

            if path == "/api/announcements":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(
                    200,
                    [
                        {"id": "ann_1", "title": "Scheduled maintenance Sunday 02:00 UTC"},
                        {"id": "ann_2", "title": "Q4 security awareness training"},
                    ],
                )
                return

            if len(parts) == 4 and parts[:2] == ["api", "contacts"] and parts[3] == "dialer":
                if actor == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if obj := state.phones.get(parts[2]):
                    digits = "".join(ch for ch in str(obj["phone"]) if ch.isdigit())
                    self._send_json(200, {"dial_number": digits, "region": "US"})
                    return

            self._send_json(404, {"error": "not found"})

    return _LabHandler


@contextmanager
def start_lab_server() -> Iterator[str]:
    """Start the local loopback HTTP testbed and yield its base URL."""
    state = _LabState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    raw_host = server.server_address[0]
    host = raw_host.decode("ascii") if isinstance(raw_host, bytes) else raw_host
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
