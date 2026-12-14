"""Tests for zero-dependency OpenAPI 3.x and dynamic causal HAR graph synthesis."""

from __future__ import annotations

import json
from dataclasses import asdict

from viper_authz.graph_synthesis import (
    _parse_simple_openapi_yaml,
    operation_graph_from_openapi,
    synthesize_causal_graph_from_har,
)


def test_openapi_json_synthesis_infers_auth_loci_and_causal_hypotheses() -> None:
    spec = {
        "openapi": "3.0.1",
        "servers": [{"url": "https://api.example.test"}],
        "paths": {
            "/v1/orders": {
                "post": {"security": [{"bearerAuth": []}]},
                "get": {"security": [{"bearerAuth": []}]},
            },
            "/v1/orders/{order_id}": {
                "get": {"security": [{"bearerAuth": []}]},
                "put": {"security": [{"bearerAuth": []}]},
                "delete": {"security": [{"bearerAuth": []}]},
            },
            "/v1/health": {
                "get": {},
            },
        },
    }
    graph = operation_graph_from_openapi(json.dumps(spec))
    assert len(graph.operations) == 6
    assert len(graph.hypotheses) == 3

    by_key = {(op.method, op.endpoint_template): op for op in graph.operations}
    assert by_key[("GET", "https://api.example.test/v1/health")].auth_required is False
    assert by_key[("POST", "https://api.example.test/v1/orders")].auth_required is True
    assert by_key[("GET", "https://api.example.test/v1/orders/{param}")].auth_required is True
    assert by_key[("GET", "https://api.example.test/v1/orders/{param}")].loci[0].path == (2,)


def test_openapi_pure_python_yaml_parser_handles_realistic_spec() -> None:
    yaml_spec = """
openapi: 3.0.1
info:
  title: Sample API
servers:
  - url: http://localhost:8080
paths:
  /books/v1:
    get:
      summary: Public index
    post:
      security:
        - bearerAuth: []
      summary: Create book
  /books/v1/{book_title}:
    get:
      security:
        - bearerAuth: []
      summary: Read book
  /users/v1/register:
    post:
      summary: Register
  /users/v1/{username}/email:
    put:
      security:
        - bearerAuth: []
      summary: Update email
"""
    # Exercise both the pure-Python YAML parser directly and the high-level OpenAPI entry point
    parsed = _parse_simple_openapi_yaml(yaml_spec)
    assert parsed["servers"][0]["url"] == "http://localhost:8080"
    assert "/books/v1/{book_title}" in parsed["paths"]

    graph = operation_graph_from_openapi(yaml_spec)
    assert len(graph.operations) == 5
    # POST /books/v1 -> GET /books/v1/{param}; POST /users/v1/register -> PUT .../email
    assert len(graph.hypotheses) == 2
    by_key = {(op.method, op.endpoint_template): op for op in graph.operations}
    assert by_key[("GET", "http://localhost:8080/books/v1")].auth_required is False
    assert by_key[("POST", "http://localhost:8080/books/v1")].auth_required is True
    assert by_key[("PUT", "http://localhost:8080/users/v1/{param}/email")].auth_required is True


def test_dynamic_har_synthesis_links_handles_across_path_query_json_without_leaking_values() -> (
    None
):
    raw_uuid = "9a3d14f0-88b2-4e11-9c77-112233445566"
    raw_ref = "tok_opaque_secret_7741"
    raw_body_id = "inv_private_90812"

    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.app.test/v1/workspaces",
                        "postData": {
                            "mimeType": "application/json",
                            "text": '{"name":"alpha"}',
                        },
                    },
                    "response": {
                        "status": 201,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps(
                                {
                                    "workspace": {
                                        "id": raw_uuid,
                                        "export_ref": raw_ref,
                                        "invoice_id": raw_body_id,
                                    }
                                }
                            ),
                        },
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": f"https://api.app.test/v1/workspaces/{raw_uuid}",
                    },
                    "response": {"status": 200, "content": {"text": "{}"}},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": f"https://api.app.test/v1/exports?ref={raw_ref}",
                    },
                    "response": {"status": 200, "content": {"text": "{}"}},
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.app.test/v1/invoices/lookup",
                        "postData": {
                            "mimeType": "application/json",
                            "text": json.dumps({"target": {"invoice": raw_body_id}}),
                        },
                    },
                    "response": {"status": 200, "content": {"text": "{}"}},
                },
            ]
        }
    }

    graph = synthesize_causal_graph_from_har(har)
    assert len(graph.operations) == 4
    assert len(graph.hypotheses) == 3

    # Verify zero raw minted handle values survive anywhere in the serialized output graph
    dumped = json.dumps(
        {
            "operations": [asdict(op) for op in graph.operations],
            "hypotheses": [asdict(h) for h in graph.hypotheses],
        }
    )
    assert raw_uuid not in dumped
    assert raw_ref not in dumped
    assert raw_body_id not in dumped

    # Verify exact producer response paths were bound onto consumer operations
    producer = next(
        op for op in graph.operations if op.endpoint_template.endswith("/v1/workspaces")
    )
    bound_paths = {
        slot.producer_response_path
        for op in graph.operations
        for slot in op.private_slots
        if slot.producer_operation_id == producer.operation_id
    }
    assert ("workspace", "id") in bound_paths
    assert ("workspace", "export_ref") in bound_paths
    assert ("workspace", "invoice_id") in bound_paths
