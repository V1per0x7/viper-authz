"""SARIF 2.1.0 serializer for viper-authz verification findings."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, is_dataclass
from typing import Any

from .contracts import Verdict

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "VIPER-BOLA-READ",
        "name": "BrokenObjectLevelAuthorizationRead",
        "shortDescription": {"text": "Broken Object Level Authorization (BOLA Read)"},
        "fullDescription": {
            "text": (
                "Victim-exclusive JSON object leaves leaked to an unauthorized peer caller "
                "while anonymous access remained denied or disjoint."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "api", "OWASP-API1", "CWE-639"]},
    },
    {
        "id": "VIPER-BOLA-WRITE",
        "name": "BrokenObjectLevelAuthorizationWrite",
        "shortDescription": {"text": "Broken Object Level Authorization (BOLA Write)"},
        "fullDescription": {
            "text": (
                "An unauthorized caller mutated another subject's persisted state, confirmed "
                "via pre/post state comparison with post-test rollback verification."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "api", "OWASP-API1", "CWE-639"]},
    },
    {
        "id": "VIPER-BFLA",
        "name": "BrokenFunctionLevelAuthorization",
        "shortDescription": {"text": "Broken Function Level Authorization (BFLA)"},
        "fullDescription": {
            "text": (
                "An unprivileged caller accessed a privileged operation and observed payload "
                "or schema parity denied to anonymous controls."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "api", "OWASP-API5", "CWE-285"]},
    },
    {
        "id": "VIPER-UNAUTH-EXPOSURE",
        "name": "UnauthenticatedDataExposure",
        "shortDescription": {"text": "Missing authentication on protected route"},
        "fullDescription": {
            "text": (
                "An anonymous caller received >= 85% of a protected route's informative "
                "JSON payload when authentication was marked required."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "api", "OWASP-API2", "CWE-306"]},
    },
    {
        "id": "VIPER-AUTHZ-INFO",
        "name": "AuthorizationCheckResult",
        "shortDescription": {"text": "Non-vulnerable or abstained authorization check"},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["security", "api"]},
    },
)

_VERDICT_TO_RULE = {
    Verdict.CONFIRMED_BOLA.value: ("VIPER-BOLA-READ", "error"),
    Verdict.CONFIRMED_BOLA_WRITE.value: ("VIPER-BOLA-WRITE", "error"),
    Verdict.CONFIRMED_BFLA.value: ("VIPER-BFLA", "error"),
    Verdict.CONFIRMED_UNAUTHENTICATED_EXPOSURE.value: ("VIPER-UNAUTH-EXPOSURE", "error"),
}

_CONFIRMED_VERDICTS = frozenset(_VERDICT_TO_RULE.keys())


def _to_dict(item: Any) -> dict[str, Any]:
    if is_dataclass(item) and not isinstance(item, type):
        raw = asdict(item)
        return raw if isinstance(raw, dict) else {}
    if isinstance(item, Mapping):
        return dict(item)
    raise TypeError(f"Unsupported finding object for SARIF: {type(item).__name__}")


def _enum_str(val: object) -> str:
    return str(getattr(val, "value", val))


def findings_to_sarif(
    findings: Sequence[Any],
    *,
    tool_version: str = "0.4.0",
    include_safe: bool = False,
) -> dict[str, Any]:
    """Convert VerificationFinding instances or dicts into a SARIF 2.1.0 document."""
    results: list[dict[str, Any]] = []
    for raw_item in findings:
        item = _to_dict(raw_item)
        verdict = _enum_str(item.get("verdict") or "")
        if not include_safe and verdict not in _CONFIRMED_VERDICTS:
            continue

        rule_id, level = _VERDICT_TO_RULE.get(verdict, ("VIPER-AUTHZ-INFO", "note"))
        method = str(item.get("method") or "GET").upper()
        endpoint = str(item.get("endpoint_template") or "/")
        case_id = str(item.get("case_id") or "")
        reason = str(item.get("reason") or "")
        proof_tier = _enum_str(item.get("proof_tier") or "tier0_no_proof")
        axis = _enum_str(item.get("axis") or "horizontal")
        raw_witnesses = item.get("leaked_witnesses") or ()
        leaked_paths = [
            str(w.get("json_path"))
            for w in raw_witnesses
            if isinstance(w, Mapping) and w.get("json_path")
        ]
        msg_suffix = f" Leaked paths: {', '.join(leaked_paths[:5])}." if leaked_paths else ""

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"[{verdict}] {method} {endpoint}: {reason}{msg_suffix}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": endpoint.lstrip("/") or "api"},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": f"{method} {endpoint}",
                                "fullyQualifiedName": f"{method} {endpoint}",
                                "kind": "endpoint",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {
                    "caseId": case_id,
                    "operationId": str(item.get("operation_id") or ""),
                },
                "properties": {
                    "case_id": case_id,
                    "verdict": verdict,
                    "proof_tier": proof_tier,
                    "axis": axis,
                    "leakage_ratio": item.get("leakage_ratio", 0.0),
                    "structural_congruence": item.get("structural_congruence", 0.0),
                    "cleanup_verified": item.get("cleanup_verified"),
                    "leaked_paths": leaked_paths,
                    "matched_witness_digests": list(item.get("matched_witness_digests") or ()),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "viper-authz",
                        "version": tool_version,
                        "informationUri": "https://github.com/V1per0x7/viper-authz",
                        "rules": list(_RULES),
                    }
                },
                "results": results,
            }
        ],
    }
