"""Comparison baseline oracles used in ablation and live-target benchmarks."""

from __future__ import annotations

import json
import re
from difflib import SequenceMatcher

from .contracts import (
    AuthorizationAxis,
    ObservedResponse,
    SubjectContext,
    Verdict,
)
from .oracle import (
    OracleEvaluation,
    has_uncontrolled_shared_cache,
    looks_like_html_or_spa,
)


class NaiveStatus200Oracle:
    """Flags any HTTP 2xx attacker response as an authorization failure."""

    def evaluate(
        self,
        *,
        axis: AuthorizationAxis,
        victim_ctx: SubjectContext,
        attacker_ctx: SubjectContext,
        victim_resp: ObservedResponse,
        attacker_resp: ObservedResponse,
        anon_resp: ObservedResponse,
        peer_self_resp: ObservedResponse | None = None,
    ) -> OracleEvaluation:
        if attacker_resp.is_transport_failure:
            return OracleEvaluation(Verdict.UNRESOLVED_TRANSPORT, "transport failure")
        if 200 <= attacker_resp.status <= 299:
            verdict = (
                Verdict.CONFIRMED_BFLA
                if axis == AuthorizationAxis.VERTICAL
                else Verdict.CONFIRMED_BOLA
            )
            return OracleEvaluation(verdict, "attacker returned HTTP 2xx", 1.0, 1.0)
        return OracleEvaluation(Verdict.NON_VULNERABLE_ENFORCED, "attacker denied")

    def evaluate_write(
        self,
        *,
        attacker_write: ObservedResponse,
        **_: object,
    ) -> OracleEvaluation:
        if attacker_write.is_transport_failure:
            return OracleEvaluation(Verdict.UNRESOLVED_TRANSPORT, "transport failure")
        if 200 <= attacker_write.status <= 299:
            return OracleEvaluation(Verdict.CONFIRMED_BOLA_WRITE, "write returned HTTP 2xx", 1.0)
        return OracleEvaluation(Verdict.NON_VULNERABLE_ENFORCED, "write denied")


class BodySimilarityOracle:
    """Flags HTTP 2xx attacker responses matching the victim body above threshold."""

    def __init__(self, threshold: float = 0.70) -> None:
        self.threshold = threshold

    def evaluate(
        self,
        *,
        axis: AuthorizationAxis,
        victim_ctx: SubjectContext,
        attacker_ctx: SubjectContext,
        victim_resp: ObservedResponse,
        attacker_resp: ObservedResponse,
        anon_resp: ObservedResponse,
        peer_self_resp: ObservedResponse | None = None,
    ) -> OracleEvaluation:
        if attacker_resp.is_transport_failure or victim_resp.is_transport_failure:
            return OracleEvaluation(Verdict.UNRESOLVED_TRANSPORT, "transport failure")
        if not (200 <= attacker_resp.status <= 299):
            return OracleEvaluation(Verdict.NON_VULNERABLE_ENFORCED, "non-2xx attacker")
        if (
            200 <= anon_resp.status <= 299
            and SequenceMatcher(None, attacker_resp.body, anon_resp.body).ratio() >= 0.85
        ):
            return OracleEvaluation(Verdict.PUBLIC_BY_DESIGN, "matches anonymous")
        sim = SequenceMatcher(None, victim_resp.body, attacker_resp.body).ratio()
        if sim >= self.threshold:
            verdict = (
                Verdict.CONFIRMED_BFLA
                if axis == AuthorizationAxis.VERTICAL
                else Verdict.CONFIRMED_BOLA
            )
            return OracleEvaluation(
                verdict, f"body similarity {sim:.2f} >= {self.threshold}", sim, sim
            )
        return OracleEvaluation(Verdict.BLOCKED_MISSING_FACT, f"low similarity {sim:.2f}")

    def evaluate_write(
        self,
        *,
        attacker_write: ObservedResponse,
        **_: object,
    ) -> OracleEvaluation:
        if attacker_write.is_transport_failure:
            return OracleEvaluation(Verdict.UNRESOLVED_TRANSPORT, "transport failure")
        if 200 <= attacker_write.status <= 299:
            return OracleEvaluation(
                Verdict.CONFIRMED_BOLA_WRITE,
                "write returned 2xx without pre/post proof",
                1.0,
            )
        return OracleEvaluation(Verdict.NON_VULNERABLE_ENFORCED, "write non-2xx")


class ViperV1HeuristicOracle:
    """Reproduces the legacy regex-fingerprint oracle without structural witness diffing."""

    _UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
    _EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
    _USER_FIELD_RE = re.compile(
        r'"(?:user_id|userId|account_id|accountId|owner_id|ownerId|'
        r'customer_id|customerId)":\s*"([^"]{4,})"',
        re.I,
    )
    _PREFIX_RE = re.compile(r"[a-z]{2,8}_[a-zA-Z0-9]{8,}")

    def evaluate(
        self,
        *,
        axis: AuthorizationAxis,
        victim_ctx: SubjectContext,
        attacker_ctx: SubjectContext,
        victim_resp: ObservedResponse,
        attacker_resp: ObservedResponse,
        anon_resp: ObservedResponse,
        peer_self_resp: ObservedResponse | None = None,
    ) -> OracleEvaluation:
        if victim_resp.is_transport_failure or attacker_resp.is_transport_failure:
            return OracleEvaluation(Verdict.UNRESOLVED_TRANSPORT, "transport failure")
        if attacker_resp.status in {401, 403, 404, 405, 410} or not (
            200 <= attacker_resp.status <= 299
        ):
            return OracleEvaluation(Verdict.NON_VULNERABLE_ENFORCED, "denied or non-2xx")
        if has_uncontrolled_shared_cache(victim_resp) or has_uncontrolled_shared_cache(
            attacker_resp
        ):
            return OracleEvaluation(Verdict.UNRESOLVED_SHARED_CACHE, "shared cache")
        if looks_like_html_or_spa(attacker_resp):
            return OracleEvaluation(Verdict.BLOCKED_MISSING_FACT, "html shell")

        if axis == AuthorizationAxis.VERTICAL:
            if 200 <= anon_resp.status <= 299:
                return OracleEvaluation(Verdict.PUBLIC_BY_DESIGN, "anon 200")
            return OracleEvaluation(Verdict.CONFIRMED_BFLA, "v1 vertical 200 with anon denied")

        try:
            parsed = json.loads(victim_resp.body)
        except (TypeError, ValueError):
            return OracleEvaluation(Verdict.BLOCKED_MISSING_FACT, "not json")
        if not isinstance(parsed, dict) or self._marks_collection(parsed):
            return OracleEvaluation(Verdict.BLOCKED_MISSING_FACT, "v1 classified as collection")

        fps = self._extract_fingerprints(victim_resp.body)
        a_low = attacker_resp.body.lower()
        anon_low = anon_resp.body.lower()
        matched = [fp for fp in fps if fp in a_low and fp not in anon_low]
        if matched:
            return OracleEvaluation(Verdict.CONFIRMED_BOLA, "v1 regex fingerprint matched", 1.0)
        return OracleEvaluation(Verdict.BLOCKED_MISSING_FACT, "no v1 regex fingerprint match")

    def evaluate_write(
        self,
        *,
        attacker_write: ObservedResponse,
        **_: object,
    ) -> OracleEvaluation:
        if attacker_write.is_transport_failure:
            return OracleEvaluation(Verdict.UNRESOLVED_TRANSPORT, "transport failure")
        if attacker_write.status in {401, 403, 404}:
            return OracleEvaluation(Verdict.NON_VULNERABLE_ENFORCED, "write denied")
        return OracleEvaluation(Verdict.BLOCKED_MISSING_FACT, "v1 lacks write-mutation oracle")

    def _marks_collection(self, node: object, depth: int = 0) -> bool:
        if isinstance(node, list):
            return depth == 0 or any(isinstance(x, (dict, list)) for x in node)
        if isinstance(node, dict) and depth <= 8:
            return any(self._marks_collection(v, depth + 1) for v in node.values())
        return False

    def _extract_fingerprints(self, body: str) -> list[str]:
        candidates: list[str] = []
        candidates.extend(self._USER_FIELD_RE.findall(body))
        candidates.extend(self._EMAIL_RE.findall(body))
        candidates.extend(self._UUID_RE.findall(body))
        candidates.extend(self._PREFIX_RE.findall(body))
        return list(dict.fromkeys(c.strip().lower() for c in candidates if len(c.strip()) >= 8))[
            :10
        ]
