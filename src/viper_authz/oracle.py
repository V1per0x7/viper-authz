"""Causal Subject-Scoped Non-Interference (CSNI) oracle for BOLA and BFLA verification."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .contracts import (
    AuthorizationAxis,
    LeakedWitness,
    ObservedResponse,
    ProofTier,
    SubjectContext,
    Verdict,
)
from .privacy import format_json_path, hmac_digest, mask_witness_preview

_NOISE_KEYS = frozenset(
    {
        "request_id",
        "requestid",
        "trace_id",
        "traceid",
        "correlation_id",
        "correlationid",
        "span_id",
        "timestamp",
        "server_time",
        "created_at",
        "updated_at",
        "generated_at",
        "nonce",
        "csrf_token",
        "csrftoken",
        "etag",
    }
)
_BOILERPLATE_OK_KEYS = frozenset(
    {
        "ok",
        "success",
        "status",
        "code",
        "message",
        "msg",
        "notice",
        "error",
        "version",
        "api_version",
    }
)
_ACL_KEYS = frozenset(
    {
        "acl",
        "shared_with",
        "collaborators",
        "members",
        "participants",
        "allowed_users",
        "viewers",
        "editors",
        "permissions",
    }
)
_IDENTITY_KEYS = frozenset(
    {
        "email",
        "username",
        "user",
        "user_id",
        "userid",
        "account_id",
        "accountid",
        "owner",
        "owner_id",
        "ownerid",
        "customer_id",
        "customerid",
        "seller_id",
        "sellerid",
        "buyer_id",
        "buyerid",
        "tenant_id",
        "tenantid",
        "sub",
    }
)
_TOP_COLLECTION_KEYS = frozenset(
    {
        "data",
        "items",
        "results",
        "users",
        "accounts",
        "records",
        "rows",
        "members",
        "customers",
        "orders",
        "profiles",
        "books",
        "list",
    }
)
_SPA_MARKERS = (
    "<app-root",
    'id="root"',
    'id="app"',
    "__next",
    "ng-version",
    "webpack",
    "<!doctype html",
)
_AUTH_DENY_MARKERS = (
    "unauthorized",
    "unauthenticated",
    "forbidden",
    "not authorized",
    "access denied",
    "access rejected",
    "permission denied",
    "insufficient permission",
    "authentication required",
    "authentication failure",
    "invalid token",
    "not allowed",
    "graphiql is disabled",
    "introspection is disabled",
)
_ALNUM_STRIP_RE = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class OracleEvaluation:
    """Structured decision emitted by any authorization verification oracle."""

    verdict: Verdict
    reason: str
    leakage_ratio: float = 0.0
    structural_congruence: float = 0.0
    proof_tier: ProofTier = ProofTier.TIER_0_NO_PROOF
    cleanup_verified: bool | None = None
    witness_count: int = 0
    matched_count: int = 0
    matched_witness_digests: tuple[str, ...] = ()
    leaked_witnesses: tuple[LeakedWitness, ...] = ()


@dataclass(frozen=True)
class _DecomposedJson:
    valid: bool
    is_collection_shape: bool
    multi_subject_collection: bool
    identity_record_count: int
    leaves: dict[tuple[str | int, ...], str]
    type_paths: set[tuple[tuple[str | int, ...], str]]
    acl_values: set[str]
    informative_leaves: dict[tuple[str | int, ...], str]
    all_values: set[str]
    alnum_skeletons: set[str]


def _normalize_headers(headers: Mapping[str, str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k, v in headers.items():
        key = str(k).strip().lower()
        if key:
            out.setdefault(key, []).append(str(v).strip().lower())
    return out


def has_uncontrolled_shared_cache(response: ObservedResponse) -> bool:
    """Return True when shared-cache headers prevent proving private ownership."""
    norm = _normalize_headers(response.headers)
    cc = ",".join(norm.get("cache-control", ()))
    if any(
        part.strip() == "public" or part.strip().startswith("s-maxage=") for part in cc.split(",")
    ):
        return True
    for raw_age in norm.get("age", ()):
        try:
            if int(raw_age) > 0:
                return True
        except ValueError:
            continue
    for hdr in ("x-cache", "x-cache-status", "cf-cache-status"):
        for val in norm.get(hdr, ()):
            if any(m in val for m in ("hit", "stale", "revalidated", "updating")):
                return True
    return False


def looks_like_html_or_spa(response: ObservedResponse) -> bool:
    norm = _normalize_headers(response.headers)
    ctype = ";".join(norm.get("content-type", ()))
    body_lower = (response.body or "").strip().lower()
    if not body_lower:
        return False
    if body_lower.startswith(("{", "[")):
        return False
    if "text/html" in ctype or body_lower.startswith("<"):
        return True
    return any(marker in body_lower for marker in _SPA_MARKERS)


def is_graphql_or_app_auth_denial(response: ObservedResponse) -> bool:
    """Detect GraphQL/JSON-RPC HTTP 200 responses that encode an authorization denial."""
    if not (200 <= response.status <= 299):
        return False
    body = (response.body or "").strip()
    if not body.startswith("{"):
        return False
    try:
        parsed = json.loads(body)
    except (TypeError, ValueError, json.JSONDecodeError):
        return False
    if not isinstance(parsed, dict):
        return False

    errors = parsed.get("errors")
    if isinstance(errors, list) and errors:
        data = parsed.get("data")
        data_empty = data is None or (
            isinstance(data, dict) and all(v is None or v == [] or v == {} for v in data.values())
        )
        msg_parts: list[str] = []
        for entry in errors:
            if isinstance(entry, dict):
                msg_parts.append(str(entry.get("message") or ""))
                ext = entry.get("extensions")
                if isinstance(ext, dict):
                    msg_parts.append(str(ext.get("code") or ""))
            else:
                msg_parts.append(str(entry))
        err_blob = " ".join(msg_parts).lower()
        has_auth_msg = any(marker in err_blob for marker in _AUTH_DENY_MARKERS)
        if data_empty and has_auth_msg:
            return True

    status_val = str(parsed.get("status") or "").strip().lower()
    msg_val = str(parsed.get("message") or parsed.get("error") or "").strip().lower()
    return status_val in {"fail", "error", "denied"} and any(
        marker in msg_val for marker in _AUTH_DENY_MARKERS
    )


def is_enforced_denial(
    response: ObservedResponse,
    extra_denial_statuses: Iterable[int] = (),
) -> bool:
    denial_codes = {401, 403, 404, 405, 410, 422}
    for code in extra_denial_statuses:
        denial_codes.add(int(code))
    if response.status in denial_codes:
        return True
    if response.status in {301, 302, 303, 307, 308}:
        loc = (response.redirect_location or "").lower()
        norm = _normalize_headers(response.headers)
        loc = loc or "".join(norm.get("location", ())).lower()
        return any(word in loc for word in ("login", "signin", "auth", "sso", "oauth", "denied"))
    return is_graphql_or_app_auth_denial(response)


def _norm_key(key: str) -> str:
    return key.replace("-", "_").strip().lower()


def _canonical_scalar(raw: object) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bool):
        return "true" if raw else "false"
    if isinstance(raw, int):
        return str(raw)
    if isinstance(raw, float):
        return f"{raw:g}" if math.isfinite(raw) else ""
    return str(raw).strip().lower()


def _alnum_skeleton(val: str) -> str:
    """Normalize punctuated structured IDs (phones, IBANs, serials) into alnum skeletons."""
    if not val or len(val) < 8:
        return ""
    # Only skeletonize strings carrying digits so ordinary English prose never collides.
    if not any(ch.isdigit() for ch in val):
        return ""
    if not any(sep in val for sep in ("-", "_", "+", " ", ".", "/", ":")):
        return ""
    stripped = _ALNUM_STRIP_RE.sub("", val.lower())
    return stripped if len(stripped) >= 8 else ""


def _build_leaked_witnesses(
    items: list[tuple[tuple[str | int, ...], str]],
    subject_digest: str,
    *,
    limit: int = 25,
) -> tuple[LeakedWitness, ...]:
    ordered = sorted(items, key=lambda x: format_json_path(x[0]))[:limit]
    return tuple(
        LeakedWitness(
            json_path=format_json_path(ap),
            redacted_value=mask_witness_preview(val),
            digest=hmac_digest(val, subject_digest),
        )
        for ap, val in ordered
    )


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_informative_scalar(path: tuple[str | int, ...], raw: object) -> tuple[bool, str]:
    if raw is None or isinstance(raw, bool):
        return False, ""
    last_key = _norm_key(str(next((p for p in reversed(path) if isinstance(p, str)), "")))
    if last_key in _NOISE_KEYS or last_key in _BOILERPLATE_OK_KEYS:
        return False, ""
    if isinstance(raw, str):
        val = raw.strip().lower()
        if not val or len(val) < 4:
            return False, ""
        return True, val
    if isinstance(raw, int):
        # Small enums (0..9) alone are poor witnesses unless tied to identity keys.
        if abs(raw) < 10 and last_key not in _IDENTITY_KEYS:
            return False, ""
        return True, str(raw)
    if isinstance(raw, float):
        if not math.isfinite(raw):
            return False, ""
        return True, f"{raw:g}"
    return False, ""


def _is_high_specificity_witness(path: tuple[str | int, ...], val: str) -> bool:
    """Guard 3-view (no R_{A->A}) confirmations against low-entropy static words."""
    last_key = _norm_key(str(next((p for p in reversed(path) if isinstance(p, str)), "")))
    if last_key in _IDENTITY_KEYS:
        return True
    if any(ch.isdigit() for ch in val) or "@" in val or " " in val:
        return True
    return len(val) >= 8 and _shannon_entropy(val) >= 2.2


def _decompose_json(body: str) -> _DecomposedJson:
    try:
        parsed = json.loads(body or "")
    except (TypeError, ValueError, json.JSONDecodeError):
        return _DecomposedJson(False, False, False, 0, {}, set(), set(), {}, set(), set())

    if not isinstance(parsed, (dict, list)):
        return _DecomposedJson(False, False, False, 0, {}, set(), set(), {}, set(), set())

    leaves: dict[tuple[str | int, ...], str] = {}
    informative_leaves: dict[tuple[str | int, ...], str] = {}
    type_paths: set[tuple[tuple[str | int, ...], str]] = set()
    acl_values: set[str] = set()
    all_values: set[str] = set()
    alnum_skeletons: set[str] = set()
    identity_records: set[tuple[tuple[str, str], ...]] = set()
    collection_shape = isinstance(parsed, list)
    envelope_list_lengths: list[int] = []

    def _record_scalar(path: tuple[str | int, ...], v: object, in_acl: bool) -> None:
        type_paths.add((path, type(v).__name__))
        val_str = _canonical_scalar(v)
        if val_str:
            leaves[path] = val_str
            all_values.add(val_str)
            skel = _alnum_skeleton(val_str)
            if skel:
                alnum_skeletons.add(skel)
            elif len(val_str) >= 8 and val_str.isalnum() and any(c.isdigit() for c in val_str):
                alnum_skeletons.add(val_str)
            if in_acl and len(val_str) >= 2:
                acl_values.add(val_str)
        inf_ok, inf_val = _is_informative_scalar(path, v)
        if inf_ok:
            informative_leaves[path] = inf_val

    def walk(node: object, path: tuple[str | int, ...], depth: int, in_acl: bool) -> None:
        nonlocal collection_shape
        if depth > 12:
            return
        if isinstance(node, dict):
            id_pairs: list[tuple[str, str]] = []
            for k, v in node.items():
                nk = _norm_key(str(k))
                if nk in _IDENTITY_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool):
                    sv = str(v).strip().lower()
                    if sv:
                        id_pairs.append((nk, sv[:160]))
            if id_pairs:
                identity_records.add(tuple(sorted(id_pairs)))

            for k, v in node.items():
                key_str = str(k)
                nk = _norm_key(key_str)
                child_path = (*path, key_str)
                child_acl = in_acl or (nk in _ACL_KEYS)
                if nk in _NOISE_KEYS:
                    continue
                if isinstance(v, list):
                    # Only root-level keys (depth == 0) in _TOP_COLLECTION_KEYS indicate a
                    # collection wrapper; child detail arrays inside a singleton object do not.
                    if depth == 0 and nk in _TOP_COLLECTION_KEYS:
                        envelope_list_lengths.append(len(v))
                        if any(isinstance(el, dict) for el in v) and len(v) != 1:
                            collection_shape = True
                    walk(v, child_path, depth + 1, child_acl)
                elif isinstance(v, dict):
                    walk(v, child_path, depth + 1, child_acl)
                else:
                    _record_scalar(child_path, v, child_acl)
            return

        if isinstance(node, list):
            for idx, item in enumerate(node[:100]):
                child_path = (*path, idx)
                if isinstance(item, (dict, list)):
                    walk(item, child_path, depth + 1, in_acl)
                else:
                    _record_scalar(child_path, item, in_acl)

    walk(parsed, (), 0, False)

    multi_subject = len(identity_records) > 1
    is_coll = bool(
        collection_shape
        or multi_subject
        or (any(n >= 2 for n in envelope_list_lengths) and len(identity_records) == 0)
    )
    return _DecomposedJson(
        valid=True,
        is_collection_shape=is_coll,
        multi_subject_collection=multi_subject,
        identity_record_count=len(identity_records),
        leaves=leaves,
        type_paths=type_paths,
        acl_values=acl_values,
        informative_leaves=informative_leaves,
        all_values=all_values,
        alnum_skeletons=alnum_skeletons,
    )


class CSNIOracle:
    """Causal Subject-Scoped Non-Interference (CSNI) verifier for BOLA/BFLA read & write."""

    def __init__(self, *, denial_statuses: Iterable[int] = ()) -> None:
        self.denial_statuses: frozenset[int] = frozenset(int(c) for c in denial_statuses)

    def _effective_denials(self, extra: Iterable[int]) -> frozenset[int]:
        if not extra:
            return self.denial_statuses
        return self.denial_statuses | frozenset(int(c) for c in extra)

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
        require_auth: bool = False,
        extra_denial_statuses: Iterable[int] = (),
    ) -> OracleEvaluation:
        """Classify a 3-view (or 4-view with R_{A->A}) read experiment on the verdict lattice."""
        if (
            victim_resp.is_transport_failure
            or attacker_resp.is_transport_failure
            or anon_resp.is_transport_failure
        ):
            return OracleEvaluation(
                verdict=Verdict.UNRESOLVED_TRANSPORT,
                reason="Transport error or gateway timeout prevents authorization decision",
            )
        if peer_self_resp is not None and peer_self_resp.is_transport_failure:
            peer_self_resp = None

        if (
            axis != AuthorizationAxis.VERTICAL
            and victim_ctx.subject_digest == attacker_ctx.subject_digest
        ):
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason="Victim and attacker subject contexts must be distinct",
            )

        if (
            not (200 <= victim_resp.status <= 299)
            or not (victim_resp.body or "").strip()
            or is_graphql_or_app_auth_denial(victim_resp)
        ):
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason=(
                    f"Victim reference baseline failed or denied access (HTTP {victim_resp.status})"
                ),
            )
        if looks_like_html_or_spa(victim_resp):
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason="Victim baseline returned HTML/SPA shell instead of API data",
            )

        denials = self._effective_denials(extra_denial_statuses)
        if is_enforced_denial(attacker_resp, denials):
            return OracleEvaluation(
                verdict=Verdict.NON_VULNERABLE_ENFORCED,
                reason=f"Access control enforced for attacker (HTTP {attacker_resp.status})",
            )

        if not (200 <= attacker_resp.status <= 299) or not (attacker_resp.body or "").strip():
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason=f"Attacker returned inconclusive status ({attacker_resp.status})",
            )

        if looks_like_html_or_spa(attacker_resp):
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason="Attacker response is an HTML/SPA shell, not API data",
            )

        if has_uncontrolled_shared_cache(victim_resp) or has_uncontrolled_shared_cache(
            attacker_resp
        ):
            return OracleEvaluation(
                verdict=Verdict.UNRESOLVED_SHARED_CACHE,
                reason="Shared-cache response headers prevent subject ownership attribution",
            )

        v_tree = _decompose_json(victim_resp.body)
        a_tree = _decompose_json(attacker_resp.body)
        if not v_tree.valid or not a_tree.valid:
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason="Non-JSON response lacks structured ownership semantics",
            )

        anon_ok = (
            (200 <= anon_resp.status <= 299)
            and not looks_like_html_or_spa(anon_resp)
            and not is_graphql_or_app_auth_denial(anon_resp)
        )
        anon_tree = (
            _decompose_json(anon_resp.body)
            if anon_ok
            else _DecomposedJson(False, False, False, 0, {}, set(), set(), {}, set(), set())
        )

        if axis == AuthorizationAxis.VERTICAL:
            return self._evaluate_vertical(
                v_tree, a_tree, anon_ok, anon_tree, victim_ctx, require_auth=require_auth
            )

        return self._evaluate_horizontal(
            victim_ctx=victim_ctx,
            attacker_ctx=attacker_ctx,
            v_tree=v_tree,
            a_tree=a_tree,
            anon_ok=anon_ok,
            anon_tree=anon_tree,
            peer_self_resp=peer_self_resp,
            require_auth=require_auth,
        )

    def evaluate_write(
        self,
        *,
        victim_ctx: SubjectContext,
        attacker_ctx: SubjectContext,
        victim_pre: ObservedResponse,
        attacker_write: ObservedResponse,
        victim_post: ObservedResponse,
        canary_value: str,
        peer_pre: ObservedResponse | None = None,
        peer_post: ObservedResponse | None = None,
        victim_mutated_override: bool | None = None,
        peer_mutated_override: bool | None = None,
        cleanup_verified: bool | None = None,
        extra_denial_statuses: Iterable[int] = (),
    ) -> OracleEvaluation:
        """Causal 4-phase state-change integrity oracle (Pre -> Write -> Post -> Restore).

        Separates true cross-subject write BOLA (``CONFIRMED_BOLA_WRITE``) from silent
        self-scoped 200/204 mutations (``NON_VULNERABLE_SELF_SCOPED``) and silent no-op
        writes (``NON_VULNERABLE_ENFORCED``).
        """
        if (
            victim_pre.is_transport_failure
            or attacker_write.is_transport_failure
            or victim_post.is_transport_failure
        ):
            return OracleEvaluation(
                verdict=Verdict.UNRESOLVED_TRANSPORT,
                reason="Transport failure during causal write-mutation cycle",
            )

        if victim_ctx.subject_digest == attacker_ctx.subject_digest:
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason="Write verification requires distinct victim and attacker subjects",
            )

        if is_enforced_denial(attacker_write, self._effective_denials(extra_denial_statuses)):
            return OracleEvaluation(
                verdict=Verdict.NON_VULNERABLE_ENFORCED,
                reason=f"Write access control enforced (HTTP {attacker_write.status})",
                cleanup_verified=True,
            )

        if not (200 <= attacker_write.status <= 299):
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason=f"Attacker write returned inconclusive HTTP {attacker_write.status}",
            )

        canary_norm = canary_value.strip().lower()
        if not canary_norm:
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason="Write oracle requires a non-empty mutation canary value",
            )

        if victim_mutated_override is not None:
            victim_mutated = victim_mutated_override
        else:
            pre_tree = _decompose_json(victim_pre.body)
            post_tree = _decompose_json(victim_post.body)
            if not pre_tree.valid or not post_tree.valid:
                return OracleEvaluation(
                    verdict=Verdict.BLOCKED_MISSING_FACT,
                    reason="Victim pre/post state reads are not valid JSON",
                )
            if canary_norm in pre_tree.all_values:
                return OracleEvaluation(
                    verdict=Verdict.BLOCKED_MISSING_FACT,
                    reason="Canary value already existed in victim pre-state",
                )
            victim_mutated = canary_norm in post_tree.all_values

        if victim_mutated:
            digest = hmac_digest(canary_norm, victim_ctx.subject_digest)
            write_path: tuple[str | int, ...] = ()
            if victim_mutated_override is None:
                post_tree_w = _decompose_json(victim_post.body)
                write_path = next(
                    (p for p, v in post_tree_w.leaves.items() if v == canary_norm), ()
                )
            lw = (
                LeakedWitness(
                    json_path=format_json_path(write_path),
                    redacted_value=mask_witness_preview(canary_norm),
                    digest=digest,
                ),
            )
            return OracleEvaluation(
                verdict=Verdict.CONFIRMED_BOLA_WRITE,
                reason="Cross-subject integrity violated: victim state mutated to attacker canary",
                leakage_ratio=1.0,
                structural_congruence=1.0,
                proof_tier=ProofTier.TIER_5_CAUSAL_WRITE_RESTORE,
                cleanup_verified=cleanup_verified,
                witness_count=1,
                matched_count=1,
                matched_witness_digests=(digest,) if digest else (),
                leaked_witnesses=lw,
            )

        if peer_mutated_override is not None:
            peer_mutated = peer_mutated_override
        elif peer_pre is not None and peer_post is not None:
            p_pre = _decompose_json(peer_pre.body)
            p_post = _decompose_json(peer_post.body)
            peer_mutated = (
                p_pre.valid
                and p_post.valid
                and canary_norm not in p_pre.all_values
                and canary_norm in p_post.all_values
            )
        else:
            peer_mutated = False

        if peer_mutated:
            return OracleEvaluation(
                verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
                reason=(
                    "Write endpoint ignored target path ID and mutated attacker's own record "
                    "while victim state remained invariant"
                ),
                proof_tier=ProofTier.TIER_5_CAUSAL_WRITE_RESTORE,
                cleanup_verified=cleanup_verified,
            )

        return OracleEvaluation(
            verdict=Verdict.NON_VULNERABLE_ENFORCED,
            reason="Write returned 2xx but victim state remained causally invariant (no-op)",
            proof_tier=ProofTier.TIER_5_CAUSAL_WRITE_RESTORE,
            cleanup_verified=True,
        )

    def _evaluate_public_exposure(
        self,
        *,
        v_tree: _DecomposedJson,
        a_tree: _DecomposedJson,
        anon_ok: bool,
        anon_tree: _DecomposedJson,
        victim_ctx: SubjectContext,
        require_auth: bool,
    ) -> OracleEvaluation | None:
        if not (anon_ok and anon_tree.valid and v_tree.informative_leaves):
            return None
        anon_vals = anon_tree.all_values
        v_vals = set(v_tree.informative_leaves.values())
        overlap = len(v_vals & anon_vals) / max(len(v_vals), 1)
        if overlap < 0.85:
            return None
        congruence = round(self._structural_congruence(v_tree, a_tree), 4)
        if not require_auth:
            return OracleEvaluation(
                verdict=Verdict.PUBLIC_BY_DESIGN,
                reason="Anonymous control exposes the same resource representation",
                structural_congruence=congruence,
            )
        items: list[tuple[tuple[str | int, ...], str]] = []
        seen: set[str] = set()
        for path, val in v_tree.informative_leaves.items():
            if val in anon_vals and val not in seen:
                seen.add(val)
                apath = next((ap for ap, av in anon_tree.leaves.items() if av == val), path)
                items.append((apath, val))
        digests = tuple(
            d for v in sorted(seen) if (d := hmac_digest(v, victim_ctx.subject_digest))
        )
        return OracleEvaluation(
            verdict=Verdict.CONFIRMED_UNAUTHENTICATED_EXPOSURE,
            reason=(
                "Missing authentication: protected route exposed victim data to anonymous caller"
            ),
            leakage_ratio=round(overlap, 4),
            structural_congruence=congruence,
            proof_tier=ProofTier.TIER_3_THREE_VIEW_SINGLETON,
            witness_count=len(v_tree.informative_leaves),
            matched_count=len(seen),
            matched_witness_digests=digests,
            leaked_witnesses=_build_leaked_witnesses(items, victim_ctx.subject_digest),
        )

    def _evaluate_horizontal(
        self,
        *,
        victim_ctx: SubjectContext,
        attacker_ctx: SubjectContext,
        v_tree: _DecomposedJson,
        a_tree: _DecomposedJson,
        anon_ok: bool,
        anon_tree: _DecomposedJson,
        peer_self_resp: ObservedResponse | None,
        require_auth: bool = False,
    ) -> OracleEvaluation:
        # Public-by-design (or unauthenticated exposure when require_auth=True) check FIRST.
        anon_vals = anon_tree.all_values if anon_tree.valid else set()
        anon_skels = anon_tree.alnum_skeletons if anon_tree.valid else set()
        public_ev = self._evaluate_public_exposure(
            v_tree=v_tree,
            a_tree=a_tree,
            anon_ok=anon_ok,
            anon_tree=anon_tree,
            victim_ctx=victim_ctx,
            require_auth=require_auth,
        )
        if public_ev is not None:
            return public_ev

        if v_tree.multi_subject_collection:
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason="Response is a multi-subject collection rather than single-owner state",
            )

        # Parse optional R_{A->A} peer baseline to strip caller-scoped & boilerplate constants.
        peer_vals: set[str] = set()
        peer_skels: set[str] = set()
        peer_inf: dict[tuple[str | int, ...], str] = {}
        peer_valid = False
        if (
            peer_self_resp is not None
            and 200 <= peer_self_resp.status <= 299
            and not is_graphql_or_app_auth_denial(peer_self_resp)
        ):
            peer_tree = _decompose_json(peer_self_resp.body)
            if peer_tree.valid:
                peer_valid = True
                peer_vals = peer_tree.all_values
                peer_skels = peer_tree.alnum_skeletons
                peer_inf = peer_tree.informative_leaves

        # Subject-homogeneous collection theorem:
        # Without R_{A->A}, any collection shape fails closed. With R_{A->A}, shared global lists
        # cancel out via W_V = Leaves(R_V) \ Leaves(R_{A->A}) = empty, while per-user private
        # collections (e.g. GET /users/{id}/notes) retain victim-exclusive witnesses!
        if v_tree.is_collection_shape and not peer_valid:
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason=(
                    "Collection response requires R_{A->A} peer baseline to prove per-subject scope"
                ),
            )

        # Collaborative ACL check: attacker is explicitly authorized on the object
        attacker_principals = {p.strip().lower() for p in attacker_ctx.principal_ids if p.strip()}
        if attacker_principals and (
            (attacker_principals & v_tree.acl_values) or (attacker_principals & a_tree.acl_values)
        ):
            return OracleEvaluation(
                verdict=Verdict.SHARED_COLLABORATIVE,
                reason="Attacker principal is explicitly listed in object ACL/collaborators",
                structural_congruence=self._structural_congruence(v_tree, a_tree),
            )

        # Compute victim-exclusive private witness leaves W_V
        witnesses: dict[tuple[str | int, ...], str] = {}
        for path, val in v_tree.informative_leaves.items():
            skel = _alnum_skeleton(val)
            if val in anon_vals or val in peer_vals:
                continue
            if skel and (skel in anon_skels or skel in peer_skels):
                continue
            witnesses[path] = val

        congruence = self._structural_congruence(v_tree, a_tree)
        a_inf_vals = set(a_tree.informative_leaves.values())

        leaked_values: list[str] = []
        leaked_items: list[tuple[tuple[str | int, ...], str]] = []
        high_spec_leaks = 0
        seen_vals: set[str] = set()
        for path, w_val in witnesses.items():
            matched_same_path = a_tree.informative_leaves.get(path) == w_val
            matched_projected = (len(w_val) >= 4 or w_val in a_inf_vals) and (
                w_val in a_tree.all_values
            )
            w_skel = _alnum_skeleton(w_val)
            matched_reformatted = bool(w_skel and w_skel in a_tree.alnum_skeletons)
            if (matched_same_path or matched_projected or matched_reformatted) and (
                w_val not in seen_vals
            ):
                seen_vals.add(w_val)
                leaked_values.append(w_val)
                if matched_same_path:
                    attacker_path = path
                elif matched_projected:
                    attacker_path = next(
                        (ap for ap, av in a_tree.leaves.items() if av == w_val), path
                    )
                else:
                    attacker_path = next(
                        (ap for ap, av in a_tree.leaves.items() if _alnum_skeleton(av) == w_skel),
                        path,
                    )
                leaked_items.append((attacker_path, w_val))
                if _is_high_specificity_witness(path, w_val):
                    high_spec_leaks += 1

        if not witnesses:
            return OracleEvaluation(
                verdict=Verdict.BLOCKED_MISSING_FACT,
                reason="No victim-exclusive informative witnesses could be isolated",
                structural_congruence=round(congruence, 4),
            )

        # Self-scoped check: victim & attacker have distinct records (witnesses non-empty),
        # yet attacker's request for victim's URL returned attacker's own record R_{A->A}.
        if not leaked_values and peer_valid and peer_inf:
            shared_self = sum(
                1 for p, val in a_tree.informative_leaves.items() if peer_inf.get(p) == val
            )
            self_ratio = shared_self / max(len(peer_inf), 1)
            if self_ratio >= 0.70:
                return OracleEvaluation(
                    verdict=Verdict.NON_VULNERABLE_SELF_SCOPED,
                    reason="Endpoint ignored target object ID and returned attacker's own record",
                    structural_congruence=round(congruence, 4),
                    proof_tier=ProofTier.TIER_4_CAUSAL_4VIEW,
                )

        # In 3-view mode (no R_{A->A}), require either >= 1 high-specificity witness or >= 2
        # independent witnesses to resist single-word static boilerplate false positives.
        if leaked_values and (peer_valid or high_spec_leaks >= 1 or len(leaked_values) >= 2):
            leakage_ratio = len(leaked_values) / max(len(witnesses), 1)
            digests = tuple(
                d for v in sorted(leaked_values) if (d := hmac_digest(v, victim_ctx.subject_digest))
            )
            leaked_witnesses = _build_leaked_witnesses(leaked_items, victim_ctx.subject_digest)
            tier = (
                ProofTier.TIER_4_CAUSAL_4VIEW
                if peer_valid
                else ProofTier.TIER_3_THREE_VIEW_SINGLETON
            )
            return OracleEvaluation(
                verdict=Verdict.CONFIRMED_BOLA,
                reason=(
                    "Cross-subject non-interference violated: "
                    f"{len(leaked_values)}/{len(witnesses)} victim-exclusive witnesses leaked "
                    "while anonymous control was isolated"
                ),
                leakage_ratio=round(leakage_ratio, 4),
                structural_congruence=round(congruence, 4),
                proof_tier=tier,
                witness_count=len(witnesses),
                matched_count=len(leaked_values),
                matched_witness_digests=digests,
                leaked_witnesses=leaked_witnesses,
            )

        return OracleEvaluation(
            verdict=Verdict.BLOCKED_MISSING_FACT,
            reason=(
                "Attacker returned 2xx JSON without provable victim-exclusive witness disclosure"
            ),
            leakage_ratio=0.0,
            structural_congruence=round(congruence, 4),
            witness_count=len(witnesses),
            matched_count=0,
        )

    def _evaluate_vertical(
        self,
        v_tree: _DecomposedJson,
        a_tree: _DecomposedJson,
        anon_ok: bool,
        anon_tree: _DecomposedJson,
        victim_ctx: SubjectContext,
        *,
        require_auth: bool = False,
    ) -> OracleEvaluation:
        anon_vals = anon_tree.all_values if anon_tree.valid else set()
        public_ev = self._evaluate_public_exposure(
            v_tree=v_tree,
            a_tree=a_tree,
            anon_ok=anon_ok,
            anon_tree=anon_tree,
            victim_ctx=victim_ctx,
            require_auth=require_auth,
        )
        if public_ev is not None:
            return public_ev

        witnesses = {
            path: val for path, val in v_tree.informative_leaves.items() if val not in anon_vals
        }
        leaked: list[str] = []
        leaked_v_items: list[tuple[tuple[str | int, ...], str]] = []
        seen_v: set[str] = set()
        for path, val in witnesses.items():
            same = a_tree.informative_leaves.get(path) == val
            if (same or val in a_tree.all_values) and val not in seen_v:
                seen_v.add(val)
                leaked.append(val)
                a_path = (
                    path
                    if same
                    else next((ap for ap, av in a_tree.leaves.items() if av == val), path)
                )
                leaked_v_items.append((a_path, val))
        congruence = self._structural_congruence(v_tree, a_tree)
        if leaked or (congruence >= 0.65 and len(a_tree.informative_leaves) >= 1 and not anon_ok):
            digests = tuple(
                d for v in sorted(set(leaked)) if (d := hmac_digest(v, victim_ctx.subject_digest))
            )
            leaked_witnesses = _build_leaked_witnesses(leaked_v_items, victim_ctx.subject_digest)
            ratio = len(leaked) / max(len(witnesses), 1) if witnesses else congruence
            return OracleEvaluation(
                verdict=Verdict.CONFIRMED_BFLA,
                reason="Unprivileged actor reached privileged payload denied to anonymous control",
                leakage_ratio=round(ratio, 4),
                structural_congruence=round(congruence, 4),
                proof_tier=ProofTier.TIER_3_THREE_VIEW_SINGLETON,
                witness_count=len(witnesses),
                matched_count=len(set(leaked)),
                matched_witness_digests=digests,
                leaked_witnesses=leaked_witnesses,
            )
        return OracleEvaluation(
            verdict=Verdict.BLOCKED_MISSING_FACT,
            reason="Attacker 2xx response lacks privileged functional state evidence",
            structural_congruence=round(congruence, 4),
        )

    @staticmethod
    def _structural_congruence(v_tree: _DecomposedJson, a_tree: _DecomposedJson) -> float:
        if not v_tree.type_paths or not a_tree.type_paths:
            return 0.0
        inter = len(v_tree.type_paths & a_tree.type_paths)
        return inter / max(len(v_tree.type_paths), 1)
