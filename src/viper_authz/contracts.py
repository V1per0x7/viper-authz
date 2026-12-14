"""Typed domain contracts, verdict lattice, scope bounds, and transport budgets."""

from __future__ import annotations

import math
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urlsplit

CONTRACT_VERSION = 2

MAX_REQUEST_CAP = 10_000
MAX_CONCURRENCY = 8
MAX_RATE_RPS = 1_000.0
MAX_DEADLINE_SECONDS = 3_600.0
MAX_TRANSPORT_FAILURES = 50


class Verdict(StrEnum):
    """Fail-closed epistemic verification lattice for API authorization."""

    CONFIRMED_BOLA = "confirmed_bola"
    CONFIRMED_BOLA_WRITE = "confirmed_bola_write"
    CONFIRMED_BFLA = "confirmed_bfla"
    CONFIRMED_UNAUTHENTICATED_EXPOSURE = "confirmed_unauthenticated_exposure"
    NON_VULNERABLE_ENFORCED = "non_vulnerable_enforced"
    NON_VULNERABLE_SELF_SCOPED = "non_vulnerable_self_scoped"
    PUBLIC_BY_DESIGN = "public_by_design"
    SHARED_COLLABORATIVE = "shared_collaborative"
    UNRESOLVED_SHARED_CACHE = "unresolved_shared_cache"
    UNRESOLVED_TRANSPORT = "unresolved_transport"
    BLOCKED_MISSING_FACT = "blocked_missing_fact"

    @property
    def is_confirmed_vulnerability(self) -> bool:
        return self in {
            Verdict.CONFIRMED_BOLA,
            Verdict.CONFIRMED_BOLA_WRITE,
            Verdict.CONFIRMED_BFLA,
            Verdict.CONFIRMED_UNAUTHENTICATED_EXPOSURE,
        }

    @property
    def is_safe_negated(self) -> bool:
        return self in {
            Verdict.NON_VULNERABLE_ENFORCED,
            Verdict.NON_VULNERABLE_SELF_SCOPED,
            Verdict.PUBLIC_BY_DESIGN,
            Verdict.SHARED_COLLABORATIVE,
        }

    @property
    def is_abstention(self) -> bool:
        return self in {
            Verdict.UNRESOLVED_SHARED_CACHE,
            Verdict.UNRESOLVED_TRANSPORT,
            Verdict.BLOCKED_MISSING_FACT,
        }


class ProofTier(StrEnum):
    """Evidence strength tier separating causal 4/5-view proofs from 3-view proofs."""

    TIER_5_CAUSAL_WRITE_RESTORE = "tier5_causal_write_restore"
    TIER_4_CAUSAL_4VIEW = "tier4_causal_4view"
    TIER_3_THREE_VIEW_SINGLETON = "tier3_three_view_singleton"
    TIER_0_NO_PROOF = "tier0_no_proof"


class AuthorizationAxis(StrEnum):
    HORIZONTAL = "horizontal"
    VERTICAL = "vertical"
    OBJECT_READ = "object_read"


class ActorRole(StrEnum):
    VICTIM = "victim"
    ATTACKER = "attacker"
    ANONYMOUS = "anonymous"
    PEER_SELF = "peer_self"


class AccountingMode(StrEnum):
    EXACT = "exact"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class SubjectContext:
    """Validated actor identity context without exposing raw secrets in reports."""

    role: ActorRole
    subject_digest: str
    principal_ids: tuple[str, ...] = ()
    token: str = ""
    cookies: Mapping[str, str] = field(default_factory=dict)
    headers: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.subject_digest or not self.subject_digest.strip():
            raise ValueError("subject_digest must be a non-empty opaque identifier")

    def __repr__(self) -> str:
        return (
            f"SubjectContext(role={self.role.value!r}, "
            f"subject_digest={self.subject_digest!r}, "
            f"has_token={bool(self.token.strip())!r}, "
            f"cookie_count={len(self.cookies)!r})"
        )


@dataclass(frozen=True)
class ExactReplayRequest:
    """Immutable exact HTTP request definition required before network replay."""

    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: str | None = None
    content_type: str = ""
    exact_non_get: bool = True

    def __post_init__(self) -> None:
        method = self.method.strip().upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            raise ValueError(f"unsupported HTTP method: {self.method!r}")
        object.__setattr__(self, "method", method)
        parsed = urlsplit(self.url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("replay request URL must use http or https with authority")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("replay request URL must not embed userinfo credentials")


@dataclass(frozen=True)
class ObservedResponse:
    """Single HTTP observation for one role against a target operation."""

    role: ActorRole
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: str = ""
    url: str = ""
    transport_error: str = ""
    redirect_location: str = ""
    duration_ms: int = 0

    @property
    def is_transport_failure(self) -> bool:
        return bool(self.transport_error) or self.status <= 0 or self.status in {502, 503, 504}


@dataclass(frozen=True)
class InsertionLocusV1:
    """Value-free structural location where a bound object reference can be injected."""

    location: str
    path: tuple[str | int, ...]
    occurrence: int = 0
    value_kind: str = "string"
    required: bool = True

    def __post_init__(self) -> None:
        from .operation_graph import validate_insertion_locus

        validate_insertion_locus(self)


@dataclass(frozen=True)
class OperationEdgeV1:
    """Value-free causal relationship between two API operations."""

    edge_type: str
    peer_operation_id: str
    peer_occurrence_id: str
    object_type: str
    binding_slot_id: str
    confidence: str = "observed"

    def __post_init__(self) -> None:
        from .operation_graph import validate_operation_edge

        validate_operation_edge(self)


@dataclass(frozen=True)
class PrivateBindingSlotV1:
    """Value-free structural mapping from producer response path to consumer locus."""

    binding_slot_id: str
    producer_operation_id: str
    producer_occurrence_id: str
    producer_response_location: str
    producer_response_path: tuple[str | int, ...]
    target_locus: InsertionLocusV1
    value_kind: str
    stability: str = "session"

    def __post_init__(self) -> None:
        from .operation_graph import validate_private_binding_slot

        validate_private_binding_slot(self)


@dataclass(frozen=True)
class OperationRecordV1:
    """Value-free canonical operation descriptor."""

    schema_version: int
    operation_id: str
    occurrence_id: str
    endpoint_template: str
    method: str
    request_media_type: str
    loci: tuple[InsertionLocusV1, ...]
    role: str
    auth_required: bool
    source_stage: str
    observation: str
    edges: tuple[OperationEdgeV1, ...] = ()
    private_slots: tuple[PrivateBindingSlotV1, ...] = ()

    def __post_init__(self) -> None:
        from .operation_graph import validate_operation_record

        validate_operation_record(self)


@dataclass(frozen=True)
class AuthorizationHypothesisV1:
    """Value-free causal authorization test hypothesis over one producer/consumer pair."""

    schema_version: int
    hypothesis_id: str
    axis: AuthorizationAxis
    producer_operation_id: str
    consumer_operation_id: str
    object_slot_id: str
    victim_role: str = "victim"
    attacker_role: str = "attacker"


@dataclass(frozen=True)
class ScopePolicy:
    """Explicit fail-closed target scope boundary for any live HTTP replay."""

    allowed_hosts: tuple[str, ...] = ()
    allow_loopback: bool = True
    allow_private_non_loopback: bool = False
    allow_state_changing_methods: bool = False

    def authorize_url(self, url: str, *, method: str = "GET") -> tuple[bool, str]:
        try:
            parsed = urlsplit(url)
        except ValueError:
            return False, "invalid_url"
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False, "invalid_scheme_or_host"
        if parsed.username is not None or parsed.password is not None:
            return False, "userinfo_forbidden"

        norm_method = method.strip().upper()
        if norm_method not in {"GET", "HEAD", "OPTIONS"} and not self.allow_state_changing_methods:
            # POST reads (e.g. GraphQL / search-by-id) must explicitly opt in if non-GET.
            return False, "non_get_requires_explicit_opt_in"

        host = parsed.hostname.lower().rstrip(".")
        allowed = {h.lower().rstrip(".") for h in self.allowed_hosts if h.strip()}
        if host in allowed:
            return True, "explicit_allowlist"

        is_loopback = host in {"localhost", "127.0.0.1", "::1"}
        if is_loopback and self.allow_loopback:
            return True, "loopback_lab"

        return False, f"host_not_in_scope:{host}"


@dataclass(frozen=True)
class TargetWorkPolicy:
    """Immutable request, concurrency, and monotonic deadline bounds."""

    owner: str
    request_cap: int
    concurrency_cap: int = 2
    max_rps: float = 50.0
    deadline_monotonic: float | None = None
    accounting_mode: AccountingMode = AccountingMode.EXACT

    def __post_init__(self) -> None:
        if not self.owner or not self.owner.strip():
            raise ValueError("owner is required")
        if self.request_cap < 0 or self.request_cap > MAX_REQUEST_CAP:
            raise ValueError("request_cap out of bounds")
        if self.concurrency_cap < 1 or self.concurrency_cap > MAX_CONCURRENCY:
            raise ValueError("concurrency_cap out of bounds")
        if not math.isfinite(self.max_rps) or self.max_rps <= 0 or self.max_rps > MAX_RATE_RPS:
            raise ValueError("max_rps out of bounds")

    def execution_reason(self, *, clock: Callable[[], float] = time.monotonic) -> str:
        if self.deadline_monotonic is not None and clock() >= self.deadline_monotonic:
            return "deadline_exhausted"
        return ""


class TargetTransportCircuit:
    """Thread-safe consecutive transport-failure circuit breaker."""

    def __init__(self, failure_threshold: int = 5) -> None:
        if failure_threshold < 1 or failure_threshold > MAX_TRANSPORT_FAILURES:
            raise ValueError("failure_threshold out of bounds")
        self._threshold = failure_threshold
        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self.last_failure_reason = ""
        self.unavailable = False

    def observe_http_status(self, status: int) -> bool:
        valid = 100 <= int(status) <= 599
        if valid:
            with self._lock:
                self._consecutive_failures = 0
        return valid

    def observe_transport_failure(self, reason: str) -> None:
        with self._lock:
            self._consecutive_failures += 1
            self.last_failure_reason = reason
            if self._consecutive_failures >= self._threshold:
                self.unavailable = True


class TargetWorkRuntime:
    """Thread-safe exact request & pacing meter bound to one TargetWorkPolicy."""

    def __init__(
        self,
        policy: TargetWorkPolicy,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.policy = policy
        self._clock = clock
        self._sleeper = sleeper
        self._lock = threading.Lock()
        self.requests_attempted = 0
        self.in_flight = 0
        self.blocked_by_budget = 0
        self.stop_reason = ""
        self._next_allowed_at = 0.0

    def reserve(self) -> bool:
        sleep_for = 0.0
        with self._lock:
            reason = self.policy.execution_reason(clock=self._clock)
            if reason:
                self.stop_reason = reason
                self.blocked_by_budget += 1
                return False
            if self.requests_attempted >= self.policy.request_cap:
                self.stop_reason = "request_cap_reached"
                self.blocked_by_budget += 1
                return False
            if self.in_flight >= self.policy.concurrency_cap:
                self.stop_reason = "concurrency_deferred"
                return False
            now = self._clock()
            interval = 1.0 / self.policy.max_rps
            if self._next_allowed_at > now:
                sleep_for = self._next_allowed_at - now
                self._next_allowed_at += interval
            else:
                self._next_allowed_at = now + interval
            self.requests_attempted += 1
            self.in_flight += 1

        if sleep_for > 0:
            self._sleeper(min(sleep_for, 1.0))
        return True

    def release(self) -> None:
        with self._lock:
            if self.in_flight > 0:
                self.in_flight -= 1


def classify_transport_failure(error: object) -> str:
    """Map an exception into a safe, low-cardinality transport failure code."""
    if isinstance(error, (TimeoutError, socket.timeout)):
        return "transport_timeout"
    if isinstance(error, ssl.SSLError):
        return "transport_tls"
    if isinstance(error, socket.gaierror):
        return "transport_dns"
    if isinstance(error, ConnectionResetError):
        return "transport_reset"
    if isinstance(error, OSError):
        return "transport_network"
    return "transport_error"


@dataclass(frozen=True)
class LeakedWitness:
    """Path-attributed redacted summary of one leaked victim-exclusive JSON leaf."""

    json_path: str
    redacted_value: str
    digest: str = ""


@dataclass(frozen=True)
class VerificationFinding:
    """Redacted, schema-validated authorization verification result."""

    case_id: str
    endpoint_template: str
    method: str
    axis: AuthorizationAxis
    verdict: Verdict
    reason: str
    leakage_ratio: float
    structural_congruence: float
    proof_tier: ProofTier = ProofTier.TIER_0_NO_PROOF
    cleanup_verified: bool | None = None
    matched_witness_digests: tuple[str, ...] = ()
    witness_count: int = 0
    matched_count: int = 0
    operation_id: str = ""
    hypothesis_id: str = ""
    evidence_summary: str = ""
    leaked_witnesses: tuple[LeakedWitness, ...] = ()
