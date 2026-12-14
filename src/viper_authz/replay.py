"""Fail-closed exact HTTP replay executor with strict scope & work-policy enforcement."""

from __future__ import annotations

import time
import urllib.error
import urllib.request

from .contracts import (
    ActorRole,
    ExactReplayRequest,
    ObservedResponse,
    ScopePolicy,
    SubjectContext,
    TargetTransportCircuit,
    TargetWorkPolicy,
    TargetWorkRuntime,
    classify_transport_failure,
)
from .privacy import bearer_auth_value, cookie_header_value

_IDENTITY_HEADER_NAMES = frozenset({"authorization", "cookie"})


class ExactReplayUnavailable(RuntimeError):
    """Fail-closed refusal raised before unsafe/inexact target I/O is attempted."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def derive_role_headers(
    base_headers: dict[str, str],
    subject: SubjectContext,
) -> dict[str, str]:
    """Strip base identity headers and inject only the target actor's credentials."""
    cleaned = {
        k: v for k, v in base_headers.items() if k.strip().lower() not in _IDENTITY_HEADER_NAMES
    }
    if subject.role == ActorRole.ANONYMOUS:
        return cleaned

    for k, v in subject.headers.items():
        if k.strip():
            cleaned[k.strip()] = str(v)
    if subject.token:
        bearer = bearer_auth_value(subject.token)
        if bearer:
            cleaned["Authorization"] = bearer
    cookie_hdr = cookie_header_value(subject.cookies)
    if cookie_hdr:
        cleaned["Cookie"] = cookie_hdr
    return cleaned


class ExactReplayExecutor:
    """Executes scope-authorized, budget-metered exact HTTP role replays."""

    def __init__(
        self,
        *,
        scope: ScopePolicy | None = None,
        policy: TargetWorkPolicy | None = None,
        circuit: TargetTransportCircuit | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.scope = scope or ScopePolicy()
        self.policy = policy or TargetWorkPolicy(owner="csni_verifier", request_cap=500)
        self.runtime = TargetWorkRuntime(self.policy)
        self.circuit = circuit or TargetTransportCircuit()
        self.timeout_seconds = max(0.1, float(timeout_seconds))
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )

    def send(
        self,
        request: ExactReplayRequest,
        *,
        subject: SubjectContext,
        role_override: ActorRole | None = None,
    ) -> ObservedResponse:
        """Execute one exact replay after scope, non-GET, and budget checks."""
        effective_role = role_override or subject.role
        if request.method not in {"GET", "HEAD", "OPTIONS"} and not request.exact_non_get:
            raise ExactReplayUnavailable("non_get_without_exact_request")

        allowed, scope_reason = self.scope.authorize_url(request.url, method=request.method)
        if not allowed:
            raise ExactReplayUnavailable(f"scope_rejected:{scope_reason}")

        if self.circuit.unavailable:
            raise ExactReplayUnavailable("target_unavailable")

        if not self.runtime.reserve():
            raise ExactReplayUnavailable(self.runtime.stop_reason or "budget_exhausted")

        headers = derive_role_headers(dict(request.headers), subject)
        body_bytes = request.body.encode("utf-8") if request.body is not None else None
        if body_bytes is not None and request.content_type and "Content-Type" not in headers:
            headers["Content-Type"] = request.content_type

        req = urllib.request.Request(
            request.url,
            data=body_bytes,
            headers=headers,
            method=request.method,
        )
        t0 = time.monotonic()
        try:
            with self._opener.open(req, timeout=self.timeout_seconds) as resp:
                raw_body = resp.read(256_000).decode("utf-8", errors="replace")
                resp_headers = {k: v for k, v in resp.headers.items()}
                status = int(resp.status)
                self.circuit.observe_http_status(status)
                return ObservedResponse(
                    role=effective_role,
                    status=status,
                    headers=resp_headers,
                    body=raw_body,
                    url=request.url,
                    redirect_location=resp_headers.get("Location", ""),
                    duration_ms=int((time.monotonic() - t0) * 1000),
                )
        except urllib.error.HTTPError as http_err:
            raw_body = http_err.read(256_000).decode("utf-8", errors="replace")
            resp_headers = {k: v for k, v in http_err.headers.items()} if http_err.headers else {}
            status = int(http_err.code)
            self.circuit.observe_http_status(status)
            return ObservedResponse(
                role=effective_role,
                status=status,
                headers=resp_headers,
                body=raw_body,
                url=request.url,
                redirect_location=resp_headers.get("Location", ""),
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        except Exception as err:
            reason = classify_transport_failure(err)
            self.circuit.observe_transport_failure(reason)
            return ObservedResponse(
                role=effective_role,
                status=0,
                url=request.url,
                transport_error=reason,
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        finally:
            self.runtime.release()
