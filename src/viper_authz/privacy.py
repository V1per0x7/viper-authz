"""Privacy boundary, credential redaction, and subject-scoped HMAC witness digests."""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_COOKIE_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_SENSITIVE_PATH_MARKERS = frozenset(
    {
        "activate",
        "activation",
        "callback",
        "confirm",
        "invite",
        "magic",
        "oauth",
        "recover",
        "recovery",
        "reset",
        "secret",
        "session",
        "token",
        "verify",
        "verification",
    }
)
_PUBLIC_URL_FIELDS = frozenset(
    {
        "endpoint",
        "url",
        "test_url",
        "target",
        "probe_url",
        "redirect_url",
        "callback_url",
    }
)
_SECRET_KEY_FRAGMENTS = (
    "token",
    "cookie",
    "authorization",
    "password",
    "passwd",
    "secret",
    "apikey",
    "credential",
    "privatekey",
    "session",
)
_URL_RE = re.compile(r"https?://[^\s<>\"'`]+")
_REL_QUERY_RE = re.compile(r"(?<![A-Za-z0-9_.:/-])(/[^\s<>\"'`?]*\?[^\s<>\"'`]+)")


def looks_secret_key(key: object) -> bool:
    """Return True if a field name likely holds authentication or secret material."""
    normalized = re.sub(r"[^a-z0-9]", "", str(key or "").lower())
    if not normalized or normalized.endswith("count"):
        return False
    if normalized in {"hasauth", "hasvalidsession", "secretstatus"}:
        return False
    return any(marker in normalized for marker in _SECRET_KEY_FRAGMENTS)


def redact_url_path(path: str) -> str:
    """Mask credential-like path segments while keeping route templates readable."""
    parts = str(path or "").split("/")
    safe: list[str] = []
    previous = ""
    for raw in parts:
        segment = str(raw or "")
        high_entropy = bool(
            len(segment) >= 24
            and re.fullmatch(r"[A-Za-z0-9._~+=-]+", segment)
            and any(c.isalpha() for c in segment)
            and any(c.isdigit() for c in segment)
        )
        jwt_like = segment.count(".") == 2 and len(segment) >= 24
        if segment and (
            (previous.lower() in _SENSITIVE_PATH_MARKERS and len(segment) >= 8)
            or high_entropy
            or jwt_like
        ):
            safe.append("[REDACTED]")
        else:
            safe.append(segment)
        previous = segment
    return "/".join(safe)


def redact_public_text(value: object) -> str:
    """Scrub bearer tokens, cookies, API keys, JWTs, and private keys from text."""
    text = str(value or "")
    text = re.sub(
        r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)\s*:\s*).*$",
        r"\1[REDACTED]",
        text,
    )
    text = re.sub(
        r"(?i)(authorization\s*[:=]\s*(?:bearer\s+)?)[^\s,;'\"}]+",
        r"\1[REDACTED]",
        text,
    )
    text = re.sub(
        r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+",
        r"\1[REDACTED]",
        text,
    )
    secret_name = (
        r"(?:access[_-]?token|refresh[_-]?token|auth[_-]?token|token|api[_-]?key|"
        r"password|passwd|secret|session(?:id)?|cookie)"
    )
    text = re.sub(
        rf"(?i)([\"']?{secret_name}[\"']?\s*:\s*[\"']?)[^\"',}}\s]+",
        r"\1[REDACTED]",
        text,
    )
    text = re.sub(
        rf"(?i)(\b{secret_name}\s*=\s*)[^&;\s'\"]+",
        r"\1[REDACTED]",
        text,
    )
    standalone = (
        (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
        (r"\bAIza[0-9A-Za-z_-]{35}\b", "[REDACTED_GOOGLE_KEY]"),
        (r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "[REDACTED_GITHUB_TOKEN]"),
        (r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b", "[REDACTED_API_KEY]"),
        (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "[REDACTED_JWT]"),
    )
    for pattern, repl in standalone:
        text = re.sub(pattern, repl, text)
    text = re.sub(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?"
        r"(?:-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|$)",
        "[REDACTED_PRIVATE_KEY]",
        text,
    )
    return text


def redact_public_url(value: object) -> str:
    """Preserve endpoint structure while stripping query values and sensitive path tokens."""
    raw = str(value or "").strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return redact_public_text(raw)

    query = urlencode([(name, "") for name, _ in parse_qsl(parts.query, keep_blank_values=True)])
    if not parts.scheme and not parts.netloc:
        return urlunsplit(("", "", redact_url_path(parts.path), query, ""))
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return redact_public_text(raw)
    host = parts.hostname
    try:
        port = parts.port
    except ValueError:
        return "[REDACTED_URL]"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((parts.scheme, netloc, redact_url_path(parts.path), query, ""))


def redact_public_value(value: object) -> str:
    """Redact both credential patterns and replayable URL parameter values."""
    text = redact_public_text(value)
    text = _URL_RE.sub(lambda m: redact_public_url(m.group(0)), text)
    return _REL_QUERY_RE.sub(lambda m: redact_public_url(m.group(0)), text)


def redact_public_payload(
    value: object,
    key: str = "",
    depth: int = 0,
    seen: set[int] | None = None,
) -> object:
    """Recursively scrub secrets and query values from structured public payloads."""
    if seen is None:
        seen = set()
    if depth > 12:
        return "[TRUNCATED]"
    if looks_secret_key(key) and not isinstance(value, bool):
        return "" if value == "" else "[REDACTED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if key.lower() in _PUBLIC_URL_FIELDS or key.lower().endswith("_url"):
            return redact_public_url(value)
        return redact_public_value(value)
    if isinstance(value, (dict, list, tuple)):
        marker = id(value)
        if marker in seen:
            return "[CIRCULAR]"
        seen.add(marker)
        try:
            if isinstance(value, dict):
                return {
                    str(k): redact_public_payload(v, str(k), depth + 1, seen)
                    for k, v in value.items()
                }
            return [redact_public_payload(item, key, depth + 1, seen) for item in value]
        finally:
            seen.remove(marker)
    return redact_public_value(value)


def hmac_digest(value: str, key: str, *, prefix: str = "hmac-sha256:") -> str:
    """Produce a keyed non-reversible digest so raw victim witnesses never leak."""
    normalized = str(value or "").strip().lower()
    if not normalized or not key:
        return ""
    mac = hmac.new(key.encode("utf-8"), normalized.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}{mac}"


_SIMPLE_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\Z")


def format_json_path(path: tuple[str | int, ...]) -> str:
    """Render a decomposed leaf tuple into a canonical JSONPath string."""
    if not path:
        return "$"
    parts = ["$"]
    for seg in path:
        if isinstance(seg, int):
            parts.append(f"[{seg}]")
        elif _SIMPLE_KEY_RE.fullmatch(seg):
            parts.append(f".{seg}")
        else:
            escaped = seg.replace('"', '\\"')
            parts.append(f'["{escaped}"]')
    return "".join(parts)


def mask_witness_preview(value: object) -> str:
    """Mask raw witness scalar values so diff reports show field shape without leaking PII."""
    scrubbed = redact_public_value(value).strip()
    if not scrubbed:
        return ""
    if "[REDACTED" in scrubbed:
        return scrubbed
    if "@" in scrubbed:
        local, domain = scrubbed.split("@", 1)
        head = local[:1] if len(local) >= 2 else ""
        return f"{head}***@{domain}"
    if len(scrubbed) <= 5:
        return "*" * len(scrubbed)
    if len(scrubbed) <= 9:
        return f"{scrubbed[:1]}***{scrubbed[-1:]}"
    return f"{scrubbed[:2]}***{scrubbed[-2:]}"


def bearer_auth_value(token: str) -> str:
    """Normalize an Authorization Bearer header value safely (rejecting control chars)."""
    raw = str(token or "").strip()
    if not raw or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return ""
    return raw if raw.lower().startswith("bearer ") else f"Bearer {raw}"


def cookie_header_value(cookies: object) -> str:
    """Serialize cookies safely while dropping control characters or semicolons."""
    if isinstance(cookies, Mapping):
        items = list(cookies.items())
    elif isinstance(cookies, list):
        items = [
            (item.get("name"), item.get("value", ""))
            for item in cookies
            if isinstance(item, Mapping)
        ]
    else:
        return ""

    parts: list[str] = []
    total = 0
    for raw_name, raw_value in items:
        name = str(raw_name or "").strip()
        value = str(raw_value or "")
        if (
            not name
            or len(name) > 256
            or len(value) > 4096
            or not _COOKIE_NAME.fullmatch(name)
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or ";" in value
        ):
            continue
        part = f"{name}={value}"
        if total + len(part) + (2 if parts else 0) > 8192:
            break
        parts.append(part)
        total += len(part) + (2 if parts else 0)
    return "; ".join(parts)
