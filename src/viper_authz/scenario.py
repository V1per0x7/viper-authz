"""Declarative YAML/JSON live scenario runner with optional login and auth hooks."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from .contracts import (
    ActorRole,
    AuthorizationAxis,
    ExactReplayRequest,
    InsertionLocusV1,
    ScopePolicy,
    SubjectContext,
    TargetWorkPolicy,
    VerificationFinding,
)
from .privacy import redact_public_payload
from .replay import ExactReplayExecutor, ExactReplayUnavailable
from .verifier import AuthzVerifier, LiveScenarioSpec, LiveWriteScenarioSpec

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env_vars(value: Any) -> Any:
    """Resolve explicit ``${ENV_VAR}`` placeholders recursively."""
    if isinstance(value, str):
        def _repl(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in os.environ:
                raise ValueError(f"referenced environment variable is not set: {name}")
            return os.environ[name]

        return _ENV_VAR_RE.sub(_repl, value)
    if isinstance(value, list):
        return [expand_env_vars(v) for v in value]
    if isinstance(value, dict):
        return {k: expand_env_vars(v) for k, v in value.items()}
    return value


def _strip_yaml_comment(line: str) -> str:
    in_quote = ""
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in {"'", '"'}:
            if in_quote == ch:
                in_quote = ""
            elif not in_quote:
                in_quote = ch
        elif ch == "#" and not in_quote and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if s.startswith('"'):
            try:
                return json.loads(s)
            except ValueError:
                return s[1:-1]
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~"}:
        return None
    if s.startswith("{") or s.startswith("["):
        try:
            return json.loads(s)
        except ValueError:
            if s.startswith("[") and s.endswith("]"):
                inner = s[1:-1].strip()
                return [_parse_yaml_scalar(x) for x in inner.split(",")] if inner else []
            return s
    if re.fullmatch(r"-?[0-9]+", s):
        return int(s)
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", s):
        return float(s)
    return s


def _split_yaml_kv(text: str) -> tuple[str, str]:
    in_quote = ""
    for idx, ch in enumerate(text):
        if ch in {"'", '"'}:
            if in_quote == ch:
                in_quote = ""
            elif not in_quote:
                in_quote = ch
        elif ch == ":" and not in_quote and (idx + 1 == len(text) or text[idx + 1].isspace()):
            key = text[:idx].strip().strip("'\"")
            val = text[idx + 1 :].strip()
            return key, val
    raise ValueError(f"invalid YAML mapping line: {text!r}")


def _parse_yaml_block(lines: list[tuple[int, str]], idx: int, base_indent: int) -> tuple[Any, int]:
    if idx >= len(lines):
        return {}, idx
    _, first = lines[idx]
    if first.startswith("- ") or first == "-":
        items: list[Any] = []
        while idx < len(lines) and lines[idx][0] == base_indent and (
            lines[idx][1].startswith("- ") or lines[idx][1] == "-"
        ):
            _, line = lines[idx]
            rest = line[1:].strip()
            idx += 1
            if not rest:
                if idx < len(lines) and lines[idx][0] > base_indent:
                    child, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    items.append(child)
                else:
                    items.append(None)
            elif ":" in rest and not rest.startswith(("{", "[", '"', "'")):
                k, v = _split_yaml_kv(rest)
                entry: dict[str, Any] = {}
                if v:
                    entry[k] = _parse_yaml_scalar(v)
                elif idx < len(lines) and lines[idx][0] > base_indent + 2:
                    child, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    entry[k] = child
                else:
                    entry[k] = None
                if idx < len(lines) and lines[idx][0] > base_indent and not (
                    lines[idx][0] == base_indent and lines[idx][1].startswith("-")
                ):
                    extra, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    if isinstance(extra, dict):
                        entry.update(extra)
                items.append(entry)
            else:
                items.append(_parse_yaml_scalar(rest))
        return items, idx

    mapping: dict[str, Any] = {}
    while idx < len(lines) and lines[idx][0] == base_indent:
        _, line = lines[idx]
        if line.startswith("- ") or line == "-":
            break
        k, v = _split_yaml_kv(line)
        idx += 1
        if v:
            mapping[k] = _parse_yaml_scalar(v)
        elif idx < len(lines) and lines[idx][0] > base_indent:
            child, idx = _parse_yaml_block(lines, idx, lines[idx][0])
            mapping[k] = child
        else:
            mapping[k] = {}
    return mapping, idx


def parse_scenario_text(text: str) -> dict[str, Any]:
    """Parse a JSON or YAML scenario specification without requiring external packages."""
    stripped = text.strip()
    if not stripped:
        raise ValueError("scenario file is empty")
    if stripped.startswith("{"):
        loaded = json.loads(stripped)
        if not isinstance(loaded, dict):
            raise ValueError("scenario root must be a JSON/YAML object")
        return dict(loaded)
    try:
        import yaml  # type: ignore[import-untyped]

        loaded_yaml = yaml.safe_load(text)
        if isinstance(loaded_yaml, dict):
            return dict(loaded_yaml)
    except ImportError:
        pass

    cleaned: list[tuple[int, str]] = []
    for raw in text.splitlines():
        no_comment = _strip_yaml_comment(raw)
        if not no_comment.strip():
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        cleaned.append((indent, no_comment.strip()))
    if not cleaned:
        raise ValueError("scenario YAML contains no entries")
    parsed, _ = _parse_yaml_block(cleaned, 0, cleaned[0][0])
    if not isinstance(parsed, dict):
        raise ValueError("scenario root must be a mapping")
    return parsed


def parse_locus(raw: Any) -> InsertionLocusV1:
    """Parse ``path:2``, ``query:id``, ``json:a.b``, or a mapping into InsertionLocusV1."""
    if isinstance(raw, InsertionLocusV1):
        return raw
    if isinstance(raw, Mapping):
        path = tuple(
            int(p) if isinstance(p, int) or (isinstance(p, str) and p.isdigit()) else str(p)
            for p in (raw.get("path") or ())
        )
        return InsertionLocusV1(
            location=str(raw.get("location") or "path"),
            path=path,
            occurrence=int(raw.get("occurrence", 0)),
            value_kind=str(raw.get("value_kind") or "string"),
        )
    text = str(raw or "").strip()
    if ":" not in text:
        raise ValueError(f"invalid locus {raw!r}: expected location:segment (e.g. path:2)")
    loc, rest = text.split(":", 1)
    loc = loc.strip().lower()
    if loc == "path":
        parts = [int(s) if s.isdigit() else s for s in rest.split(".") if s]
        if not parts:
            parts = [int(rest)] if rest.isdigit() else [rest]
        return InsertionLocusV1(location="path", path=tuple(parts), value_kind="opaque_id")
    if loc == "query":
        return InsertionLocusV1(location="query", path=(rest,), value_kind="opaque_id")
    if loc == "json":
        segs = tuple(int(s) if s.isdigit() else s for s in rest.split(".") if s)
        return InsertionLocusV1(location="json", path=segs, value_kind="opaque_id")
    raise ValueError(f"unsupported locus location: {loc!r}")


def _extract_json_dot_path(payload: Any, dot_path: str) -> str:
    clean = dot_path.strip()
    if clean.startswith("$."):
        clean = clean[2:]
    elif clean.startswith("$"):
        clean = clean[1:]
    cur = payload
    for seg in [p for p in clean.split(".") if p]:
        if isinstance(cur, Mapping) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit() and 0 <= int(seg) < len(cur):
            cur = cur[int(seg)]
        else:
            return ""
    return "" if cur is None else str(cur)


def _request_from_config(raw: Mapping[str, Any]) -> ExactReplayRequest:
    method = str(raw.get("method") or "GET").upper()
    url = str(raw.get("url") or "")
    headers = {str(k): str(v) for k, v in (raw.get("headers") or {}).items()}
    ctype = str(raw.get("content_type") or headers.get("Content-Type") or "")
    raw_body = raw.get("body")
    body: str | None
    if raw_body is None:
        body = None
    elif isinstance(raw_body, (dict, list)):
        if "x-www-form-urlencoded" in ctype.lower() and isinstance(raw_body, dict):
            body = urlencode({str(k): str(v) for k, v in raw_body.items()})
        else:
            body = json.dumps(raw_body, separators=(",", ":"))
            if not ctype:
                ctype = "application/json"
    else:
        body = str(raw_body)
    return ExactReplayRequest(
        method=method,
        url=url,
        headers=headers,
        body=body,
        content_type=ctype,
        exact_non_get=bool(raw.get("exact_non_get", True)),
    )


def _subject_from_config(
    raw: Mapping[str, Any] | None,
    default_role: ActorRole,
    *,
    executor: ExactReplayExecutor,
    allow_auth_hooks: bool,
) -> SubjectContext:
    cfg = dict(raw or {})
    role = ActorRole(str(cfg.get("role") or default_role.value).lower())
    digest = str(cfg.get("subject_digest") or f"subj_{role.value}")
    principals = tuple(str(x) for x in (cfg.get("principal_ids") or ()) if str(x).strip())
    token = str(cfg.get("token") or "")
    headers = {str(k): str(v) for k, v in (cfg.get("headers") or {}).items()}
    cookies = {str(k): str(v) for k, v in (cfg.get("cookies") or {}).items()}

    login_cfg = cfg.get("login")
    if isinstance(login_cfg, Mapping) and role != ActorRole.ANONYMOUS:
        login_req = _request_from_config(login_cfg)
        anon_ctx = SubjectContext(role=ActorRole.ANONYMOUS, subject_digest=f"{digest}_login")
        resp = executor.send(login_req, subject=anon_ctx)
        if not (200 <= resp.status <= 299):
            raise RuntimeError(f"login step for {role.value} failed with HTTP {resp.status}")
        token_path = str(login_cfg.get("token_path") or "access_token")
        if resp.body.strip().startswith(("{", "[")):
            parsed_body = json.loads(resp.body)
            extracted = _extract_json_dot_path(parsed_body, token_path)
            if extracted:
                token = extracted
        for hk, hv in resp.headers.items():
            if hk.lower() == "set-cookie":
                cookie_kv = hv.split(";", 1)[0].strip()
                if "=" in cookie_kv:
                    cname, cval = cookie_kv.split("=", 1)
                    cookies[cname.strip()] = cval.strip()

    auth_cmd = cfg.get("auth_command")
    if auth_cmd and role != ActorRole.ANONYMOUS:
        if not allow_auth_hooks:
            raise ExactReplayUnavailable("auth_command_requires_allow_auth_hooks")
        proc = subprocess.run(
            auth_cmd if isinstance(auth_cmd, list) else str(auth_cmd),
            shell=not isinstance(auth_cmd, list),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=True,
        )
        out = proc.stdout.strip()
        if out.startswith("{"):
            hook_data = json.loads(out)
            if hook_data.get("token"):
                token = str(hook_data["token"])
            for k, v in (hook_data.get("headers") or {}).items():
                headers[str(k)] = str(v)
            for k, v in (hook_data.get("cookies") or {}).items():
                cookies[str(k)] = str(v)
        elif out:
            token = out

    return SubjectContext(
        role=role,
        subject_digest=digest,
        principal_ids=principals,
        token=token,
        cookies=cookies,
        headers=headers,
    )


def run_live_scenario_config(
    raw_config: Mapping[str, Any],
    *,
    allow_auth_hooks: bool = False,
) -> tuple[list[VerificationFinding], dict[str, Any]]:
    """Execute declarative read/write scenarios and return findings + redacted report."""
    config = expand_env_vars(dict(raw_config))
    raw_scope = config.get("scope") if isinstance(config.get("scope"), Mapping) else {}
    scope = ScopePolicy(
        allowed_hosts=tuple(str(h) for h in (raw_scope.get("allowed_hosts") or ())),
        allow_loopback=bool(raw_scope.get("allow_loopback", True)),
        allow_private_non_loopback=bool(raw_scope.get("allow_private_non_loopback", False)),
        allow_state_changing_methods=bool(raw_scope.get("allow_state_changing_methods", False)),
    )
    policy = TargetWorkPolicy(
        owner=str(raw_scope.get("owner") or "cli_live_runner"),
        request_cap=int(raw_scope.get("request_cap", 500)),
        concurrency_cap=int(raw_scope.get("concurrency_cap", 2)),
        max_rps=float(raw_scope.get("max_rps", 50.0)),
    )
    executor = ExactReplayExecutor(
        scope=scope,
        policy=policy,
        timeout_seconds=float(raw_scope.get("timeout_seconds", 5.0)),
    )

    raw_subjects = config.get("subjects")
    if not isinstance(raw_subjects, Mapping):
        raise ValueError("scenario file must define 'subjects' with 'victim' and 'attacker'")

    victim_ctx = _subject_from_config(
        raw_subjects.get("victim"),
        ActorRole.VICTIM,
        executor=executor,
        allow_auth_hooks=allow_auth_hooks,
    )
    attacker_ctx = _subject_from_config(
        raw_subjects.get("attacker"),
        ActorRole.ATTACKER,
        executor=executor,
        allow_auth_hooks=allow_auth_hooks,
    )
    anon_ctx = _subject_from_config(
        raw_subjects.get("anonymous"),
        ActorRole.ANONYMOUS,
        executor=executor,
        allow_auth_hooks=False,
    )

    raw_scenarios = config.get("scenarios")
    if not isinstance(raw_scenarios, Sequence) or isinstance(raw_scenarios, (str, bytes)):
        raise ValueError("scenario file must define a non-empty 'scenarios' list")

    verifier = AuthzVerifier()
    findings: list[VerificationFinding] = []
    verdict_counts: dict[str, int] = {}
    default_denials = tuple(int(c) for c in (raw_scope.get("denial_statuses") or ()))
    default_req_auth = bool(raw_scope.get("require_auth", False))

    for idx, entry in enumerate(raw_scenarios):
        if not isinstance(entry, Mapping):
            raise ValueError(f"scenario[{idx}] must be an object")
        case_id = str(entry.get("case_id") or f"scenario_{idx}")
        kind = str(entry.get("type") or "read").lower()
        case_denials = tuple(int(c) for c in (entry.get("denial_statuses") or default_denials))
        case_req_auth = bool(entry.get("require_auth", default_req_auth))

        if kind == "write":
            w_spec = LiveWriteScenarioSpec(
                case_id=case_id,
                victim_ctx=victim_ctx,
                attacker_ctx=attacker_ctx,
                victim_read_request=_request_from_config(entry["victim_read"]),
                attacker_write_request=_request_from_config(entry["attacker_write"]),
                victim_restore_request=_request_from_config(entry["victim_restore"]),
                canary_value=str(entry["canary"]),
                peer_read_request=(
                    _request_from_config(entry["peer_read"])
                    if isinstance(entry.get("peer_read"), Mapping)
                    else None
                ),
                peer_restore_request=(
                    _request_from_config(entry["peer_restore"])
                    if isinstance(entry.get("peer_restore"), Mapping)
                    else None
                ),
                extra_denial_statuses=case_denials,
            )
            finding, *_ = verifier.verify_live_write(w_spec, executor=executor)
        elif kind == "read":
            consumer_raw = entry.get("consumer") or entry.get("request")
            if not isinstance(consumer_raw, Mapping):
                raise ValueError(f"{case_id}: read scenario requires 'consumer' request")
            locus = parse_locus(entry["target_locus"]) if entry.get("target_locus") else None
            prod_path_raw = entry.get("producer_response_path")
            prod_path = (
                tuple(
                    int(p) if isinstance(p, int) or str(p).isdigit() else str(p)
                    for p in prod_path_raw
                )
                if isinstance(prod_path_raw, Sequence)
                and not isinstance(prod_path_raw, (str, bytes))
                else None
            )
            r_spec = LiveScenarioSpec(
                case_id=case_id,
                axis=AuthorizationAxis(str(entry.get("axis") or "horizontal").lower()),
                victim_ctx=victim_ctx,
                attacker_ctx=attacker_ctx,
                anon_ctx=anon_ctx,
                consumer_request=_request_from_config(consumer_raw),
                producer_request=(
                    _request_from_config(entry["producer"])
                    if isinstance(entry.get("producer"), Mapping)
                    else None
                ),
                target_locus=locus,
                producer_response_path=prod_path,
                peer_self_request=(
                    _request_from_config(entry["peer_self"])
                    if isinstance(entry.get("peer_self"), Mapping)
                    else None
                ),
                victim_baseline_from_producer=bool(
                    entry.get("victim_baseline_from_producer", False)
                ),
                object_type=str(entry.get("object_type") or "resource"),
                collect_peer_self=bool(entry.get("collect_peer_self", True)),
                require_auth=case_req_auth,
                extra_denial_statuses=case_denials,
            )
            finding, _records = verifier.verify_live_scenario_with_executor(
                r_spec, executor=executor
            )
        else:
            raise ValueError(f"{case_id}: unknown scenario type {kind!r}")

        findings.append(finding)
        verdict_counts[finding.verdict.value] = verdict_counts.get(finding.verdict.value, 0) + 1

    redacted_findings = [
        r if isinstance((r := redact_public_payload(asdict(f))), dict) else {} for f in findings
    ]
    report = {
        "schema_version": 2,
        "mode": "live_scenario_file",
        "total_cases": len(findings),
        "requests_executed": executor.runtime.requests_attempted,
        "verdict_counts": verdict_counts,
        "findings": redacted_findings,
    }
    return findings, report


def run_live_scenario_file(
    path: Path,
    *,
    allow_auth_hooks: bool = False,
) -> tuple[list[VerificationFinding], dict[str, Any]]:
    """Load a YAML/JSON scenario file from disk and execute it."""
    raw = parse_scenario_text(path.read_text(encoding="utf-8"))
    return run_live_scenario_config(raw, allow_auth_hooks=allow_auth_hooks)
