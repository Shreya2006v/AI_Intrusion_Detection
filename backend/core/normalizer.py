"""Deterministic log normalizer for Apache Combined, Nginx, and JSONL logs.

Supported formats:
- apache_combined: `<ip> - <user> [<clf_ts>] "<METHOD> <uri> HTTP/..." <status> <bytes> "<ref>" "<ua>"`
  (referer and user-agent are optional).
- nginx: Standard Nginx combined format, with an optional leading `<vhost> ` token.
- jsonl: JSON object per line with `ip`/`src_ip` and `path`/`uri`/`request`, plus optional
  `timestamp`, `method`, `query`, `status`/`status_code`, `user`/`remote_user`,
  `target_service`/`host`/`vhost`, `user_agent`, `event_type`, `auth_outcome`.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
from typing import Any, Optional, Tuple
from urllib.parse import unquote, unquote_plus
from uuid import NAMESPACE_URL, uuid5

from backend.config import AUTH_ENDPOINTS, MAX_LINE_LENGTH
from backend.core.models import AuthOutcome, NormalizedEvent, SourceFormat, UserIdentityTrust

_CLF_LOG_RE = re.compile(
    r'^(?:(?P<vhost>[A-Za-z0-9._-]+)\s+)?'
    r'(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]*)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3}|-)\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?$'
)
_INVALID_PCT_RE = re.compile(r'%(?![0-9A-Fa-f]{2})')
_MULTI_SLASH_RE = re.compile(r'/{2,}')

_AUTH_FAIL_VALUES = frozenset({"failure", "failed", "invalid_credentials", "bad_password"})
_AUTH_SUCCESS_VALUES = frozenset({"success", "succeeded", "authenticated"})


@dataclass(frozen=True)
class SkippedLine:
    line_number: int
    reason: str


@dataclass(frozen=True)
class NormalizationResult:
    events: list[NormalizedEvent]
    skipped: list[SkippedLine]


def _make_event_id(ingestion_id: str, line_number: int, line_hash: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"{ingestion_id}:{line_number}:{line_hash}"))


def _validate_ip(raw_ip: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return None


def _parse_timestamp(raw_ts: Optional[str], fallback_utc: datetime) -> Tuple[datetime, bool]:
    if not raw_ts or not raw_ts.strip():
        return fallback_utc, False
    ts_str = raw_ts.strip()
    try:
        dt = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc), True
    except ValueError:
        pass
    try:
        iso = ts_str[:-1] + "+00:00" if ts_str.endswith("Z") else ts_str
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc), True
    except ValueError:
        return fallback_utc, False


def _decode_component(raw: str, *, is_query: bool) -> Tuple[str, int, bool]:
    """Decode percent-encoding up to 2 passes without collapsing '..'."""
    decoder = unquote_plus if is_query else unquote
    malformed = bool(_INVALID_PCT_RE.search(raw))
    current = raw
    depth = 0
    for _ in range(2):
        if _INVALID_PCT_RE.search(current):
            malformed = True
        nxt = decoder(current, errors="replace")
        if "\ufffd" in nxt:
            malformed = True
        if nxt == current:
            break
        depth += 1
        current = nxt
    return current, depth, malformed


def _is_auth_endpoint(normalized_path: str) -> bool:
    lowered = normalized_path.lower().rstrip("/") or "/"
    return any(lowered == ep or lowered.startswith(ep + "/") for ep in AUTH_ENDPOINTS)


def _derive_auth_outcome(
    source_format: SourceFormat,
    normalized_path: str,
    status_code: Optional[int],
    event_type: Optional[str] = None,
    raw_auth_outcome: Any = None,
) -> AuthOutcome:
    in_auth_ctx = _is_auth_endpoint(normalized_path) or (
        source_format == "jsonl" and str(event_type or "").strip().lower() == "auth"
    )
    if not in_auth_ctx:
        return "not_applicable"

    if source_format == "jsonl":
        if isinstance(raw_auth_outcome, str):
            val = raw_auth_outcome.strip().lower()
            if val in _AUTH_FAIL_VALUES:
                return "failure"
            if val in _AUTH_SUCCESS_VALUES:
                return "success"
        return "unknown"

    if status_code in (401, 403, 429):
        return "failure"
    return "unknown"


def _split_request_line(request_line: str) -> Tuple[str, str, str]:
    parts = request_line.strip().split()
    method = parts[0].upper() if parts else "UNKNOWN"
    if not method.isalpha():
        method = "UNKNOWN"
    uri = parts[1] if len(parts) >= 2 else "/"
    raw_path, _, query_string = uri.partition("?")
    return method, (raw_path or "/"), query_string


def normalize_line(
    raw_line: str,
    *,
    ingestion_id: str,
    line_number: int,
    fallback_utc: Optional[datetime] = None,
) -> Tuple[Optional[NormalizedEvent], Optional[SkippedLine]]:
    """Normalize a single raw log line into a NormalizedEvent or SkippedLine."""
    original = raw_line.rstrip("\r\n")
    if not original.strip():
        return None, SkippedLine(line_number, "empty_line")

    fallback = fallback_utc or datetime.now(timezone.utc)
    line_hash = hashlib.sha256(original.encode("utf-8", errors="replace")).hexdigest()
    orig_len = len(original)
    truncated = orig_len > MAX_LINE_LENGTH
    bounded_line = original[:MAX_LINE_LENGTH]

    source_format: SourceFormat
    raw_ip: str
    raw_ts: Optional[str]
    raw_user: Optional[str]
    target_service: str
    method: str
    raw_path: str
    query_string: str
    status_code: Optional[int] = None
    ua: Optional[str] = None
    event_type: Optional[str] = None
    raw_auth_outcome: Any = None

    stripped = original.lstrip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(original)
        except json.JSONDecodeError:
            return None, SkippedLine(line_number, "invalid_json")
        if not isinstance(obj, dict):
            return None, SkippedLine(line_number, "json_not_object")

        source_format = "jsonl"
        raw_ip = str(obj.get("src_ip") or obj.get("ip") or "")
        raw_ts = obj.get("timestamp") or obj.get("timestamp_utc")
        raw_user = obj.get("user") or obj.get("remote_user")
        target_service = str(obj.get("target_service") or obj.get("vhost") or obj.get("host") or "default")
        method = str(obj.get("method") or "GET").upper()
        uri = str(obj.get("path") or obj.get("uri") or obj.get("request") or "")
        if not uri:
            return None, SkippedLine(line_number, "missing_path")
        raw_path, _, q_from_uri = uri.partition("?")
        query_string = str(obj.get("query") if obj.get("query") is not None else q_from_uri)
        raw_status = obj.get("status_code") if obj.get("status_code") is not None else obj.get("status")
        if raw_status is not None:
            try:
                status_code = int(raw_status)
            except (TypeError, ValueError):
                return None, SkippedLine(line_number, "invalid_status_code")
        ua = str(obj["user_agent"])[:512] if obj.get("user_agent") is not None else None
        event_type = obj.get("event_type")
        raw_auth_outcome = obj.get("auth_outcome")
    else:
        match = _CLF_LOG_RE.match(original)
        if not match:
            return None, SkippedLine(line_number, "unrecognized_log_format")
        groups = match.groupdict()
        source_format = "nginx" if groups["vhost"] else "apache_combined"
        raw_ip = groups["ip"]
        raw_ts = groups["timestamp"]
        raw_user = groups["user"]
        target_service = groups["vhost"] or "default"
        method, raw_path, query_string = _split_request_line(groups["request"])
        if groups["status"] != "-":
            status_code = int(groups["status"])
        ua = groups["ua"][:512] if groups["ua"] and groups["ua"] != "-" else None

    src_ip = _validate_ip(raw_ip)
    if not src_ip:
        return None, SkippedLine(line_number, "invalid_ip")

    if status_code is not None and not (100 <= status_code <= 599):
        return None, SkippedLine(line_number, "invalid_status_code")

    timestamp_utc, timestamp_parsed = _parse_timestamp(raw_ts, fallback)

    cleaned_user = str(raw_user).strip() if raw_user is not None else ""
    if cleaned_user and cleaned_user != "-":
        reported_user: Optional[str] = cleaned_user
        trust: UserIdentityTrust = "unverified_log_field"
    else:
        reported_user = None
        trust = "absent"

    bounded_raw_path = raw_path[:2048]
    bounded_query = query_string[:4096]
    decoded_path, path_depth, path_malformed = _decode_component(bounded_raw_path, is_query=False)
    decoded_query, query_depth, query_malformed = _decode_component(bounded_query, is_query=True)

    normalized_path = _MULTI_SLASH_RE.sub("/", decoded_path) or "/"
    encoding_depth = max(path_depth, query_depth)
    malformed_encoding = path_malformed or query_malformed

    auth_outcome = _derive_auth_outcome(
        source_format,
        normalized_path,
        status_code,
        event_type=event_type,
        raw_auth_outcome=raw_auth_outcome,
    )

    event = NormalizedEvent(
        event_id=_make_event_id(ingestion_id, line_number, line_hash),
        ingestion_id=ingestion_id,
        line_number=line_number,
        line_hash=line_hash,
        original_line_length=orig_len,
        raw_line_truncated=truncated,
        source_format=source_format,
        timestamp_utc=timestamp_utc,
        timestamp_parsed=timestamp_parsed,
        src_ip=src_ip,
        target_service=target_service,
        reported_user=reported_user,
        user_identity_trust=trust,
        method=method,
        raw_path=bounded_raw_path,
        normalized_path=normalized_path,
        query_string=bounded_query,
        decoded_query=decoded_query,
        encoding_depth=encoding_depth,
        malformed_encoding=malformed_encoding,
        status_code=status_code,
        auth_outcome=auth_outcome,
        user_agent=ua,
        raw_line=bounded_line,
    )
    return event, None


def normalize_lines(
    lines: list[str],
    *,
    ingestion_id: str,
    fallback_utc: Optional[datetime] = None,
) -> NormalizationResult:
    """Normalize a sequence of raw log lines, accounting for skipped records."""
    events: list[NormalizedEvent] = []
    skipped: list[SkippedLine] = []
    for idx, line in enumerate(lines, start=1):
        event, skip = normalize_line(
            line,
            ingestion_id=ingestion_id,
            line_number=idx,
            fallback_utc=fallback_utc,
        )
        if event is not None:
            events.append(event)
        elif skip is not None:
            skipped.append(skip)
    return NormalizationResult(events=events, skipped=skipped)
