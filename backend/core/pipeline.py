"""Ingestion pipeline and SQLite query helpers connecting core detection to storage."""

from datetime import datetime, timezone
from itertools import islice
import json
from pathlib import Path
from typing import Any, Iterable, Optional, Union

from backend.config import RULESET_VERSION
from backend.core.correlator import correlate_batch
from backend.core.normalizer import normalize_lines
from backend.core.rules import evaluate_stateless_rules
from backend.storage.database import get_connection, make_ingestion_id, transaction

INSERT_CHUNK_SIZE = 5000


def _chunked_executemany(
    conn,
    sql: str,
    rows: Iterable[tuple[Any, ...]],
    chunk_size: int = INSERT_CHUNK_SIZE,
) -> None:
    it = iter(rows)
    while True:
        chunk = list(islice(it, chunk_size))
        if not chunk:
            break
        conn.executemany(sql, chunk)


def ingest_log_lines(
    lines: list[str],
    *,
    file_sha256: str,
    filename: Optional[str],
    source_type: str = "file",
    db_path: Union[str, Path, None] = None,
    ruleset_version: str = RULESET_VERSION,
    force: bool = False,
) -> dict[str, Any]:
    """Run normalize -> stateless -> correlate -> atomic SQLite persistence."""
    ingestion_id = make_ingestion_id(file_sha256, ruleset_version)

    conn = get_connection(db_path)
    try:
        existing = conn.execute(
            "SELECT * FROM ingestions WHERE ingestion_id = ?",
            (ingestion_id,),
        ).fetchone()
    finally:
        conn.close()

    if existing is not None and not force:
        inc_count = 0
        conn = get_connection(db_path)
        try:
            inc_count = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE ingestion_id = ?",
                (ingestion_id,),
            ).fetchone()[0]
        finally:
            conn.close()
        return {
            "deduplicated": True,
            "ingestion_id": existing["ingestion_id"],
            "ruleset_version": existing["ruleset_version"],
            "total_lines": existing["total_lines"],
            "parsed_lines": existing["parsed_lines"],
            "skipped_lines": existing["skipped_lines"],
            "incidents_created": inc_count,
            "correlation_incomplete": bool(existing["correlation_incomplete"]),
            "correlation_overflow_count": existing["correlation_overflow_count"],
        }

    now_utc = datetime.now(timezone.utc)
    total_lines = len(lines)
    norm = normalize_lines(lines, ingestion_id=ingestion_id, fallback_utc=now_utc)
    events = norm.events
    skipped_lines = len(norm.skipped)
    del norm

    if not events:
        return {
            "empty_valid": True,
            "total_lines": total_lines,
            "parsed_lines": 0,
            "skipped_lines": skipped_lines,
        }

    stateless_hits = []
    for ev in events:
        stateless_hits.extend(evaluate_stateless_rules(ev, rule_version=ruleset_version))

    corr = correlate_batch(
        events,
        stateless_hits,
        ingestion_id=ingestion_id,
        ruleset_version=ruleset_version,
    )
    all_hits = stateless_hits + corr.stateful_hits
    del stateless_hits

    incidents = corr.incidents
    links = corr.incident_event_links
    corr_incomplete = corr.correlation_incomplete
    corr_overflow = corr.correlation_overflow_count
    del corr

    parsed_lines = len(events)
    incidents_created = len(incidents)

    with transaction(db_path) as conn:
        if force:
            conn.execute("DELETE FROM ingestions WHERE ingestion_id = ?", (ingestion_id,))

        conn.execute(
            """
            INSERT INTO ingestions (
                ingestion_id, file_sha256, ruleset_version, source_type, filename,
                created_at_utc, total_lines, parsed_lines, skipped_lines,
                correlation_incomplete, correlation_overflow_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ingestion_id,
                file_sha256,
                ruleset_version,
                source_type,
                filename,
                now_utc.isoformat(),
                total_lines,
                parsed_lines,
                skipped_lines,
                int(corr_incomplete),
                corr_overflow,
            ),
        )

        _chunked_executemany(
            conn,
            """
            INSERT INTO events (
                event_id, ingestion_id, line_number, line_hash, original_line_length,
                raw_line_truncated, source_format, timestamp_utc, timestamp_parsed,
                src_ip, target_service, reported_user, user_identity_trust, method,
                raw_path, normalized_path, query_string, decoded_query, encoding_depth,
                malformed_encoding, status_code, auth_outcome, user_agent, raw_line
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    ev.event_id, ev.ingestion_id, ev.line_number, ev.line_hash, ev.original_line_length,
                    int(ev.raw_line_truncated), ev.source_format, ev.timestamp_utc.isoformat(),
                    int(ev.timestamp_parsed), ev.src_ip, ev.target_service, ev.reported_user,
                    ev.user_identity_trust, ev.method, ev.raw_path, ev.normalized_path,
                    ev.query_string, ev.decoded_query, ev.encoding_depth, int(ev.malformed_encoding),
                    ev.status_code, ev.auth_outcome, ev.user_agent, ev.raw_line,
                )
                for ev in events
            ),
        )
        del events

        _chunked_executemany(
            conn,
            """
            INSERT INTO rule_hits (
                hit_id, event_id, rule_id, rule_version, category,
                matched_field, matched_span, explanation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    h.hit_id, h.event_id, h.rule_id, h.rule_version, h.category,
                    h.matched_field, h.matched_span, h.explanation,
                )
                for h in all_hits
            ),
        )
        del all_hits

        _chunked_executemany(
            conn,
            """
            INSERT INTO incidents (
                incident_id, ingestion_id, dedup_key, ruleset_version, title, category,
                src_ip, target_service, reported_user, user_identity_trust,
                first_seen_utc, last_seen_utc, event_count, distinct_paths,
                rule_ids_json, is_multi_category_source, risk_score, severity,
                score_breakdown_json, status, recommended_action, ai_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    inc.incident_id, inc.ingestion_id, inc.dedup_key, inc.ruleset_version,
                    inc.title, inc.category, inc.src_ip, inc.target_service, inc.reported_user,
                    inc.user_identity_trust, inc.first_seen_utc.isoformat(),
                    inc.last_seen_utc.isoformat(), inc.event_count, inc.distinct_paths,
                    json.dumps(inc.rule_ids), int(inc.is_multi_category_source),
                    inc.risk_score, inc.severity, json.dumps(inc.score_breakdown),
                    inc.status, inc.recommended_action, inc.ai_summary,
                )
                for inc in incidents
            ),
        )
        del incidents

        _chunked_executemany(
            conn,
            "INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)",
            links,
        )
        del links

    return {
        "deduplicated": False,
        "ingestion_id": ingestion_id,
        "ruleset_version": ruleset_version,
        "total_lines": total_lines,
        "parsed_lines": parsed_lines,
        "skipped_lines": skipped_lines,
        "incidents_created": incidents_created,
        "correlation_incomplete": corr_incomplete,
        "correlation_overflow_count": corr_overflow,
    }


def get_ingestion_details(
    ingestion_id: str,
    *,
    db_path: Union[str, Path, None] = None,
) -> Optional[dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM ingestions WHERE ingestion_id = ?",
            (ingestion_id,),
        ).fetchone()
        if row is None:
            return None
        inc_count = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE ingestion_id = ?",
            (ingestion_id,),
        ).fetchone()[0]
        data = dict(row)
        data["correlation_incomplete"] = bool(data["correlation_incomplete"])
        data["incidents_count"] = inc_count
        return data
    finally:
        conn.close()


def _serialize_incident(row) -> dict[str, Any]:
    data = dict(row)
    data["rule_ids"] = json.loads(data.pop("rule_ids_json"))
    data["score_breakdown"] = json.loads(data.pop("score_breakdown_json"))
    data["is_multi_category_source"] = bool(data["is_multi_category_source"])
    return data


def list_incidents(
    *,
    db_path: Union[str, Path, None] = None,
    page: int = 1,
    limit: int = 25,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    status: Optional[str] = None,
    ruleset_version: Optional[str] = RULESET_VERSION,
    query: Optional[str] = None,
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []

    if ruleset_version and ruleset_version != "all":
        clauses.append("ruleset_version = ?")
        params.append(ruleset_version)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if category:
        clauses.append("category = ?")
        params.append(category)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if query:
        like = f"%{query}%"
        clauses.append("(src_ip LIKE ? OR title LIKE ? OR target_service LIKE ?)")
        params.extend([like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    offset = (page - 1) * limit

    conn = get_connection(db_path)
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM incidents {where_sql}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM incidents {where_sql} ORDER BY last_seen_utc DESC, incident_id ASC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return {
            "items": [_serialize_incident(r) for r in rows],
            "total": total,
            "page": page,
            "limit": limit,
        }
    finally:
        conn.close()


def get_incident_details(
    incident_id: str,
    *,
    db_path: Union[str, Path, None] = None,
) -> Optional[dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        if row is None:
            return None

        events = conn.execute(
            """
            SELECT e.* FROM events e
            JOIN incident_events ie ON ie.event_id = e.event_id
            WHERE ie.incident_id = ?
            ORDER BY e.timestamp_utc ASC, e.line_number ASC
            """,
            (incident_id,),
        ).fetchall()
        hits = conn.execute(
            """
            SELECT rh.* FROM rule_hits rh
            JOIN incident_events ie ON ie.event_id = rh.event_id
            WHERE ie.incident_id = ?
            ORDER BY rh.rule_id ASC, rh.hit_id ASC
            """,
            (incident_id,),
        ).fetchall()

        inc = _serialize_incident(row)
        inc["events"] = [
            {
                **dict(ev),
                "raw_line_truncated": bool(ev["raw_line_truncated"]),
                "timestamp_parsed": bool(ev["timestamp_parsed"]),
                "malformed_encoding": bool(ev["malformed_encoding"]),
            }
            for ev in events
        ]
        inc["rule_hits"] = [dict(h) for h in hits]
        return inc
    finally:
        conn.close()
