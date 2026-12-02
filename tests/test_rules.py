"""Focused tests for stateless detection rules (RULE-001..RULE-003) and DB compatibility."""

from datetime import datetime, timezone
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.core.normalizer import normalize_line, normalize_lines
from backend.core.rules import evaluate_stateless_rules
from backend.storage.database import init_db, transaction

FALLBACK = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)


def _eval_line(line: str, line_number: int = 1):
    ev, skip = normalize_line(line, ingestion_id="ing-test", line_number=line_number, fallback_utc=FALLBACK)
    assert skip is None and ev is not None
    return ev, evaluate_stateless_rules(ev)


def test_sqli_xss_and_traversal_positive_cases() -> None:
    sqli_1 = '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /items?id=1+UNION+SELECT+1,2 HTTP/1.1" 200 100'
    sqli_2 = '10.0.0.5 - - [02/Dec/2026:10:00:01 +0000] "GET /items?id=%27%20OR%201%3D1 HTTP/1.1" 500 100'
    xss_1 = '10.0.0.5 - - [02/Dec/2026:10:00:02 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 100'
    xss_2 = '10.0.0.5 - - [02/Dec/2026:10:00:03 +0000] "GET /profile?img=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E HTTP/1.1" 200 100'
    trav_1 = '10.0.0.5 - - [02/Dec/2026:10:00:04 +0000] "GET /../../etc/passwd HTTP/1.1" 403 100'
    trav_2 = '10.0.0.5 - - [02/Dec/2026:10:00:05 +0000] "GET /%252e%252e/%252e%252e/.env HTTP/1.1" 404 100'

    _, h_s1 = _eval_line(sqli_1, 1)
    _, h_s2 = _eval_line(sqli_2, 2)
    _, h_x1 = _eval_line(xss_1, 3)
    _, h_x2 = _eval_line(xss_2, 4)
    _, h_t1 = _eval_line(trav_1, 5)
    _, h_t2 = _eval_line(trav_2, 6)

    assert [h.rule_id for h in h_s1] == ["RULE-001"] and h_s1[0].matched_field == "decoded_query"
    assert [h.rule_id for h in h_s2] == ["RULE-001"]
    assert [h.rule_id for h in h_x1] == ["RULE-002"]
    assert [h.rule_id for h in h_x2] == ["RULE-002"]
    assert [h.rule_id for h in h_t1] == ["RULE-003"]
    assert [h.rule_id for h in h_t2] == ["RULE-003"]


def test_benign_prose_and_normal_queries_do_not_trigger() -> None:
    benign_lines = [
        '192.168.1.10 - - [02/Dec/2026:10:00:00 +0000] "GET /search?q=select+your+union+plan HTTP/1.1" 200 1200',
        '192.168.1.10 - - [02/Dec/2026:10:00:01 +0000] "GET /docs/c++/tutorial?topic=or+and+sleep HTTP/1.1" 200 800',
        '192.168.1.10 - - [02/Dec/2026:10:00:02 +0000] "GET /blog/how-script-tags-work HTTP/1.1" 200 900',
        '192.168.1.10 - - [02/Dec/2026:10:00:03 +0000] "GET /assets/app.css HTTP/1.1" 404 128',
        '192.168.1.10 - - [02/Dec/2026:10:00:04 +0000] "GET /configs/darwin.ini HTTP/1.1" 200 128',
        '192.168.1.10 - - [02/Dec/2026:10:00:05 +0000] "GET /files/report..2026/summary HTTP/1.1" 200 128',
        '192.168.1.10 - - [02/Dec/2026:10:00:06 +0000] "GET /.environment HTTP/1.1" 404 128',
    ]
    res = normalize_lines(benign_lines, ingestion_id="ing-benign", fallback_utc=FALLBACK)
    assert len(res.events) == 7
    for ev in res.events:
        assert evaluate_stateless_rules(ev) == []


def test_rule_evidence_preserves_exact_span_field_and_explanation() -> None:
    line = '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /items?q=1+UNION+ALL+SELECT+null HTTP/1.1" 200 100'
    _, hits = _eval_line(line, 1)
    assert len(hits) == 1
    hit = hits[0]
    assert hit.rule_id == "RULE-001"
    assert hit.rule_version == "1.0.0"
    assert hit.matched_field == "decoded_query"
    assert hit.matched_span == "UNION ALL SELECT"
    assert hit.explanation == "Matched SQL injection syntax in request path or decoded query."


def test_deterministic_repeated_execution() -> None:
    lines = [
        '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 100',
        '10.0.0.5 - - [02/Dec/2026:10:00:01 +0000] "GET /../../etc/passwd HTTP/1.1" 403 100',
    ]
    r1 = normalize_lines(lines, ingestion_id="ing-det", fallback_utc=FALLBACK)
    r2 = normalize_lines(lines, ingestion_id="ing-det", fallback_utc=FALLBACK)

    h1 = [evaluate_stateless_rules(e) for e in r1.events]
    h2 = [evaluate_stateless_rules(e) for e in r2.events]
    assert [e.model_dump() for e in r1.events] == [e.model_dump() for e in r2.events]
    assert [[m.model_dump() for m in grp] for grp in h1] == [[m.model_dump() for m in grp] for grp in h2]


def test_normalized_event_and_rule_hit_insert_into_sqlite_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "compat.db"
    init_db(db_path)
    ev, hits = _eval_line(
        '10.0.0.5 - alice [02/Dec/2026:10:00:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 100',
        1,
    )
    assert len(hits) == 1
    hit = hits[0]

    with transaction(db_path) as conn:
        conn.execute(
            """
            INSERT INTO ingestions (ingestion_id, file_sha256, ruleset_version, source_type, filename, created_at_utc)
            VALUES (?, 'sha', '1.0.0', 'file', 'test.log', '2026-12-02T12:00:00Z')
            """,
            (ev.ingestion_id,),
        )
        conn.execute(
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
                ev.event_id, ev.ingestion_id, ev.line_number, ev.line_hash, ev.original_line_length,
                int(ev.raw_line_truncated), ev.source_format, ev.timestamp_utc.isoformat(), int(ev.timestamp_parsed),
                ev.src_ip, ev.target_service, ev.reported_user, ev.user_identity_trust, ev.method,
                ev.raw_path, ev.normalized_path, ev.query_string, ev.decoded_query, ev.encoding_depth,
                int(ev.malformed_encoding), ev.status_code, ev.auth_outcome, ev.user_agent, ev.raw_line,
            ),
        )
        conn.execute(
            """
            INSERT INTO rule_hits (hit_id, event_id, rule_id, rule_version, category, matched_field, matched_span, explanation)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (hit.hit_id, hit.event_id, hit.rule_id, hit.rule_version, hit.category, hit.matched_field, hit.matched_span, hit.explanation),
        )
