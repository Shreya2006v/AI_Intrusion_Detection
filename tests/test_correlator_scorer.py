"""Focused tests for temporal correlator (RULE-004A/B, RULE-005) and risk scorer."""

from datetime import datetime, timedelta, timezone
import json
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.core.correlator import correlate_batch
from backend.core.models import NormalizedEvent
from backend.core.normalizer import normalize_lines
from backend.core.rules import evaluate_stateless_rules
from backend.core.scorer import compute_risk_score
from backend.storage.database import get_connection, init_db, transaction

BASE_TS = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)


def _clf_line(ip: str, ts: datetime, method: str, path: str, status: int, user: str = "-") -> str:
    ts_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - {user} [{ts_str}] "{method} {path} HTTP/1.1" {status} 128'


def _run_pipeline(lines: list[str], ingestion_id: str = "ing-1", **corr_kwargs):
    norm = normalize_lines(lines, ingestion_id=ingestion_id, fallback_utc=BASE_TS)
    stateless = []
    for ev in norm.events:
        stateless.extend(evaluate_stateless_rules(ev))
    corr = correlate_batch(norm.events, stateless, ingestion_id=ingestion_id, **corr_kwargs)
    return norm, stateless, corr


def test_rule_004a_threshold_boundaries() -> None:
    # 4 failures -> below threshold
    lines_4 = [_clf_line("10.0.0.5", BASE_TS + timedelta(seconds=i), "POST", "/login", 401) for i in range(4)]
    _, _, c4 = _run_pipeline(lines_4)
    assert len(c4.stateful_hits) == 0 and len(c4.incidents) == 0

    # 5 failures -> exact threshold (all 5 get hits)
    lines_5 = [_clf_line("10.0.0.5", BASE_TS + timedelta(seconds=i), "POST", "/login", 401) for i in range(5)]
    _, _, c5 = _run_pipeline(lines_5)
    assert len(c5.stateful_hits) == 5
    assert len({h.hit_id for h in c5.stateful_hits}) == 5
    assert len(c5.incidents) == 1 and c5.incidents[0].event_count == 5
    assert c5.incidents[0].category == "auth_failure_burst"

    # 6 failures -> above threshold (no duplicate hits)
    lines_6 = [_clf_line("10.0.0.5", BASE_TS + timedelta(seconds=i), "POST", "/login", 401) for i in range(6)]
    _, _, c6 = _run_pipeline(lines_6)
    assert len(c6.stateful_hits) == 6
    assert len(c6.incidents) == 1 and c6.incidents[0].event_count == 6


def test_rule_004b_threshold_boundaries_and_non_auth_exclusion() -> None:
    # 9 POST /login 200 -> below
    lines_9 = [_clf_line("10.0.0.6", BASE_TS + timedelta(seconds=i), "POST", "/login", 200) for i in range(9)]
    _, _, c9 = _run_pipeline(lines_9)
    assert len(c9.incidents) == 0

    # 10 POST /login 200 -> exact
    lines_10 = [_clf_line("10.0.0.6", BASE_TS + timedelta(seconds=i), "POST", "/login", 200) for i in range(10)]
    _, _, c10 = _run_pipeline(lines_10)
    assert len(c10.stateful_hits) == 10
    assert len(c10.incidents) == 1 and c10.incidents[0].category == "auth_request_burst"

    # 12 POST /contact 200 (non-auth path) -> must not trigger
    non_auth = [_clf_line("10.0.0.6", BASE_TS + timedelta(seconds=i), "POST", "/contact", 200) for i in range(12)]
    _, _, c_na = _run_pipeline(non_auth)
    assert len(c_na.incidents) == 0


def test_rule_005_distinct_paths_and_static_exclusion() -> None:
    # 9 distinct non-static 404s + 5 static asset 404s -> below threshold (9 < 10)
    lines = [_clf_line("10.0.0.7", BASE_TS + timedelta(seconds=i), "GET", f"/p{i}", 404) for i in range(9)]
    lines += [_clf_line("10.0.0.7", BASE_TS + timedelta(seconds=20 + i), "GET", f"/s{i}.css", 404) for i in range(5)]
    _, _, c_below = _run_pipeline(lines)
    assert len(c_below.incidents) == 0

    # 12 404s on the SAME path -> must not trigger distinct path scan
    same_path = [_clf_line("10.0.0.7", BASE_TS + timedelta(seconds=i), "GET", "/missing", 404) for i in range(12)]
    _, _, c_same = _run_pipeline(same_path)
    assert len(c_same.incidents) == 0

    # 10 distinct non-static 404s -> triggers
    lines_10 = [_clf_line("10.0.0.7", BASE_TS + timedelta(seconds=i), "GET", f"/adm{i}", 404) for i in range(10)]
    _, _, c10 = _run_pipeline(lines_10)
    assert len(c10.stateful_hits) == 10
    assert len(c10.incidents) == 1 and c10.incidents[0].category == "dir_scan"


def test_window_boundaries_inclusive_and_expired() -> None:
    # 1 at t=0, 4 at t=120s -> within 120s inclusive -> triggers
    at_boundary = [_clf_line("10.0.0.8", BASE_TS, "POST", "/login", 401)] + [
        _clf_line("10.0.0.8", BASE_TS + timedelta(seconds=120), "POST", "/login", 401) for _ in range(4)
    ]
    _, _, c_in = _run_pipeline(at_boundary)
    assert len(c_in.incidents) == 1 and c_in.incidents[0].event_count == 5

    # 1 at t=0, 4 at t=121s -> t=0 expired -> 4 < 5 -> does not trigger
    outside = [_clf_line("10.0.0.8", BASE_TS, "POST", "/login", 401)] + [
        _clf_line("10.0.0.8", BASE_TS + timedelta(seconds=121), "POST", "/login", 401) for _ in range(4)
    ]
    _, _, c_out = _run_pipeline(outside)
    assert len(c_out.incidents) == 0


def test_out_of_order_timestamps_and_multi_session_uniqueness() -> None:
    sess1 = [_clf_line("10.0.0.9", BASE_TS + timedelta(seconds=i), "POST", "/login", 401) for i in range(5)]
    sess2 = [_clf_line("10.0.0.9", BASE_TS + timedelta(seconds=400 + i), "POST", "/login", 401) for i in range(5)]
    ordered = sess1 + sess2
    shuffled = list(reversed(sess2)) + list(reversed(sess1))

    _, _, c_ord = _run_pipeline(ordered)
    _, _, c_shuf = _run_pipeline(shuffled)

    assert len(c_ord.incidents) == 2
    assert c_ord.incidents[0].incident_id != c_ord.incidents[1].incident_id
    # Same timestamps/events yield deterministic incident_ids (line_numbers differ only when file order differs)
    assert [i.category for i in c_ord.incidents] == [i.category for i in c_shuf.incidents]
    assert [i.risk_score for i in c_ord.incidents] == [i.risk_score for i in c_shuf.incidents]


def test_nat_multi_category_does_not_inflate_score_and_accounts_stay_separate() -> None:
    lines = (
        [_clf_line("198.51.100.1", BASE_TS + timedelta(seconds=i), "POST", "/login", 401, user="alice") for i in range(5)]
        + [_clf_line("198.51.100.1", BASE_TS + timedelta(seconds=10 + i), "POST", "/login", 401, user="bob") for i in range(5)]
        + [_clf_line("198.51.100.1", BASE_TS + timedelta(seconds=30), "GET", "/x?id=1+UNION+SELECT+1", 200)]
    )
    _, _, corr = _run_pipeline(lines)
    assert len(corr.incidents) == 3  # alice auth_failure, bob auth_failure, sqli
    for inc in corr.incidents:
        assert inc.is_multi_category_source is True
        assert "multi_category_factor" not in inc.score_breakdown

    sqli_inc = next(i for i in corr.incidents if i.category == "sqli")
    # base_weight(40) + freq(6) + response_context(5 for 200 on sig) + breadth(0) = 51
    assert sqli_inc.risk_score == 51
    assert sqli_inc.severity == "Medium"


def test_missing_timestamps_excluded_from_stateful_windows() -> None:
    lines = [
        f'10.0.0.11 - - [] "POST /login HTTP/1.1" 401 100' for _ in range(6)
    ] + [
        '10.0.0.11 - - [] "GET /x?id=1+UNION+SELECT+1 HTTP/1.1" 500 100'
    ]
    _, _, corr = _run_pipeline(lines)
    # 0 stateful auth_failure_burst hits; 1 stateless sqli incident with 0 response_context (500 gives 0!)
    assert len(corr.stateful_hits) == 0
    assert len(corr.incidents) == 1
    assert corr.incidents[0].category == "sqli"
    assert corr.incidents[0].score_breakdown["response_context_factor"] == 0


def test_overflow_with_small_key_limit_sets_degraded_flags() -> None:
    lines = []
    for ip_idx in range(4):
        for i in range(5):
            lines.append(_clf_line(f"10.0.1.{ip_idx}", BASE_TS + timedelta(seconds=i), "POST", "/login", 401))
    _, _, corr = _run_pipeline(lines, max_tracked_keys=3)
    assert corr.correlation_incomplete is True
    assert corr.correlation_overflow_count > 0


def test_risk_score_bounds_and_no_double_counting() -> None:
    ev = NormalizedEvent(
        event_id="e1", ingestion_id="ing", line_number=1, line_hash="h", original_line_length=10,
        raw_line_truncated=False, source_format="apache_combined", timestamp_utc=BASE_TS,
        timestamp_parsed=True, src_ip="10.0.0.1", target_service="default", reported_user=None,
        user_identity_trust="absent", method="GET", raw_path="/x", normalized_path="/x",
        query_string="", decoded_query="", encoding_depth=0, malformed_encoding=False,
        status_code=500, auth_outcome="not_applicable", user_agent=None, raw_line="raw",
    )
    score, sev, bd = compute_risk_score(["RULE-001", "RULE-002"], [ev])
    assert bd["base_weight"] == 40  # max(40, 30), not 70
    assert bd["response_context_factor"] == 0  # 500 awards 0
    assert 0 <= score <= 100
    assert sev == "Medium"


def test_sqlite_evidence_linkage_and_rollback(tmp_path: Path) -> None:
    db_path = tmp_path / "corr.db"
    init_db(db_path)
    lines = [_clf_line("10.0.0.5", BASE_TS + timedelta(seconds=i), "POST", "/login", 401) for i in range(5)]
    norm, stateless, corr = _run_pipeline(lines, ingestion_id="ing-db")
    all_hits = stateless + corr.stateful_hits

    with transaction(db_path) as conn:
        conn.execute(
            "INSERT INTO ingestions (ingestion_id, file_sha256, ruleset_version, source_type, filename, created_at_utc) VALUES ('ing-db', 'sha', '1.0.0', 'file', 'a.log', '2026-12-02T10:00:00Z')"
        )
        for ev in norm.events:
            conn.execute(
                """INSERT INTO events (
                    event_id, ingestion_id, line_number, line_hash, original_line_length,
                    raw_line_truncated, source_format, timestamp_utc, timestamp_parsed,
                    src_ip, target_service, reported_user, user_identity_trust, method,
                    raw_path, normalized_path, query_string, decoded_query, encoding_depth,
                    malformed_encoding, status_code, auth_outcome, user_agent, raw_line
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    ev.event_id, ev.ingestion_id, ev.line_number, ev.line_hash, ev.original_line_length,
                    int(ev.raw_line_truncated), ev.source_format, ev.timestamp_utc.isoformat(), int(ev.timestamp_parsed),
                    ev.src_ip, ev.target_service, ev.reported_user, ev.user_identity_trust, ev.method,
                    ev.raw_path, ev.normalized_path, ev.query_string, ev.decoded_query, ev.encoding_depth,
                    int(ev.malformed_encoding), ev.status_code, ev.auth_outcome, ev.user_agent, ev.raw_line,
                ),
            )
        for h in all_hits:
            conn.execute(
                "INSERT INTO rule_hits (hit_id, event_id, rule_id, rule_version, category, matched_field, matched_span, explanation) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (h.hit_id, h.event_id, h.rule_id, h.rule_version, h.category, h.matched_field, h.matched_span, h.explanation),
            )
        for inc in corr.incidents:
            conn.execute(
                """INSERT INTO incidents (
                    incident_id, ingestion_id, dedup_key, ruleset_version, title, category,
                    src_ip, target_service, reported_user, user_identity_trust,
                    first_seen_utc, last_seen_utc, event_count, distinct_paths,
                    rule_ids_json, is_multi_category_source, risk_score, severity,
                    score_breakdown_json, status, recommended_action
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    inc.incident_id, inc.ingestion_id, inc.dedup_key, inc.ruleset_version, inc.title, inc.category,
                    inc.src_ip, inc.target_service, inc.reported_user, inc.user_identity_trust,
                    inc.first_seen_utc.isoformat(), inc.last_seen_utc.isoformat(), inc.event_count, inc.distinct_paths,
                    json.dumps(inc.rule_ids), int(inc.is_multi_category_source), inc.risk_score, inc.severity,
                    json.dumps(inc.score_breakdown), inc.status, inc.recommended_action,
                ),
            )
        for inc_id, ev_id in corr.incident_event_links:
            conn.execute("INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)", (inc_id, ev_id))

    conn = get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM incident_events").fetchone()[0] == 5
    finally:
        conn.close()

    # Verify rollback on FK failure
    with pytest.raises(sqlite3.IntegrityError):
        with transaction(db_path) as conn:
            conn.execute("INSERT INTO incident_events (incident_id, event_id) VALUES ('missing', 'missing')")


def test_expired_events_removed_from_emitted_by_rule_without_duplicate_hits() -> None:
    # 5 events at t=0..4s trigger RULE-004A; t=50s stays active (no dupes); t=200s expires all prior events
    lines = (
        [_clf_line("10.0.2.1", BASE_TS + timedelta(seconds=i), "POST", "/login", 401) for i in range(5)]
        + [_clf_line("10.0.2.1", BASE_TS + timedelta(seconds=50), "POST", "/login", 401)]
        + [_clf_line("10.0.2.1", BASE_TS + timedelta(seconds=200), "POST", "/login", 401)]
    )
    dbg: dict[str, object] = {}
    _, _, corr = _run_pipeline(lines, _debug_state=dbg)
    assert len(corr.stateful_hits) == 6
    assert len({h.hit_id for h in corr.stateful_hits}) == 6
    assert dbg["emitted_by_rule"] == {}  # all expired IDs cleaned up and empty rule set removed


def test_lru_eviction_cleans_emitted_ids_without_corrupting_other_windows() -> None:
    # 3 distinct IPs within 15s, max_tracked_keys=2 -> IP1 is LRU-evicted when IP3 arrives; IP3 gets a 6th event
    lines = (
        [_clf_line("10.0.3.1", BASE_TS + timedelta(seconds=i), "POST", "/login", 401) for i in range(5)]
        + [_clf_line("10.0.3.2", BASE_TS + timedelta(seconds=5 + i), "POST", "/login", 401) for i in range(5)]
        + [_clf_line("10.0.3.3", BASE_TS + timedelta(seconds=10 + i), "POST", "/login", 401) for i in range(6)]
    )
    dbg: dict[str, object] = {}
    norm, _, corr = _run_pipeline(lines, max_tracked_keys=2, _debug_state=dbg)
    assert corr.correlation_incomplete is True
    assert corr.correlation_overflow_count >= 1
    assert len(corr.stateful_hits) == 16  # 5 + 5 + 6, zero duplicates
    ip1_ids = {e.event_id for e in norm.events if e.src_ip == "10.0.3.1"}
    ip2_ids = {e.event_id for e in norm.events if e.src_ip == "10.0.3.2"}
    ip3_ids = {e.event_id for e in norm.events if e.src_ip == "10.0.3.3"}
    emitted_004a = dbg["emitted_by_rule"]["RULE-004A"]
    assert ip1_ids.isdisjoint(emitted_004a)
    assert ip2_ids <= emitted_004a and ip3_ids <= emitted_004a


def test_single_event_matching_stateless_and_stateful_links_to_both_incidents() -> None:
    lines = [_clf_line("10.0.4.1", BASE_TS + timedelta(seconds=i), "POST", "/login", 401) for i in range(4)]
    lines.append(_clf_line("10.0.4.1", BASE_TS + timedelta(seconds=4), "POST", "/login?id=1+UNION+SELECT+1", 401))

    norm, _, corr = _run_pipeline(lines)
    dual_event = norm.events[-1]
    assert len(corr.incidents) == 2
    assert {i.category for i in corr.incidents} == {"sqli", "auth_failure_burst"}
    linked_incidents = [inc_id for inc_id, ev_id in corr.incident_event_links if ev_id == dual_event.event_id]
    assert len(linked_incidents) == 2


def test_repeated_identical_input_produces_identical_incident_ids() -> None:
    lines = (
        [_clf_line("10.0.5.1", BASE_TS + timedelta(seconds=i), "POST", "/login", 401) for i in range(5)]
        + [_clf_line("10.0.5.1", BASE_TS + timedelta(seconds=10), "GET", "/x?id=1+UNION+SELECT+1", 200)]
    )
    n1, _, c1 = _run_pipeline(lines, ingestion_id="ing-repeat")
    n2, _, c2 = _run_pipeline(lines, ingestion_id="ing-repeat")
    assert [e.event_id for e in n1.events] == [e.event_id for e in n2.events]
    assert [h.hit_id for h in c1.stateful_hits] == [h.hit_id for h in c2.stateful_hits]
    assert [i.incident_id for i in c1.incidents] == [i.incident_id for i in c2.incidents]
