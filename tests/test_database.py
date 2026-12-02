"""Focused tests for Stage 0.4 SQLite database foundation."""

import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.storage.database import get_connection, init_db, make_ingestion_id, transaction


@pytest.fixture()
def db_path(tmp_path: Path) -> Path:
    path = tmp_path / "test_ids.db"
    init_db(path)
    return path


def _seed_full_graph(conn: sqlite3.Connection, ingestion_id: str, file_sha: str, ruleset: str) -> None:
    conn.execute(
        """
        INSERT INTO ingestions (ingestion_id, file_sha256, ruleset_version, source_type, filename, created_at_utc)
        VALUES (?, ?, ?, 'file', 'access.log', '2026-12-02T00:00:00Z')
        """,
        (ingestion_id, file_sha, ruleset),
    )
    event_id = f"ev-{ingestion_id}"
    conn.execute(
        """
        INSERT INTO events (
            event_id, ingestion_id, line_number, line_hash, original_line_length,
            raw_line_truncated, source_format, timestamp_utc, timestamp_parsed,
            src_ip, target_service, reported_user, user_identity_trust, method,
            raw_path, normalized_path, query_string, decoded_query, encoding_depth,
            malformed_encoding, status_code, auth_outcome, user_agent, raw_line
        ) VALUES (
            ?, ?, 1, 'hash1', 50,
            0, 'apache_combined', '2026-12-02T00:00:00Z', 1,
            '10.0.0.5', 'default', NULL, 'absent', 'GET',
            '/search', '/search', 'q=1', 'q=1', 0,
            0, 200, 'not_applicable', 'curl/8.0', 'raw'
        )
        """,
        (event_id, ingestion_id),
    )
    conn.execute(
        """
        INSERT INTO rule_hits (hit_id, event_id, rule_id, rule_version, category, matched_field, matched_span, explanation)
        VALUES (?, ?, 'RULE-001', ?, 'sqli', 'decoded_query', '1=1', 'test hit')
        """,
        (f"hit-{ingestion_id}", event_id, ruleset),
    )
    incident_id = f"inc-{ingestion_id}"
    conn.execute(
        """
        INSERT INTO incidents (
            incident_id, ingestion_id, dedup_key, ruleset_version, title, category,
            src_ip, target_service, reported_user, user_identity_trust,
            first_seen_utc, last_seen_utc, event_count, distinct_paths,
            rule_ids_json, is_multi_category_source, risk_score, severity,
            score_breakdown_json, status, recommended_action
        ) VALUES (
            ?, ?, ?, ?, 'SQLi Probe', 'sqli',
            '10.0.0.5', 'default', NULL, 'absent',
            '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z', 1, 1,
            '["RULE-001"]', 0, 45, 'Medium',
            '{"base_weight": 40, "frequency_factor": 5}', 'open', 'Review input validation'
        )
        """,
        (incident_id, ingestion_id, f"dedup-{ingestion_id}", ruleset),
    )
    conn.execute(
        "INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)",
        (incident_id, event_id),
    )


def test_init_db_creates_tables_indexes_and_wal(db_path: Path) -> None:
    conn = get_connection(db_path)
    try:
        tables = {
            row["name"]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert {"ingestions", "events", "rule_hits", "incidents", "incident_events"} <= tables

        indexes = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'"
            ).fetchall()
        }
        assert indexes == {
            "idx_events_ip_ts",
            "idx_events_ingestion",
            "idx_hits_event",
            "idx_incidents_last_seen",
            "idx_incidents_sev_status",
            "idx_incidents_ip",
            "idx_incidents_ingestion",
        }

        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert journal_mode.lower() == "wal"
        assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
    finally:
        conn.close()


def test_wal_persists_and_foreign_keys_enabled_on_every_connection(db_path: Path) -> None:
    conn1 = get_connection(db_path)
    conn2 = get_connection(db_path)
    try:
        assert conn1.execute("PRAGMA journal_mode;").fetchone()[0].lower() == "wal"
        assert conn2.execute("PRAGMA journal_mode;").fetchone()[0].lower() == "wal"
        assert conn1.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
        assert conn2.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
    finally:
        conn1.close()
        conn2.close()


def test_repeat_init_db_is_idempotent(db_path: Path) -> None:
    init_db(db_path)
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        count = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
        assert count == 5
    finally:
        conn.close()


def test_foreign_key_enforcement_rejects_orphans(db_path: Path) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        with transaction(db_path) as conn:
            conn.execute(
                """
                INSERT INTO events (
                    event_id, ingestion_id, line_number, line_hash, original_line_length,
                    raw_line_truncated, source_format, timestamp_utc, timestamp_parsed,
                    src_ip, target_service, reported_user, user_identity_trust, method,
                    raw_path, normalized_path, query_string, decoded_query, encoding_depth,
                    malformed_encoding, status_code, auth_outcome, user_agent, raw_line
                ) VALUES (
                    'e1', 'missing-ing', 1, 'h', 10, 0, 'nginx', '2026-12-02T00:00:00Z', 1,
                    '10.0.0.1', 'default', NULL, 'absent', 'GET', '/', '/', '', '', 0,
                    0, 200, 'not_applicable', NULL, 'raw'
                )
                """
            )


def test_cascade_delete_from_ingestion_and_incident(db_path: Path) -> None:
    with transaction(db_path) as conn:
        _seed_full_graph(conn, "ing-1", "sha-a", "1.0.0")
        _seed_full_graph(conn, "ing-2", "sha-a", "1.1.0")

    # Deleting incident only cascades incident_events, preserving events/rule_hits
    with transaction(db_path) as conn:
        conn.execute("DELETE FROM incidents WHERE incident_id = 'inc-ing-2'")
        assert conn.execute("SELECT COUNT(*) FROM incident_events WHERE incident_id = 'inc-ing-2'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM events WHERE ingestion_id = 'ing-2'").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM rule_hits WHERE event_id = 'ev-ing-2'").fetchone()[0] == 1

    # Deleting ingestion cascades to events, rule_hits, incidents, incident_events
    with transaction(db_path) as conn:
        conn.execute("DELETE FROM ingestions WHERE ingestion_id = 'ing-1'")
        for table in ("events", "rule_hits", "incidents", "incident_events"):
            remaining = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            if table in ("events", "rule_hits"):
                assert remaining == 1  # only ing-2 remains
            else:
                assert remaining == 0


def test_unique_constraints_and_ruleset_ingestion_identity(db_path: Path) -> None:
    id_v1 = make_ingestion_id("same-sha", "1.0.0")
    id_v2 = make_ingestion_id("same-sha", "1.1.0")
    assert id_v1 != id_v2
    assert id_v1 == make_ingestion_id("same-sha", "1.0.0")

    with transaction(db_path) as conn:
        _seed_full_graph(conn, id_v1, "same-sha", "1.0.0")
        _seed_full_graph(conn, id_v2, "same-sha", "1.1.0")

    # Duplicate (file_sha256, ruleset_version) must fail
    with pytest.raises(sqlite3.IntegrityError):
        with transaction(db_path) as conn:
            conn.execute(
                """
                INSERT INTO ingestions (ingestion_id, file_sha256, ruleset_version, source_type, filename, created_at_utc)
                VALUES ('other-id', 'same-sha', '1.0.0', 'file', 'access.log', '2026-12-02T00:00:00Z')
                """
            )


def test_transaction_rolls_back_on_failure(db_path: Path) -> None:
    with pytest.raises(RuntimeError):
        with transaction(db_path) as conn:
            conn.execute(
                """
                INSERT INTO ingestions (ingestion_id, file_sha256, ruleset_version, source_type, filename, created_at_utc)
                VALUES ('ing-rb', 'sha-rb', '1.0.0', 'file', 'a.log', '2026-12-02T00:00:00Z')
                """
            )
            raise RuntimeError("simulated mid-transaction failure")

    conn = get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM ingestions WHERE ingestion_id = 'ing-rb'").fetchone()[0] == 0
    finally:
        conn.close()
