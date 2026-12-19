"""SQLite persistence foundation for the log-based IDS (Stage 0.4 schema)."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Union
from uuid import NAMESPACE_URL, uuid5

from backend.config import DB_TIMEOUT_SECONDS, DEFAULT_DB_PATH

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ingestions (
    ingestion_id TEXT PRIMARY KEY,
    file_sha256 TEXT NOT NULL,
    ruleset_version TEXT NOT NULL,
    source_type TEXT NOT NULL,
    filename TEXT,
    created_at_utc TEXT NOT NULL,
    total_lines INTEGER NOT NULL DEFAULT 0,
    parsed_lines INTEGER NOT NULL DEFAULT 0,
    skipped_lines INTEGER NOT NULL DEFAULT 0,
    correlation_incomplete INTEGER NOT NULL DEFAULT 0 CHECK (correlation_incomplete IN (0, 1)),
    correlation_overflow_count INTEGER NOT NULL DEFAULT 0 CHECK (correlation_overflow_count >= 0),
    UNIQUE (file_sha256, ruleset_version)
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    ingestion_id TEXT NOT NULL REFERENCES ingestions(ingestion_id) ON DELETE CASCADE,
    line_number INTEGER NOT NULL CHECK (line_number >= 1),
    line_hash TEXT NOT NULL,
    original_line_length INTEGER NOT NULL CHECK (original_line_length >= 0),
    raw_line_truncated INTEGER NOT NULL DEFAULT 0 CHECK (raw_line_truncated IN (0, 1)),
    source_format TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    timestamp_parsed INTEGER NOT NULL CHECK (timestamp_parsed IN (0, 1)),
    src_ip TEXT NOT NULL,
    target_service TEXT NOT NULL,
    reported_user TEXT,
    user_identity_trust TEXT NOT NULL CHECK (user_identity_trust IN ('unverified_log_field', 'absent')),
    method TEXT NOT NULL,
    raw_path TEXT NOT NULL,
    normalized_path TEXT NOT NULL,
    query_string TEXT NOT NULL,
    decoded_query TEXT NOT NULL,
    encoding_depth INTEGER NOT NULL DEFAULT 0 CHECK (encoding_depth BETWEEN 0 AND 2),
    malformed_encoding INTEGER NOT NULL DEFAULT 0 CHECK (malformed_encoding IN (0, 1)),
    status_code INTEGER CHECK (status_code IS NULL OR (status_code BETWEEN 100 AND 599)),
    auth_outcome TEXT NOT NULL CHECK (auth_outcome IN ('success', 'failure', 'not_applicable', 'unknown')),
    user_agent TEXT,
    raw_line TEXT NOT NULL,
    UNIQUE (ingestion_id, line_number)
);

CREATE TABLE IF NOT EXISTS rule_hits (
    hit_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    category TEXT NOT NULL,
    matched_field TEXT NOT NULL,
    matched_span TEXT NOT NULL,
    explanation TEXT NOT NULL,
    UNIQUE (event_id, rule_id, rule_version)
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    ingestion_id TEXT NOT NULL REFERENCES ingestions(ingestion_id) ON DELETE CASCADE,
    dedup_key TEXT NOT NULL UNIQUE,
    ruleset_version TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    target_service TEXT NOT NULL,
    reported_user TEXT,
    user_identity_trust TEXT NOT NULL CHECK (user_identity_trust IN ('unverified_log_field', 'absent')),
    first_seen_utc TEXT NOT NULL,
    last_seen_utc TEXT NOT NULL,
    event_count INTEGER NOT NULL CHECK (event_count >= 1),
    distinct_paths INTEGER NOT NULL CHECK (distinct_paths >= 1),
    rule_ids_json TEXT NOT NULL,
    is_multi_category_source INTEGER NOT NULL DEFAULT 0 CHECK (is_multi_category_source IN (0, 1)),
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    score_breakdown_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved', 'false_positive')),
    recommended_action TEXT NOT NULL,
    ai_summary TEXT
);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, event_id)
);

CREATE TABLE IF NOT EXISTS network_devices (
    mac_address TEXT PRIMARY KEY,
    ip_address TEXT NOT NULL,
    hostname TEXT,
    status TEXT NOT NULL DEFAULT 'untrusted' CHECK (status IN ('trusted', 'untrusted')),
    alerted INTEGER NOT NULL DEFAULT 0 CHECK (alerted IN (0, 1)),
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events(src_ip, timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_events_ingestion ON events(ingestion_id);
CREATE INDEX IF NOT EXISTS idx_hits_event ON rule_hits(event_id);
CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen_utc DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_sev_status ON incidents(severity, status);
CREATE INDEX IF NOT EXISTS idx_incidents_ip ON incidents(src_ip);
CREATE INDEX IF NOT EXISTS idx_incidents_ingestion ON incidents(ingestion_id);
"""


def make_ingestion_id(file_sha256: str, ruleset_version: str) -> str:
    """Derive a deterministic ingestion_id scoped to file content and ruleset version."""
    return str(uuid5(NAMESPACE_URL, f"{file_sha256}:{ruleset_version}"))


def get_connection(db_path: Union[str, Path, None] = None) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys enabled."""
    target = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=DB_TIMEOUT_SECONDS)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def transaction(db_path: Union[str, Path, None] = None) -> Iterator[sqlite3.Connection]:
    """Yield a connection wrapped in a single atomic transaction."""
    conn = get_connection(db_path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db(db_path: Union[str, Path, None] = None) -> None:
    """Idempotently initialize WAL mode, SQLite schema, and indexes."""
    with transaction(db_path) as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(SCHEMA_SQL)


def list_network_devices(db_path: Union[str, Path, None] = None) -> list[dict]:
    """Return all discovered network devices ordered by untrusted first, then last_seen."""
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT * FROM network_devices
            ORDER BY CASE WHEN status = 'untrusted' THEN 0 ELSE 1 END, last_seen DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_network_device(mac_address: str, db_path: Union[str, Path, None] = None):
    """Fetch a single network device by MAC address."""
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM network_devices WHERE mac_address = ?",
            (mac_address,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_trusted_device_by_ip(ip_address: str, db_path: Union[str, Path, None] = None):
    """Fetch a trusted device currently associated with an IP address."""
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM network_devices WHERE ip_address = ? AND status = 'trusted'",
            (ip_address,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def upsert_network_device(
    mac_address: str,
    ip_address: str,
    hostname: str,
    status: str,
    alerted: int,
    timestamp: str,
    db_path: Union[str, Path, None] = None,
) -> None:
    """Insert or update a network device record."""
    with transaction(db_path) as conn:
        conn.execute(
            """
            INSERT INTO network_devices (mac_address, ip_address, hostname, status, alerted, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac_address) DO UPDATE SET
                ip_address = excluded.ip_address,
                hostname = COALESCE(NULLIF(excluded.hostname, ''), network_devices.hostname),
                last_seen = excluded.last_seen,
                alerted = MAX(network_devices.alerted, excluded.alerted)
            """,
            (mac_address, ip_address, hostname, status, alerted, timestamp, timestamp),
        )


def update_network_device_status(
    mac_address: str,
    status: str,
    db_path: Union[str, Path, None] = None,
) -> None:
    """Update trust status ('trusted' or 'untrusted') for a MAC address."""
    alerted = 0 if status == "trusted" else 1
    with transaction(db_path) as conn:
        conn.execute(
            "UPDATE network_devices SET status = ?, alerted = ? WHERE mac_address = ?",
            (status, alerted, mac_address),
        )


def trust_all_network_devices(db_path: Union[str, Path, None] = None) -> None:
    """Mark all currently discovered devices as trusted."""
    with transaction(db_path) as conn:
        conn.execute("UPDATE network_devices SET status = 'trusted', alerted = 0")


def delete_network_device(mac_address: str, db_path: Union[str, Path, None] = None) -> None:
    """Remove a device from the network_devices table."""
    with transaction(db_path) as conn:
        conn.execute("DELETE FROM network_devices WHERE mac_address = ?", (mac_address,))


def delete_rogue_device_incident(mac_address: str, db_path: Union[str, Path, None] = None) -> None:
    """Remove any active rogue-device / ARP-spoof incident for a trusted MAC."""
    with transaction(db_path) as conn:
        conn.execute(
            "DELETE FROM incidents WHERE dedup_key = ?",
            (f"rogue:{mac_address}",),
        )


def delete_all_rogue_device_incidents(db_path: Union[str, Path, None] = None) -> None:
    """Remove all active rogue-device incidents when trusting all current devices."""
    with transaction(db_path) as conn:
        conn.execute("DELETE FROM incidents WHERE dedup_key LIKE 'rogue:%'")
