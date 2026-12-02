"""Tests for Task 4B log replay, file tailing, path security, and worker lifecycle."""

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.app import create_app
from backend.storage.database import get_connection

ADMIN_HEADERS = {"X-Admin-Token": "tail-secret"}


@pytest.fixture()
def replay_env(tmp_path: Path):
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    db_path = tmp_path / "replay_test.db"

    app = create_app(
        db_path=db_path,
        admin_token="tail-secret",
        allowed_log_dirs=[log_dir],
    )
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            yield client, log_dir, outside_dir, db_path, app
    finally:
        app.extensions["tail_manager"].stop()


def test_replay_determinism_idempotency_and_source_type(replay_env) -> None:
    client, log_dir, _, db_path, _ = replay_env
    log_file = log_dir / "hist.log"
    log_file.write_text(
        '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 100\n',
        encoding="utf-8",
    )

    r1 = client.post("/api/replay", json={"path": "hist.log"}, headers=ADMIN_HEADERS)
    assert r1.status_code == 201
    d1 = r1.get_json()
    assert d1["deduplicated"] is False and d1["incidents_created"] == 1

    r2 = client.post("/api/replay", json={"path": "hist.log"}, headers=ADMIN_HEADERS)
    assert r2.status_code == 200
    d2 = r2.get_json()
    assert d2["deduplicated"] is True and d2["ingestion_id"] == d1["ingestion_id"]

    conn = get_connection(db_path)
    try:
        ing = conn.execute("SELECT source_type FROM ingestions WHERE ingestion_id = ?", (d1["ingestion_id"],)).fetchone()
        ev = conn.execute("SELECT timestamp_utc FROM events WHERE ingestion_id = ?", (d1["ingestion_id"],)).fetchone()
        assert ing["source_type"] == "replay"
        assert ev["timestamp_utc"].startswith("2026-12-02T10:00:00")
    finally:
        conn.close()


def test_path_traversal_unauthorized_paths_and_missing_auth(replay_env) -> None:
    client, _, outside_dir, _, _ = replay_env
    secret_file = outside_dir / "secret.log"
    secret_file.write_text("10.0.0.1 - - [02/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 10\n", encoding="utf-8")

    # Missing admin token -> 403
    assert client.post("/api/replay", json={"path": "hist.log"}).status_code == 403
    assert client.post("/api/tail/start", json={"path": "hist.log"}).status_code == 403
    assert client.get("/api/tail/status").status_code == 403
    assert client.post("/api/tail/stop", json={}).status_code == 403

    # Traversal and outside directory -> 400
    r_trav = client.post("/api/replay", json={"path": "../outside/secret.log"}, headers=ADMIN_HEADERS)
    assert r_trav.status_code == 400
    r_abs = client.post("/api/replay", json={"path": str(secret_file)}, headers=ADMIN_HEADERS)
    assert r_abs.status_code == 400


def test_tail_appended_lines_and_partial_line_handling(replay_env) -> None:
    client, log_dir, _, db_path, _ = replay_env
    tail_file = log_dir / "live.log"
    # Historical line present before tail starts should NOT be ingested by tail
    tail_file.write_text(
        '10.0.0.1 - - [02/Dec/2026:09:00:00 +0000] "GET /old?id=1+UNION+SELECT+1 HTTP/1.1" 200 100\n',
        encoding="utf-8",
    )

    start = client.post("/api/tail/start", json={"path": "live.log", "poll_interval": 0.25}, headers=ADMIN_HEADERS)
    assert start.status_code == 201

    # Duplicate worker prevented with 409
    dup = client.post("/api/tail/start", json={"path": "live.log", "poll_interval": 0.25}, headers=ADMIN_HEADERS)
    assert dup.status_code == 409

    # Append partial line without newline -> must NOT ingest yet
    with open(tail_file, "a", encoding="utf-8") as fh:
        fh.write('10.0.0.9 - - [02/Dec/2026:10:05:00 +0000] "GET /items?id=1+UNION+')
        fh.flush()

    time.sleep(0.45)
    conn = get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    finally:
        conn.close()

    # Complete the partial line with newline -> must ingest 1 tail event
    with open(tail_file, "a", encoding="utf-8") as fh:
        fh.write('SELECT+1 HTTP/1.1" 200 100\n')
        fh.flush()

    deadline = time.time() + 3.0
    count = 0
    while time.time() < deadline:
        conn = get_connection(db_path)
        try:
            count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            conn.close()
        if count == 1:
            break
        time.sleep(0.15)

    assert count == 1
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT i.source_type, e.src_ip FROM events e JOIN ingestions i ON i.ingestion_id = e.ingestion_id").fetchone()
        assert row["source_type"] == "tail" and row["src_ip"] == "10.0.0.9"
    finally:
        conn.close()

    stop = client.post("/api/tail/stop", json={"path": "live.log"}, headers=ADMIN_HEADERS)
    assert stop.status_code == 200
    assert stop.get_json()["workers"][0]["running"] is False


def test_tail_truncation_rotation_and_exception_cleanup(replay_env, monkeypatch: pytest.MonkeyPatch) -> None:
    client, log_dir, _, db_path, app = replay_env
    rot_file = log_dir / "rot.log"
    rot_file.write_text("a" * 200 + "\n", encoding="utf-8")

    assert client.post("/api/tail/start", json={"path": "rot.log", "poll_interval": 0.25}, headers=ADMIN_HEADERS).status_code == 201

    # Truncate file (copytruncate simulation) with a smaller valid line
    rot_file.write_text(
        '10.0.0.8 - - [02/Dec/2026:10:10:00 +0000] "GET /../../etc/passwd HTTP/1.1" 403 50\n',
        encoding="utf-8",
    )

    deadline = time.time() + 3.0
    rotations = 0
    events_cnt = 0
    while time.time() < deadline:
        st = client.get("/api/tail/status", headers=ADMIN_HEADERS).get_json()
        w = st["workers"][0]
        rotations = w["rotations_detected"]
        conn = get_connection(db_path)
        try:
            events_cnt = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            conn.close()
        if rotations >= 1 and events_cnt == 1:
            break
        time.sleep(0.15)

    assert rotations >= 1 and events_cnt == 1
    client.post("/api/tail/stop", json={"path": "rot.log"}, headers=ADMIN_HEADERS)

    # Exception inside _poll_once cleans up running=False and sets last_error
    tm = app.extensions["tail_manager"]
    monkeypatch.setattr(tm, "_poll_once", lambda _st: (_ for _ in ()).throw(RuntimeError("io boom")))
    assert client.post("/api/tail/start", json={"path": "rot.log", "poll_interval": 0.25}, headers=ADMIN_HEADERS).status_code == 201
    time.sleep(0.4)
    st = client.get("/api/tail/status", headers=ADMIN_HEADERS).get_json()
    assert st["wsgi_workers_supported"] == 1
    assert st["workers"][0]["running"] is False
    assert st["workers"][0]["last_error"] is not None


def _wait_for_event_count(db_path: Path, expected: int, timeout: float = 3.0) -> int:
    deadline = time.time() + timeout
    count = 0
    while time.time() < deadline:
        conn = get_connection(db_path)
        try:
            count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            conn.close()
        if count >= expected:
            return count
        time.sleep(0.1)
    return count


def test_tail_same_size_replacement_and_truncate_larger_append(replay_env) -> None:
    client, log_dir, _, db_path, _ = replay_env
    f = log_dir / "inplace.log"
    orig = b'10.0.0.1 - - [02/Dec/2026:10:00:00 +0000] "GET /b?q=1 HTTP/1.1" 200 10\n'
    f.write_bytes(orig)

    assert client.post("/api/tail/start", json={"path": "inplace.log", "poll_interval": 0.25}, headers=ADMIN_HEADERS).status_code == 201

    # Same-size replacement (exact byte length as orig)
    same_size = b'10.0.0.2 - - [02/Dec/2026:10:01:00 +0000] "GET /a?q=1 HTTP/1.1" 200 10\n'
    assert len(same_size) == f.stat().st_size
    f.write_bytes(same_size)
    assert _wait_for_event_count(db_path, 1) == 1

    # Truncate followed by immediate larger append (2 lines > 1 line)
    larger = (
        b'10.0.0.3 - - [02/Dec/2026:10:02:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 10\n'
        b'10.0.0.4 - - [02/Dec/2026:10:02:01 +0000] "GET /../../etc/passwd HTTP/1.1" 403 10\n'
    )
    f.write_bytes(larger)
    assert _wait_for_event_count(db_path, 3) == 3
    client.post("/api/tail/stop", json={"path": "inplace.log"}, headers=ADMIN_HEADERS)


def test_tail_rename_drains_unread_data_from_rotated_sibling_without_duplication(replay_env) -> None:
    client, log_dir, _, db_path, _ = replay_env
    live = log_dir / "rot_drain.log"
    live.write_text('10.0.0.1 - - [02/Dec/2026:10:00:00 +0000] "GET /init HTTP/1.1" 200 10\n', encoding="utf-8")

    assert client.post("/api/tail/start", json={"path": "rot_drain.log", "poll_interval": 0.25}, headers=ADMIN_HEADERS).status_code == 201

    # Append unread line, rename to .1, and recreate live file with another line before next poll
    with open(live, "a", encoding="utf-8") as fh:
        fh.write('10.0.0.5 - - [02/Dec/2026:10:01:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 10\n')
    live.rename(log_dir / "rot_drain.log.1")
    live.write_text('10.0.0.6 - - [02/Dec/2026:10:01:05 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 10\n', encoding="utf-8")

    assert _wait_for_event_count(db_path, 2) == 2
    # Wait one more poll cycle to confirm zero duplicate ingestion
    time.sleep(0.35)
    conn = get_connection(db_path)
    try:
        ips = [r["src_ip"] for r in conn.execute("SELECT src_ip FROM events ORDER BY timestamp_utc ASC").fetchall()]
        assert ips == ["10.0.0.5", "10.0.0.6"]
    finally:
        conn.close()
    client.post("/api/tail/stop", json={"path": "rot_drain.log"}, headers=ADMIN_HEADERS)


def test_tail_temporary_disappearance_and_restart_skips_offline_lines(replay_env) -> None:
    client, log_dir, _, db_path, _ = replay_env
    f = log_dir / "disappear.log"
    f.write_text('10.0.0.1 - - [02/Dec/2026:10:00:00 +0000] "GET /init HTTP/1.1" 200 10\n', encoding="utf-8")

    start_resp = client.post("/api/tail/start", json={"path": "disappear.log", "poll_interval": 0.25}, headers=ADMIN_HEADERS)
    assert start_resp.status_code == 201
    w = start_resp.get_json()["worker"]
    assert w["offset_persistence"] == "in_memory_only"
    assert w["restart_policy"] == "starts_at_eof_skips_offline_entries"

    # Remove file temporarily so worker sees FileNotFoundError, then recreate
    time.sleep(0.05)
    f.unlink()
    time.sleep(0.35)
    f.write_text('10.0.0.7 - - [02/Dec/2026:10:05:00 +0000] "GET /../../etc/passwd HTTP/1.1" 403 10\n', encoding="utf-8")
    assert _wait_for_event_count(db_path, 1) == 1

    st = client.get("/api/tail/status", headers=ADMIN_HEADERS).get_json()["workers"][0]
    assert st["rotations_detected"] >= 1

    # Stop worker, append offline line, restart -> offline line skipped, only post-restart line ingested
    client.post("/api/tail/stop", json={"path": "disappear.log"}, headers=ADMIN_HEADERS)
    with open(f, "a", encoding="utf-8") as fh:
        fh.write('10.0.0.8 - - [02/Dec/2026:10:06:00 +0000] "GET /offline HTTP/1.1" 200 10\n')

    assert client.post("/api/tail/start", json={"path": "disappear.log", "poll_interval": 0.25}, headers=ADMIN_HEADERS).status_code == 201
    with open(f, "a", encoding="utf-8") as fh:
        fh.write('10.0.0.9 - - [02/Dec/2026:10:07:00 +0000] "GET /online HTTP/1.1" 200 10\n')

    assert _wait_for_event_count(db_path, 2) == 2
    conn = get_connection(db_path)
    try:
        ips = [r["src_ip"] for r in conn.execute("SELECT src_ip FROM events ORDER BY timestamp_utc ASC").fetchall()]
        assert ips == ["10.0.0.7", "10.0.0.9"]
    finally:
        conn.close()
