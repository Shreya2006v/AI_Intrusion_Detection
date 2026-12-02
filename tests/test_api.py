"""Integration and security tests for Task 4A Flask API and ingestion pipeline."""

import io
import json
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import backend.config as config
from backend.app import create_app
from backend.storage.database import get_connection


@pytest.fixture()
def client(tmp_path: Path):
    db_path = tmp_path / "api_test.db"
    app = create_app(db_path=db_path, admin_token="secret-admin-token")
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client, db_path, app


def test_health_and_production_config(client) -> None:
    test_client, _, app = client
    assert app.debug is False
    assert config.API_DEBUG is False

    resp = test_client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "ok" and body["db_ok"] is True
    assert resp.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"
    assert resp.headers.get("Access-Control-Allow-Credentials") is None

    evil = test_client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert evil.headers.get("Access-Control-Allow-Origin") is None


def test_ingest_apache_nginx_and_jsonl_formats(client) -> None:
    test_client, _, _ = client

    apache_log = b'10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 100\n'
    nginx_log = b'shop.example.com 10.0.0.6 - - [02/Dec/2026:10:00:01 +0000] "GET /../../etc/passwd HTTP/1.1" 403 100\n'
    jsonl_log = (
        json.dumps({
            "src_ip": "2001:db8::1",
            "timestamp": "2026-12-02T10:00:02Z",
            "method": "GET",
            "path": "/search",
            "query": "q=<script>alert(1)</script>",
            "status_code": 200,
        })
        + "\n"
    ).encode("utf-8")

    for fname, content in [("a.log", apache_log), ("n.txt", nginx_log), ("j.jsonl", jsonl_log)]:
        resp = test_client.post(
            "/api/ingest/file",
            data={"file": (io.BytesIO(content), fname)},
            content_type="multipart/form-data",
        )
        assert resp.status_code == 201
        data = resp.get_json()
        assert data["deduplicated"] is False
        assert data["parsed_lines"] == 1
        assert data["incidents_created"] == 1
        assert "_debug_state" not in data

        ing_resp = test_client.get(f"/api/ingestions/{data['ingestion_id']}")
        assert ing_resp.status_code == 200
        assert ing_resp.get_json()["filename"] == fname


def test_duplicate_upload_idempotency_and_forced_reprocess_auth(client) -> None:
    test_client, db_path, _ = client
    payload = b'10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 100\n'

    r1 = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(payload), "dup.log")}, content_type="multipart/form-data")
    assert r1.status_code == 201
    ing_id = r1.get_json()["ingestion_id"]

    r2 = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(payload), "dup.log")}, content_type="multipart/form-data")
    assert r2.status_code == 200
    assert r2.get_json()["deduplicated"] is True
    assert r2.get_json()["ingestion_id"] == ing_id

    # force=true without admin token -> 403
    r_unauth = test_client.post(
        "/api/ingest/file?force=true",
        data={"file": (io.BytesIO(payload), "dup.log")},
        content_type="multipart/form-data",
    )
    assert r_unauth.status_code == 403

    # force=true with valid token -> 201
    r_force = test_client.post(
        "/api/ingest/file?force=true",
        data={"file": (io.BytesIO(payload), "dup.log")},
        headers={"X-Admin-Token": "secret-admin-token"},
        content_type="multipart/form-data",
    )
    assert r_force.status_code == 201
    assert r_force.get_json()["deduplicated"] is False

    conn = get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM ingestions").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
    finally:
        conn.close()


def test_invalid_oversized_and_partial_uploads(client) -> None:
    test_client, _, _ = client

    bad_ext = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(b"hi"), "evil.exe")}, content_type="multipart/form-data")
    assert bad_ext.status_code == 400

    binary = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(b"abc\x00def"), "bin.log")}, content_type="multipart/form-data")
    assert binary.status_code == 400

    empty = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(b"   \n"), "empty.log")}, content_type="multipart/form-data")
    assert empty.status_code == 400

    all_bad = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(b"garbage\nbad\n"), "bad.log")}, content_type="multipart/form-data")
    assert all_bad.status_code == 422

    oversized = b"a" * (config.MAX_UPLOAD_BYTES + 100)
    too_big = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(oversized), "big.log")}, content_type="multipart/form-data")
    assert too_big.status_code == 413

    partial = (
        b'10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 100\n'
        b"malformed line here\n"
    )
    part_resp = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(partial), "part.log")}, content_type="multipart/form-data")
    assert part_resp.status_code == 201
    assert part_resp.get_json()["parsed_lines"] == 1
    assert part_resp.get_json()["skipped_lines"] == 1


def test_persistence_failure_rolls_back_and_hides_internal_errors(client, monkeypatch: pytest.MonkeyPatch) -> None:
    test_client, db_path, _ = client

    def _boom(*_args, **_kwargs):
        raise RuntimeError("/secret/internal/path/boom")

    monkeypatch.setattr("backend.core.pipeline.correlate_batch", _boom)

    payload = b'10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 100\n'
    resp = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(payload), "err.log")}, content_type="multipart/form-data")
    assert resp.status_code == 500
    body = resp.get_json()
    assert body == {"error": "Failed to process uploaded log file."}
    assert "/secret/internal/path" not in json.dumps(body)

    conn = get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM ingestions").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    finally:
        conn.close()


def test_incident_pagination_validation_and_evidence_details(client) -> None:
    test_client, _, _ = client
    lines = (
        b'10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 100\n'
        b'10.0.0.6 - - [02/Dec/2026:10:00:05 +0000] "GET /../../etc/passwd HTTP/1.1" 403 100\n'
    )
    up = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(lines), "inc.log")}, content_type="multipart/form-data")
    assert up.status_code == 201

    bad_page = test_client.get("/api/incidents?page=0")
    assert bad_page.status_code == 400
    bad_sev = test_client.get("/api/incidents?severity=Extreme")
    assert bad_sev.status_code == 400

    page1 = test_client.get("/api/incidents?page=1&limit=1")
    assert page1.status_code == 200
    p1_data = page1.get_json()
    assert p1_data["total"] == 2 and len(p1_data["items"]) == 1

    inc_id = p1_data["items"][0]["incident_id"]
    detail = test_client.get(f"/api/incidents/{inc_id}")
    assert detail.status_code == 200
    d_json = detail.get_json()
    assert len(d_json["events"]) == 1
    assert len(d_json["rule_hits"]) == 1
    assert d_json["events"][0]["src_ip"] == d_json["src_ip"]

    assert test_client.get("/api/incidents/nonexistent").status_code == 404
    assert test_client.get("/api/ingestions/nonexistent").status_code == 404


def test_ingestion_semaphore_rejects_concurrent_429_and_always_releases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "sem.db"
    app = create_app(db_path=db_path, admin_token="tok")
    app.config["TESTING"] = True

    entered = threading.Event()
    proceed = threading.Event()
    real_ingest = __import__("backend.core.pipeline", fromlist=["ingest_log_lines"]).ingest_log_lines

    def _blocking_ingest(*args, **kwargs):
        entered.set()
        proceed.wait(timeout=5)
        return real_ingest(*args, **kwargs)

    monkeypatch.setattr("backend.app.ingest_log_lines", _blocking_ingest)

    line = b'10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /items?id=1+UNION+SELECT+1 HTTP/1.1" 200 100\n'
    results: list[int] = []

    def _worker():
        with app.test_client() as c:
            r = c.post("/api/ingest/file", data={"file": (io.BytesIO(line), "w1.log")}, content_type="multipart/form-data")
            results.append(r.status_code)

    t = threading.Thread(target=_worker)
    t.start()
    assert entered.wait(timeout=5)

    with app.test_client() as c2:
        r_busy = c2.post("/api/ingest/file", data={"file": (io.BytesIO(line), "w2.log")}, content_type="multipart/form-data")
        assert r_busy.status_code == 429
        assert r_busy.get_json() == {"error": "Ingestion already in progress. Please retry shortly."}

    proceed.set()
    t.join(timeout=5)
    assert results == [201]

    # Semaphore released after success; now force an exception and verify release after failure
    def _boom(*_a, **_kw):
        raise RuntimeError("boom")

    monkeypatch.setattr("backend.app.ingest_log_lines", _boom)
    with app.test_client() as c3:
        r_err = c3.post("/api/ingest/file", data={"file": (io.BytesIO(b'10.0.0.6 - - [02/Dec/2026:10:00:00 +0000] "GET /ok HTTP/1.1" 200 10\n'), "err.log")}, content_type="multipart/form-data")
        assert r_err.status_code == 500

    monkeypatch.setattr("backend.app.ingest_log_lines", real_ingest)
    with app.test_client() as c4:
        r_ok = c4.post("/api/ingest/file", data={"file": (io.BytesIO(b'10.0.0.7 - - [02/Dec/2026:10:00:00 +0000] "GET /ok HTTP/1.1" 200 10\n'), "ok.log")}, content_type="multipart/form-data")
        assert r_ok.status_code == 201


def test_chunked_persistence_and_rollback_on_later_chunk_failure(
    client, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_client, db_path, _ = client
    monkeypatch.setattr("backend.core.pipeline.INSERT_CHUNK_SIZE", 5)

    lines = "".join(
        f'10.0.0.5 - - [02/Dec/2026:10:00:{i:02d} +0000] "GET /p{i}?id=1+UNION+SELECT+1 HTTP/1.1" 200 100\n'
        for i in range(12)
    ).encode("utf-8")

    ok = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(lines), "chunked.log")}, content_type="multipart/form-data")
    assert ok.status_code == 201
    assert ok.get_json()["parsed_lines"] == 12

    conn = get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 12
        assert conn.execute("SELECT COUNT(*) FROM rule_hits").fetchone()[0] == 12
        assert conn.execute("SELECT COUNT(*) FROM incident_events").fetchone()[0] == 12
    finally:
        conn.close()

    # Now fail during a later chunk (after events chunk 1 has already executed)
    import backend.core.pipeline as pipeline_mod
    real_chunked = pipeline_mod._chunked_executemany
    calls = 0

    def _fail_on_second_table(conn_arg, sql, rows, chunk_size=5):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("simulated failure on rule_hits chunk")
        return real_chunked(conn_arg, sql, rows, chunk_size=5)

    monkeypatch.setattr("backend.core.pipeline._chunked_executemany", _fail_on_second_table)
    lines2 = lines.replace(b"10.0.0.5", b"10.0.0.9")
    fail_resp = test_client.post("/api/ingest/file", data={"file": (io.BytesIO(lines2), "fail_chunk.log")}, content_type="multipart/form-data")
    assert fail_resp.status_code == 500

    conn = get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM ingestions").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 12
        assert conn.execute("SELECT COUNT(*) FROM rule_hits").fetchone()[0] == 12
    finally:
        conn.close()
