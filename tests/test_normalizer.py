"""Focused tests for log normalizer (Apache, Nginx, JSONL, URL decoding, bounds)."""

from datetime import datetime, timezone
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.config import MAX_LINE_LENGTH
from backend.core.normalizer import normalize_line, normalize_lines

FALLBACK = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)


def test_normal_apache_nginx_and_jsonl_formats() -> None:
    apache = '192.168.1.10 - alice [02/Dec/2026:10:00:00 +0530] "GET /index.html?page=1 HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'
    nginx = 'shop.example.com 10.0.0.2 - - [02/Dec/2026:10:00:05 +0000] "POST /login HTTP/1.1" 401 512 "-" "curl/8.0"'
    jsonl = json.dumps({
        "src_ip": "2001:db8::1",
        "timestamp": "2026-12-02T10:00:10Z",
        "method": "POST",
        "path": "/api/auth",
        "status_code": 401,
        "user": "bob",
        "event_type": "auth",
        "auth_outcome": "failure",
        "target_service": "auth-svc",
    })

    res = normalize_lines([apache, nginx, jsonl], ingestion_id="ing-1", fallback_utc=FALLBACK)
    assert len(res.skipped) == 0
    assert len(res.events) == 3

    e_ap, e_ng, e_js = res.events
    assert e_ap.source_format == "apache_combined"
    assert e_ap.timestamp_utc == datetime(2026, 12, 2, 4, 30, 0, tzinfo=timezone.utc)
    assert e_ap.reported_user == "alice"
    assert e_ap.user_identity_trust == "unverified_log_field"
    assert e_ap.auth_outcome == "not_applicable"

    assert e_ng.source_format == "nginx"
    assert e_ng.target_service == "shop.example.com"
    assert e_ng.reported_user is None
    assert e_ng.user_identity_trust == "absent"
    assert e_ng.auth_outcome == "failure"

    assert e_js.source_format == "jsonl"
    assert e_js.src_ip == "2001:db8::1"
    assert e_js.target_service == "auth-svc"
    assert e_js.auth_outcome == "failure"


def test_ipv6_and_missing_or_malformed_timestamps() -> None:
    no_ts = '::1 - - [] "GET /health HTTP/1.1" 200 10'
    bad_ts = '2001:0db8:0000:0000:0000:0000:0000:0001 - - [not-a-date] "GET /health HTTP/1.1" 200 10'

    e1, s1 = normalize_line(no_ts, ingestion_id="ing-1", line_number=1, fallback_utc=FALLBACK)
    e2, s2 = normalize_line(bad_ts, ingestion_id="ing-1", line_number=2, fallback_utc=FALLBACK)
    assert s1 is None and s2 is None
    assert e1 is not None and e2 is not None
    assert e1.timestamp_parsed is False and e1.timestamp_utc == FALLBACK
    assert e2.timestamp_parsed is False and e2.timestamp_utc == FALLBACK
    assert e2.src_ip == "2001:db8::1"


def test_path_plus_preserved_and_query_plus_decoded() -> None:
    line = '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /docs/c++/guide?q=hello+world HTTP/1.1" 200 100'
    ev, skip = normalize_line(line, ingestion_id="ing-1", line_number=1, fallback_utc=FALLBACK)
    assert skip is None and ev is not None
    assert ev.normalized_path == "/docs/c++/guide"
    assert ev.decoded_query == "q=hello world"


def test_single_double_and_malformed_percent_encoding() -> None:
    single = '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /a%20b?x=%3Cscript%3E HTTP/1.1" 200 100'
    double = '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /%252e%252e/%252e%252e/etc/passwd HTTP/1.1" 404 100'
    malformed = '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /bad%ZZpath?q=100%2 HTTP/1.1" 400 100'

    e_s, _ = normalize_line(single, ingestion_id="ing-1", line_number=1, fallback_utc=FALLBACK)
    e_d, _ = normalize_line(double, ingestion_id="ing-1", line_number=2, fallback_utc=FALLBACK)
    e_m, _ = normalize_line(malformed, ingestion_id="ing-1", line_number=3, fallback_utc=FALLBACK)

    assert e_s is not None and e_s.encoding_depth == 1 and e_s.malformed_encoding is False
    assert e_d is not None and e_d.encoding_depth == 2 and e_d.normalized_path == "/../../etc/passwd"
    assert e_m is not None and e_m.malformed_encoding is True


def test_oversized_line_hashes_full_line_before_truncation() -> None:
    prefix = '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /search?q='
    pad = "a" * (MAX_LINE_LENGTH + 50)
    line_a = prefix + pad + '1 HTTP/1.1" 200 10'
    line_b = prefix + pad + '2 HTTP/1.1" 200 10'

    e_a, _ = normalize_line(line_a, ingestion_id="ing-1", line_number=1, fallback_utc=FALLBACK)
    e_b, _ = normalize_line(line_b, ingestion_id="ing-1", line_number=2, fallback_utc=FALLBACK)

    assert e_a is not None and e_b is not None
    assert e_a.raw_line_truncated is True
    assert len(e_a.raw_line) == MAX_LINE_LENGTH
    assert e_a.original_line_length == len(line_a)
    assert e_a.line_hash == hashlib.sha256(line_a.encode("utf-8")).hexdigest()
    assert e_a.line_hash != e_b.line_hash


def test_auth_outcome_distinguishes_non_auth_401_and_invalid_jsonl_outcomes() -> None:
    non_auth_401 = '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "GET /api/invoices HTTP/1.1" 401 50'
    clf_auth_200 = '10.0.0.5 - - [02/Dec/2026:10:00:00 +0000] "POST /login HTTP/1.1" 200 50'
    bad_jsonl_outcome = json.dumps({"ip": "10.0.0.5", "path": "/login", "auth_outcome": "weird_value"})
    missing_jsonl_outcome = json.dumps({"ip": "10.0.0.5", "path": "/login"})

    e1, _ = normalize_line(non_auth_401, ingestion_id="ing-1", line_number=1, fallback_utc=FALLBACK)
    e1b, _ = normalize_line(clf_auth_200, ingestion_id="ing-1", line_number=2, fallback_utc=FALLBACK)
    e2, _ = normalize_line(bad_jsonl_outcome, ingestion_id="ing-1", line_number=3, fallback_utc=FALLBACK)
    e3, _ = normalize_line(missing_jsonl_outcome, ingestion_id="ing-1", line_number=4, fallback_utc=FALLBACK)

    assert e1 is not None and e1.auth_outcome == "not_applicable"
    assert e1b is not None and e1b.auth_outcome == "unknown"
    assert e2 is not None and e2.auth_outcome == "unknown"
    assert e3 is not None and e3.auth_outcome == "unknown"


def test_malformed_lines_are_explicitly_skipped() -> None:
    lines = [
        "",
        "not a log line",
        "{bad json",
        '999.999.999.999 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10',
        json.dumps({"ip": "10.0.0.1"}),  # missing path
    ]
    res = normalize_lines(lines, ingestion_id="ing-1", fallback_utc=FALLBACK)
    assert len(res.events) == 0
    assert [s.reason for s in res.skipped] == [
        "empty_line",
        "unrecognized_log_format",
        "invalid_json",
        "invalid_ip",
        "missing_path",
    ]


def test_nginx_unusual_user_agents_status_dash_and_mixed_encoding() -> None:
    empty_ua = 'api.example.com 10.0.0.3 - - [02/Dec/2026:10:00:00 +0000] "GET /health HTTP/1.1" - - "-" ""'
    unusual_ua = '10.0.0.4 - - [02/Dec/2026:10:00:01 +0000] "GET /v1/items HTTP/1.1" 200 42 "-" "sqlmap/1.7#dev (https://sqlmap.org)"'
    mixed_enc = '10.0.0.5 - - [02/Dec/2026:10:00:02 +0000] "GET /%2e%2e/%252e%252e/etc/passwd?a=%20+b%ZZ HTTP/1.1" 404 0'

    e1, s1 = normalize_line(empty_ua, ingestion_id="ing-nx", line_number=1, fallback_utc=FALLBACK)
    e2, s2 = normalize_line(unusual_ua, ingestion_id="ing-nx", line_number=2, fallback_utc=FALLBACK)
    e3, s3 = normalize_line(mixed_enc, ingestion_id="ing-nx", line_number=3, fallback_utc=FALLBACK)

    assert s1 is None and s2 is None and s3 is None
    assert e1 is not None and e1.target_service == "api.example.com" and e1.status_code is None and e1.user_agent is None
    assert e2 is not None and e2.user_agent == "sqlmap/1.7#dev (https://sqlmap.org)"
    assert e3 is not None and e3.normalized_path == "/../../etc/passwd" and e3.encoding_depth == 2 and e3.malformed_encoding is True
