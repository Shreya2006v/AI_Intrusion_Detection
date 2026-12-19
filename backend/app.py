"""Flask API factory for the Evidence-Driven Log-Based IDS (Task 4A)."""

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
from typing import Optional, Union
from uuid import uuid4

from flask import Flask, jsonify, request
from flask_cors import CORS

from backend.config import (
    ADMIN_TOKEN,
    ALLOWED_LOG_DIRS,
    ALLOWED_ORIGINS,
    ALLOWED_UPLOAD_EXTENSIONS,
    API_DEBUG,
    API_HOST,
    API_PORT,
    DEFAULT_DB_PATH,
    DEFAULT_TAIL_POLL_SECONDS,
    MAX_UPLOAD_BYTES,
    RULESET_VERSION,
    WSGI_WORKERS,
)
from backend.core.pipeline import (
    get_incident_details,
    get_ingestion_details,
    ingest_log_lines,
    list_incidents,
)
from backend.storage.database import (
    delete_all_rogue_device_incidents,
    delete_network_device,
    delete_rogue_device_incident,
    get_connection,
    get_network_device,
    get_trusted_device_by_ip,
    init_db,
    list_network_devices,
    transaction,
    trust_all_network_devices,
    update_network_device_status,
    upsert_network_device,
)
from backend.tools.log_replay import (
    PathValidationError,
    TailManager,
    replay_log_file,
    resolve_allowed_log_path,
)

_VALID_SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})
_VALID_STATUSES = frozenset({"open", "acknowledged", "resolved", "false_positive"})


def _is_valid_admin_token(provided: Optional[str], expected: str) -> bool:
    if not expected or not provided:
        return False
    return hmac.compare_digest(provided, expected)


def create_app(
    *,
    db_path: Union[str, Path, None] = None,
    admin_token: Optional[str] = None,
    max_concurrent_ingestions: int = 1,
    allowed_log_dirs: Optional[list[Path]] = None,
) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    app.config["DEBUG"] = False

    resolved_db = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    resolved_token = ADMIN_TOKEN if admin_token is None else admin_token
    resolved_log_dirs = allowed_log_dirs if allowed_log_dirs is not None else ALLOWED_LOG_DIRS
    ingest_semaphore = threading.BoundedSemaphore(max(1, max_concurrent_ingestions))
    tail_manager = TailManager(db_path=resolved_db, ingest_semaphore=ingest_semaphore)
    app.extensions["tail_manager"] = tail_manager
    init_db(resolved_db)

    CORS(app, resources={r"/api/*": {"origins": ALLOWED_ORIGINS}}, supports_credentials=False)

    @app.errorhandler(400)
    def _bad_request(_err):
        return jsonify({"error": "Bad request."}), 400

    @app.errorhandler(404)
    def _not_found(_err):
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(405)
    def _method_not_allowed(_err):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(413)
    def _payload_too_large(_err):
        return jsonify({"error": "Uploaded file exceeds maximum allowed size."}), 413

    @app.errorhandler(500)
    def _internal_error(_err):
        return jsonify({"error": "Internal server error."}), 500

    @app.route("/api/health", methods=["GET"])
    def health():
        try:
            conn = get_connection(resolved_db)
            try:
                conn.execute("SELECT 1").fetchone()
            finally:
                conn.close()
            return jsonify({"status": "ok", "db_ok": True, "ruleset_version": RULESET_VERSION}), 200
        except Exception:
            return jsonify({"status": "error", "db_ok": False, "ruleset_version": RULESET_VERSION}), 503

    @app.route("/api/ingest/file", methods=["POST"])
    def ingest_file():
        if "file" not in request.files:
            return jsonify({"error": "Missing file part in request."}), 400

        uploaded = request.files["file"]
        raw_name = uploaded.filename or ""
        if not raw_name.strip():
            return jsonify({"error": "No file selected."}), 400

        safe_name = Path(raw_name).name
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_UPLOAD_EXTENSIONS:
            return jsonify({"error": "Unsupported file extension."}), 400

        force_raw = request.args.get("force", "false").strip().lower()
        if force_raw not in ("true", "false"):
            return jsonify({"error": "Invalid force parameter."}), 400
        force = force_raw == "true"
        if force and not _is_valid_admin_token(request.headers.get("X-Admin-Token"), resolved_token):
            return jsonify({"error": "Admin token required for forced reprocessing."}), 403

        if not ingest_semaphore.acquire(blocking=False):
            return jsonify({"error": "Ingestion already in progress. Please retry shortly."}), 429

        tmp_path: Optional[str] = None
        try:
            hasher = hashlib.sha256()
            total_bytes = 0
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                tmp_path = tmp.name
                while True:
                    chunk = uploaded.stream.read(65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > MAX_UPLOAD_BYTES:
                        return jsonify({"error": "Uploaded file exceeds maximum allowed size."}), 413
                    if b"\x00" in chunk:
                        return jsonify({"error": "Binary files are not supported."}), 400
                    hasher.update(chunk)
                    tmp.write(chunk)

            if total_bytes == 0:
                return jsonify({"error": "Uploaded file is empty."}), 400

            with open(tmp_path, "r", encoding="utf-8", errors="replace") as fh:
                lines = [ln.rstrip("\r\n") for ln in fh]

            if not any(line.strip() for line in lines):
                return jsonify({"error": "Uploaded file is empty."}), 400

            result = ingest_log_lines(
                lines,
                file_sha256=hasher.hexdigest(),
                filename=safe_name,
                source_type="file",
                db_path=resolved_db,
                force=force,
            )
            del lines
            if result.get("empty_valid"):
                return jsonify({
                    "error": "No valid log records found in uploaded file.",
                    "total_lines": result["total_lines"],
                    "skipped_lines": result["skipped_lines"],
                }), 422

            status_code = 200 if result["deduplicated"] else 201
            return jsonify({"status": "ok", **result}), status_code
        except Exception:
            return jsonify({"error": "Failed to process uploaded log file."}), 500
        finally:
            ingest_semaphore.release()
            if tmp_path and os.path.exists(tmp_path):
                os.remove(tmp_path)

    @app.route("/api/ingestions/<ingestion_id>", methods=["GET"])
    def get_ingestion(ingestion_id: str):
        details = get_ingestion_details(ingestion_id, db_path=resolved_db)
        if details is None:
            return jsonify({"error": "Ingestion not found."}), 404
        return jsonify(details), 200

    @app.route("/api/incidents", methods=["GET"])
    def get_incidents():
        try:
            page = int(request.args.get("page", "1"))
            limit = int(request.args.get("limit", "25"))
        except ValueError:
            return jsonify({"error": "Pagination parameters must be integers."}), 400

        if page < 1 or not (1 <= limit <= 100):
            return jsonify({"error": "Invalid pagination bounds."}), 400

        severity = request.args.get("severity") or None
        if severity and severity not in _VALID_SEVERITIES:
            return jsonify({"error": "Invalid severity filter."}), 400

        status = request.args.get("status") or None
        if status and status not in _VALID_STATUSES:
            return jsonify({"error": "Invalid status filter."}), 400

        category = request.args.get("category") or None
        ruleset_version = request.args.get("ruleset_version") or RULESET_VERSION
        query = request.args.get("q") or None

        return jsonify(
            list_incidents(
                db_path=resolved_db,
                page=page,
                limit=limit,
                severity=severity,
                category=category,
                status=status,
                ruleset_version=ruleset_version,
                query=query,
            )
        ), 200

    @app.route("/api/incidents/<incident_id>", methods=["GET"])
    def get_incident(incident_id: str):
        details = get_incident_details(incident_id, db_path=resolved_db)
        if details is None:
            return jsonify({"error": "Incident not found."}), 404
        return jsonify(details), 200

    @app.route("/api/replay", methods=["POST"])
    def replay_file():
        if not _is_valid_admin_token(request.headers.get("X-Admin-Token"), resolved_token):
            return jsonify({"error": "Admin token required."}), 403

        data = request.get_json(silent=True) or {}
        raw_path = data.get("path", "")
        force = bool(data.get("force", False))
        try:
            target = resolve_allowed_log_path(raw_path, resolved_log_dirs)
        except PathValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        if not ingest_semaphore.acquire(blocking=False):
            return jsonify({"error": "Ingestion already in progress. Please retry shortly."}), 429

        try:
            result = replay_log_file(target, db_path=resolved_db, force=force)
            if result.get("too_large"):
                return jsonify({"error": "Target log file exceeds maximum allowed size."}), 413
            if result.get("binary_file") or result.get("empty_file"):
                return jsonify({"error": "Target log file is empty or binary."}), 400
            if result.get("empty_valid"):
                return jsonify({
                    "error": "No valid log records found in target file.",
                    "total_lines": result["total_lines"],
                    "skipped_lines": result["skipped_lines"],
                }), 422
            status_code = 200 if result["deduplicated"] else 201
            return jsonify({"status": "ok", **result}), status_code
        except Exception:
            return jsonify({"error": "Failed to replay log file."}), 500
        finally:
            ingest_semaphore.release()

    @app.route("/api/tail/start", methods=["POST"])
    def tail_start():
        if not _is_valid_admin_token(request.headers.get("X-Admin-Token"), resolved_token):
            return jsonify({"error": "Admin token required."}), 403

        data = request.get_json(silent=True) or {}
        raw_path = data.get("path", "")
        try:
            poll_interval = float(data.get("poll_interval", DEFAULT_TAIL_POLL_SECONDS))
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid poll_interval."}), 400

        try:
            target = resolve_allowed_log_path(raw_path, resolved_log_dirs)
        except PathValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        try:
            worker = tail_manager.start(target, poll_interval=poll_interval)
            return jsonify({"status": "started", "worker": worker}), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409

    @app.route("/api/tail/status", methods=["GET"])
    def tail_status():
        if not _is_valid_admin_token(request.headers.get("X-Admin-Token"), resolved_token):
            return jsonify({"error": "Admin token required."}), 403
        return jsonify({
            "wsgi_workers_supported": WSGI_WORKERS,
            "workers": tail_manager.status(),
        }), 200

    @app.route("/api/tail/stop", methods=["POST"])
    def tail_stop():
        if not _is_valid_admin_token(request.headers.get("X-Admin-Token"), resolved_token):
            return jsonify({"error": "Admin token required."}), 403

        data = request.get_json(silent=True) or {}
        raw_path = data.get("path")
        target: Optional[Path] = None
        if raw_path is not None:
            try:
                target = resolve_allowed_log_path(raw_path, resolved_log_dirs)
            except PathValidationError as exc:
                return jsonify({"error": str(exc)}), 400

        stopped = tail_manager.stop(target)
        return jsonify({"status": "stopped", "workers": stopped}), 200

    # ------------------------------------------------------------------
    # Live HTTP Sniffer & Wi-Fi / Hotspot Device NAC (merged from main)
    # ------------------------------------------------------------------

    def _record_rogue_device_incident(
        *,
        mac_address: str,
        ip_address: str,
        hostname: str,
        reason: str,
        is_arp_spoof: bool,
        now_utc: str,
    ) -> None:
        """Create a full Sentinel incident record for a rogue device or ARP spoof event."""
        ingestion_id = str(uuid4())
        event_id = str(uuid4())
        hit_id = str(uuid4())
        incident_id = str(uuid4())
        dedup_key = f"rogue:{mac_address}"
        rule_id = "RULE-NAC-002" if is_arp_spoof else "RULE-NAC-001"
        category = "arp_spoofing" if is_arp_spoof else "rogue_device"
        severity = "Critical" if is_arp_spoof else "High"
        risk_score = 90 if is_arp_spoof else 75
        title = (
            f"ARP Spoofing from {ip_address} ({mac_address})"
            if is_arp_spoof
            else f"Unauthorized Device {ip_address} ({mac_address})"
        )
        raw_line = f"{ip_address} - - [{now_utc}] \"ARP {mac_address} HOST {hostname or 'Unknown'}\" 403 0 \"-\" \"{reason}\""
        line_hash = hashlib.sha256(raw_line.encode("utf-8")).hexdigest()
        breakdown = json.dumps({"base_weight": risk_score, "frequency": 0, "path_breadth": 0, "response_context": 0})
        action = (
            f"Block MAC {mac_address} on router/switch and verify static ARP for {ip_address}."
            if is_arp_spoof
            else f"Review device {mac_address} ({hostname or 'Unknown'}) in Network Devices and Accept or Block."
        )

        with transaction(resolved_db) as conn:
            conn.execute("DELETE FROM incidents WHERE dedup_key = ?", (dedup_key,))
            conn.execute(
                """
                INSERT INTO ingestions (
                    ingestion_id, file_sha256, ruleset_version, source_type, filename,
                    created_at_utc, total_lines, parsed_lines, skipped_lines
                ) VALUES (?, ?, ?, 'network_nac', 'network_monitor.py', ?, 1, 1, 0)
                """,
                (ingestion_id, str(uuid4()), RULESET_VERSION, now_utc),
            )
            conn.execute(
                """
                INSERT INTO events (
                    event_id, ingestion_id, line_number, line_hash, original_line_length,
                    raw_line_truncated, source_format, timestamp_utc, timestamp_parsed,
                    src_ip, target_service, reported_user, user_identity_trust,
                    method, raw_path, normalized_path, query_string, decoded_query,
                    encoding_depth, malformed_encoding, status_code, auth_outcome,
                    user_agent, raw_line
                ) VALUES (?, ?, 1, ?, ?, 0, 'network_nac', ?, 1, ?, 'wifi-hotspot', NULL, 'absent',
                          'ARP', '/network/join', '/network/join', '', '', 0, 0, 403, 'not_applicable', ?, ?)
                """,
                (event_id, ingestion_id, line_hash, len(raw_line), now_utc, ip_address, hostname or "Unknown", raw_line),
            )
            conn.execute(
                """
                INSERT INTO rule_hits (
                    hit_id, event_id, rule_id, rule_version, category,
                    matched_field, matched_span, explanation
                ) VALUES (?, ?, ?, ?, ?, 'mac_address', ?, ?)
                """,
                (hit_id, event_id, rule_id, RULESET_VERSION, category, mac_address, reason),
            )
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, ingestion_id, dedup_key, ruleset_version, title,
                    category, src_ip, target_service, reported_user, user_identity_trust,
                    first_seen_utc, last_seen_utc, event_count, distinct_paths,
                    rule_ids_json, is_multi_category_source, risk_score, severity,
                    score_breakdown_json, status, recommended_action, ai_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'wifi-hotspot', NULL, 'absent', ?, ?, 1, 1, ?, 0, ?, ?, ?, 'open', ?, ?)
                """,
                (
                    incident_id, ingestion_id, dedup_key, RULESET_VERSION, title,
                    category, ip_address, now_utc, now_utc, json.dumps([rule_id]),
                    risk_score, severity, breakdown, action, reason,
                ),
            )
            conn.execute(
                "INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)",
                (incident_id, event_id),
            )

    @app.route("/analyze-live", methods=["POST"])
    @app.route("/api/analyze-live", methods=["POST"])
    def analyze_live_traffic():
        """Receives a live HTTP log line from live_sniffer.py and runs it through the Sentinel pipeline."""
        data = request.get_json(silent=True) or {}
        raw_log_line = (data.get("raw_log_line") or "").strip()
        if not raw_log_line:
            return jsonify({"error": "Missing 'raw_log_line' in request body"}), 400

        # Ensure standard Apache/Nginx CLF format if sniffer omitted the '-' user field
        # e.g. '127.0.0.1 [19/Dec/2026:...] "GET ..."' -> '127.0.0.1 - - [19/Dec/2026:...] "GET ..."'
        parts = raw_log_line.split(" ", 1)
        if len(parts) == 2 and parts[1].startswith("["):
            normalized_line = f"{parts[0]} - - {parts[1]}"
        else:
            normalized_line = raw_log_line

        unique_hash = hashlib.sha256(f"{normalized_line}:{time.time_ns()}".encode("utf-8")).hexdigest()
        result = ingest_log_lines(
            [normalized_line],
            file_sha256=unique_hash,
            filename="live-sniffer",
            source_type="live_sniffer",
            db_path=resolved_db,
        )
        created = result.get("incidents_created", 0)
        if created > 0:
            return jsonify({"status": "success", "processed_count": created, **result}), 201
        return jsonify({"status": "safe", "processed_count": 0}), 200

    @app.route("/devices", methods=["GET"])
    @app.route("/api/devices", methods=["GET"])
    def get_devices():
        """Returns all discovered Wi-Fi / Hotspot network devices."""
        return jsonify(list_network_devices(resolved_db)), 200

    @app.route("/devices/report", methods=["POST"])
    @app.route("/api/devices/report", methods=["POST"])
    def report_device():
        """Receives a discovered device from network_monitor.py and checks trust status."""
        data = request.get_json(silent=True) or {}
        mac = (data.get("mac_address") or "").strip().upper()
        ip = (data.get("ip_address") or "").strip()
        hostname = (data.get("hostname") or "").strip()

        if not mac or not ip:
            return jsonify({"error": "Missing mac_address or ip_address"}), 400

        now_utc = datetime.now(timezone.utc).isoformat()
        existing = get_network_device(mac, resolved_db)
        trusted_ip_owner = get_trusted_device_by_ip(ip, resolved_db)

        if trusted_ip_owner and trusted_ip_owner["mac_address"] != mac:
            if not existing or existing["alerted"] == 0:
                _record_rogue_device_incident(
                    mac_address=mac,
                    ip_address=ip,
                    hostname=hostname,
                    reason=f"ARP Spoofing: {mac} claimed IP {ip} belonging to trusted MAC {trusted_ip_owner['mac_address']}",
                    is_arp_spoof=True,
                    now_utc=now_utc,
                )
            upsert_network_device(mac, ip, hostname, "untrusted", 1, now_utc, resolved_db)
            return jsonify({"status": "intrusion", "reason": "arp_spoofing", "mac_address": mac}), 201

        if existing:
            upsert_network_device(mac, ip, hostname, existing["status"], existing["alerted"], now_utc, resolved_db)
            if existing["status"] == "trusted":
                return jsonify({"status": "trusted", "mac_address": mac}), 200
            return jsonify({"status": "untrusted", "mac_address": mac, "already_alerted": bool(existing["alerted"])}), 200

        upsert_network_device(mac, ip, hostname, "untrusted", 1, now_utc, resolved_db)
        _record_rogue_device_incident(
            mac_address=mac,
            ip_address=ip,
            hostname=hostname,
            reason=f"New unauthorized device joined Wi-Fi/Hotspot (IP={ip}, MAC={mac}, Host={hostname or 'Unknown'})",
            is_arp_spoof=False,
            now_utc=now_utc,
        )
        return jsonify({"status": "intrusion", "reason": "new_device", "mac_address": mac}), 201

    @app.route("/devices/<path:mac_address>/allow", methods=["POST"])
    @app.route("/api/devices/<path:mac_address>/allow", methods=["POST"])
    def allow_device(mac_address: str):
        mac = mac_address.strip().upper()
        if not get_network_device(mac, resolved_db):
            return jsonify({"error": "Device not found."}), 404
        update_network_device_status(mac, "trusted", resolved_db)
        delete_rogue_device_incident(mac, resolved_db)
        return jsonify({"status": "success", "message": f"Device {mac} accepted and allowed."}), 200

    @app.route("/devices/<path:mac_address>/revoke", methods=["POST"])
    @app.route("/api/devices/<path:mac_address>/revoke", methods=["POST"])
    def revoke_device(mac_address: str):
        mac = mac_address.strip().upper()
        if not get_network_device(mac, resolved_db):
            return jsonify({"error": "Device not found."}), 404
        update_network_device_status(mac, "untrusted", resolved_db)
        return jsonify({"status": "success", "message": f"Device {mac} marked as untrusted."}), 200

    @app.route("/devices/trust-all", methods=["POST"])
    @app.route("/api/devices/trust-all", methods=["POST"])
    def trust_all_devices():
        trust_all_network_devices(resolved_db)
        delete_all_rogue_device_incidents(resolved_db)
        return jsonify({"status": "success", "message": "All current devices marked as trusted."}), 200

    @app.route("/devices/<path:mac_address>", methods=["DELETE"])
    @app.route("/api/devices/<path:mac_address>", methods=["DELETE"])
    def remove_device(mac_address: str):
        mac = mac_address.strip().upper()
        delete_network_device(mac, resolved_db)
        delete_rogue_device_incident(mac, resolved_db)
        return jsonify({"status": "success", "message": f"Device {mac} removed."}), 200

    @app.route("/api/devices/scan", methods=["POST"])
    def scan_local_arp_table():
        """Discovers active local network devices using the OS ARP table (no admin required)."""
        try:
            proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5)
            output = proc.stdout or ""
        except Exception as exc:
            return jsonify({"error": f"ARP scan failed: {exc}"}), 500

        pattern = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})\s+(\w+)", re.MULTILINE)
        discovered = 0
        intrusions = 0
        now_utc = datetime.now(timezone.utc).isoformat()

        for ip, raw_mac, entry_type in pattern.findall(output):
            if entry_type.lower() != "dynamic":
                continue
            mac = raw_mac.replace("-", ":").upper()
            if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                continue
            # Skip multicast / broadcast IPs
            first_octet = int(ip.split(".")[0])
            if first_octet >= 224 or ip.endswith(".255"):
                continue

            discovered += 1
            existing = get_network_device(mac, resolved_db)
            trusted_ip_owner = get_trusted_device_by_ip(ip, resolved_db)
            if trusted_ip_owner and trusted_ip_owner["mac_address"] != mac:
                if not existing or existing["alerted"] == 0:
                    _record_rogue_device_incident(
                        mac_address=mac,
                        ip_address=ip,
                        hostname="",
                        reason=f"ARP Spoofing: {mac} claimed IP {ip} belonging to trusted MAC {trusted_ip_owner['mac_address']}",
                        is_arp_spoof=True,
                        now_utc=now_utc,
                    )
                    intrusions += 1
                upsert_network_device(mac, ip, "", "untrusted", 1, now_utc, resolved_db)
            elif existing:
                upsert_network_device(mac, ip, "", existing["status"], existing["alerted"], now_utc, resolved_db)
            else:
                upsert_network_device(mac, ip, "", "untrusted", 1, now_utc, resolved_db)
                _record_rogue_device_incident(
                    mac_address=mac,
                    ip_address=ip,
                    hostname="",
                    reason=f"New unauthorized device detected on Wi-Fi/LAN (IP={ip}, MAC={mac})",
                    is_arp_spoof=False,
                    now_utc=now_utc,
                )
                intrusions += 1

        return jsonify({"status": "ok", "discovered": discovered, "new_intrusions": intrusions}), 200

    _INTERNAL_PREFIXES = (
        "/api/health",
        "/api/incidents",
        "/api/ingest",
        "/api/ingestions",
        "/api/replay",
        "/api/tail",
        "/api/devices",
        "/devices",
        "/analyze-live",
        "/api/analyze-live",
    )

    @app.before_request
    def _inspect_live_http_request():
        """Automatically inspect incoming HTTP requests to Flask for live attacks."""
        path = request.path or "/"
        if any(path.startswith(p) for p in _INTERNAL_PREFIXES):
            return None
        if not request.query_string and path == "/":
            return None

        src_ip = request.remote_addr or "127.0.0.1"
        raw_target = request.full_path.rstrip("?") if request.query_string else path
        ts = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        ua = (request.headers.get("User-Agent") or "-").replace('"', "'")
        clf_line = f'{src_ip} - - [{ts}] "{request.method} {raw_target} HTTP/1.1" 200 0 "-" "{ua}"'
        unique_hash = hashlib.sha256(f"{clf_line}:{time.time_ns()}".encode("utf-8")).hexdigest()

        try:
            ingest_log_lines(
                [clf_line],
                file_sha256=unique_hash,
                filename="live-http",
                source_type="live_http",
                db_path=resolved_db,
            )
        except Exception:
            pass
        return None

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host=API_HOST, port=API_PORT, debug=API_DEBUG)
