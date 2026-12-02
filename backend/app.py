"""Flask API factory for the Evidence-Driven Log-Based IDS (Task 4A)."""

import hashlib
import hmac
import os
from pathlib import Path
import tempfile
import threading
from typing import Optional, Union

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
from backend.storage.database import get_connection, init_db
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

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host=API_HOST, port=API_PORT, debug=API_DEBUG)
