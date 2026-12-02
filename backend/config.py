"""Central configuration defaults for the log-based IDS backend."""

import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent


def load_env(env_path: Optional[Path] = None, *, override: bool = False) -> bool:
    """Load environment variables from .env before reading configuration values."""
    target = env_path if env_path is not None else (PROJECT_ROOT / ".env")
    return load_dotenv(target, override=override)


# Ensure .env is loaded on import regardless of entrypoint.
load_env()

_raw_db_path = os.getenv("IDS_DB_PATH", "").strip()
if _raw_db_path:
    _parsed_db_path = Path(_raw_db_path)
    DEFAULT_DB_PATH = _parsed_db_path if _parsed_db_path.is_absolute() else (PROJECT_ROOT / _parsed_db_path)
else:
    DEFAULT_DB_PATH = BASE_DIR / "ids_ledger.db"

RULESET_VERSION = "1.0.0"

DB_TIMEOUT_SECONDS = 10.0

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
ALLOWED_UPLOAD_EXTENSIONS = {".log", ".txt", ".jsonl"}
MAX_LINE_LENGTH = 8192

MAX_TRACKED_KEYS = 10_000
SESSION_GAP_SECONDS = 300

AUTH_ENDPOINTS = frozenset({
    "/login",
    "/signin",
    "/auth",
    "/api/auth",
    "/oauth/token",
    "/wp-login.php",
    "/xmlrpc.php",
    "/admin/login",
})

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:5173").split(",")
    if origin.strip()
]

ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")
API_HOST = os.getenv("API_HOST", "127.0.0.1")
API_PORT = int(os.getenv("API_PORT", "5000"))
API_DEBUG = os.getenv("FLASK_DEBUG", "false").strip().lower() == "true"

# Single-process WSGI constraint for process-local ingestion semaphore
WSGI_WORKERS = 1

ALLOWED_LOG_DIRS = [
    (Path(p.strip()) if Path(p.strip()).is_absolute() else (PROJECT_ROOT / p.strip())).resolve()
    for p in os.getenv("ALLOWED_LOG_DIRS", "logs").split(",")
    if p.strip()
]
MIN_TAIL_POLL_SECONDS = 0.25
DEFAULT_TAIL_POLL_SECONDS = 1.0
MAX_TAIL_POLL_SECONDS = 60.0
