"""Controlled log replay and file-tailing service (Task 4B / 4B.2).

Restart & offset policy:
- Tail worker offsets are stored in-memory only (`offset_persistence="in_memory_only"`).
- Starting or restarting a tail worker seeks to current EOF (`restart_policy="starts_at_eof_skips_offline_entries"`),
  so entries written while stopped or offline are skipped; use `replay_log_file` for historical catch-up.

Platform rotation limitations:
- Same-inode in-place replacement or truncate+append is detected via a 256-byte `head_prefix`
  fingerprint; if overwritten with identical first 256 bytes and `new_size >= old_offset`,
  in-place overwrite cannot be distinguished.
- Rename-and-recreate drain checks `<filename>.1` in the same directory so Windows does not
  incur `WinError 32` locks from holding an open file handle across polls.
"""

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import threading
from typing import Any, Optional, Union

from backend.config import (
    ALLOWED_LOG_DIRS,
    ALLOWED_UPLOAD_EXTENSIONS,
    MAX_TAIL_POLL_SECONDS,
    MAX_UPLOAD_BYTES,
    MIN_TAIL_POLL_SECONDS,
)
from backend.core.pipeline import ingest_log_lines

_HEAD_SAMPLE_BYTES = 256


class PathValidationError(ValueError):
    """Raised when a requested log path is outside allowed directories or invalid."""


def resolve_allowed_log_path(raw_path: str, allowed_dirs: Optional[list[Path]] = None) -> Path:
    """Validate and resolve a log path strictly within configured allowed directories."""
    if not raw_path or not isinstance(raw_path, str) or "\x00" in raw_path:
        raise PathValidationError("Invalid log file path.")

    dirs = allowed_dirs if allowed_dirs is not None else ALLOWED_LOG_DIRS
    if not dirs:
        raise PathValidationError("No allowed log directories configured.")

    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = dirs[0] / candidate

    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise PathValidationError("Log file does not exist.") from exc

    if not resolved.is_file():
        raise PathValidationError("Target path is not a regular file.")

    if resolved.suffix.lower() not in ALLOWED_UPLOAD_EXTENSIONS:
        raise PathValidationError("Unsupported log file extension.")

    for allowed_dir in dirs:
        try:
            allowed_resolved = allowed_dir.resolve()
        except OSError:
            continue
        if resolved.is_relative_to(allowed_resolved):
            return resolved

    raise PathValidationError("Access denied: path is outside allowed log directories.")


def replay_log_file(
    path: Path,
    *,
    db_path: Union[str, Path, None] = None,
    force: bool = False,
) -> dict[str, Any]:
    """Deterministically replay an existing log file through the ingestion pipeline."""
    size = path.stat().st_size
    if size == 0:
        return {"empty_file": True}
    if size > MAX_UPLOAD_BYTES:
        return {"too_large": True}

    raw_bytes = path.read_bytes()
    if b"\x00" in raw_bytes:
        return {"binary_file": True}

    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    if not any(ln.strip() for ln in lines):
        return {"empty_file": True}

    return ingest_log_lines(
        lines,
        file_sha256=file_sha256,
        filename=path.name,
        source_type="replay",
        db_path=db_path,
        force=force,
    )


def _read_head_prefix(path: Path, length: int = _HEAD_SAMPLE_BYTES) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(length)


@dataclass
class _TailWorkerState:
    path: Path
    poll_interval: float
    stop_event: threading.Event = field(default_factory=threading.Event)
    thread: Optional[threading.Thread] = None
    running: bool = False
    offset: int = 0
    last_ino: Optional[int] = None
    head_prefix: bytes = b""
    partial_buffer: bytes = b""
    missing_seen: bool = False
    batches_ingested: int = 0
    lines_ingested: int = 0
    rotations_detected: int = 0
    last_error: Optional[str] = None


class TailManager:
    """Manages bounded, non-duplicate background file-tailing workers."""

    def __init__(
        self,
        *,
        db_path: Union[str, Path, None],
        ingest_semaphore: threading.BoundedSemaphore,
    ) -> None:
        self._db_path = db_path
        self._semaphore = ingest_semaphore
        self._lock = threading.Lock()
        self._workers: dict[Path, _TailWorkerState] = {}

    def start(self, path: Path, poll_interval: float = 1.0) -> dict[str, Any]:
        """Start tailing `path` from current EOF (in-memory offsets; offline lines skipped)."""
        if not (MIN_TAIL_POLL_SECONDS <= poll_interval <= MAX_TAIL_POLL_SECONDS):
            raise ValueError(
                f"poll_interval must be between {MIN_TAIL_POLL_SECONDS} and {MAX_TAIL_POLL_SECONDS} seconds."
            )

        with self._lock:
            existing = self._workers.get(path)
            if existing is not None and existing.running:
                raise RuntimeError("Tail worker is already running for this file.")

            stat = path.stat()
            head_prefix = _read_head_prefix(path) if stat.st_size > 0 else b""
            state = _TailWorkerState(
                path=path,
                poll_interval=poll_interval,
                running=True,
                offset=stat.st_size,
                last_ino=stat.st_ino,
                head_prefix=head_prefix,
            )
            thread = threading.Thread(
                target=self._run_worker,
                args=(state,),
                daemon=True,
                name=f"tail-{path.name}",
            )
            state.thread = thread
            self._workers[path] = state
            thread.start()
            return self._serialize(state)

    def _run_worker(self, state: _TailWorkerState) -> None:
        try:
            while not state.stop_event.is_set():
                try:
                    self._poll_once(state)
                except FileNotFoundError:
                    state.missing_seen = True
                except Exception:
                    state.last_error = "Tail worker encountered an ingestion or I/O error."
                    break
                state.stop_event.wait(state.poll_interval)
        finally:
            state.running = False

    def _drain_rotated_sibling(self, state: _TailWorkerState) -> None:
        """Bounded drain of `<filename>.1` if it matches the previously tailed file."""
        sibling = state.path.with_name(state.path.name + ".1")
        try:
            if not sibling.is_file() or sibling.is_symlink():
                return
            s_stat = sibling.stat()
        except OSError:
            return

        if s_stat.st_size <= state.offset:
            return

        matches_identity = state.last_ino is not None and s_stat.st_ino == state.last_ino
        if not matches_identity and state.head_prefix:
            try:
                matches_identity = _read_head_prefix(sibling, len(state.head_prefix)) == state.head_prefix
            except OSError:
                matches_identity = False

        if not matches_identity:
            return

        with open(sibling, "rb") as fh:
            fh.seek(state.offset)
            chunk = fh.read(MAX_UPLOAD_BYTES)

        if not chunk or b"\x00" in chunk:
            return

        buf = state.partial_buffer + chunk
        last_nl = buf.rfind(b"\n")
        if last_nl == -1:
            return

        complete_bytes = buf[: last_nl + 1]
        lines = complete_bytes.decode("utf-8", errors="replace").splitlines()
        if not any(ln.strip() for ln in lines):
            return

        if not self._semaphore.acquire(timeout=0.5):
            return
        try:
            batch_hash = hashlib.sha256(
                f"{sibling}:{state.offset}:{state.offset + len(complete_bytes)}:".encode("utf-8") + complete_bytes
            ).hexdigest()
            res = ingest_log_lines(
                lines,
                file_sha256=batch_hash,
                filename=sibling.name,
                source_type="tail",
                db_path=self._db_path,
            )
            if not res.get("empty_valid"):
                state.batches_ingested += 1
                state.lines_ingested += res["parsed_lines"]
        finally:
            self._semaphore.release()

    def _poll_once(self, state: _TailWorkerState) -> None:
        stat = state.path.stat()
        rotated_ino = state.last_ino is not None and stat.st_ino != state.last_ino
        truncated = stat.st_size < state.offset

        head_changed = False
        if not rotated_ino and not truncated and state.head_prefix and stat.st_size >= len(state.head_prefix):
            current_head = _read_head_prefix(state.path, len(state.head_prefix))
            if current_head != state.head_prefix:
                head_changed = True

        if state.missing_seen or rotated_ino or truncated or head_changed:
            if state.missing_seen or rotated_ino:
                self._drain_rotated_sibling(state)
            state.rotations_detected += 1
            state.offset = 0
            state.partial_buffer = b""
            state.head_prefix = b""
            state.last_ino = stat.st_ino
            state.missing_seen = False

        if stat.st_size <= state.offset:
            return

        with open(state.path, "rb") as fh:
            fh.seek(state.offset)
            chunk = fh.read(MAX_UPLOAD_BYTES)

        if not chunk:
            return

        if b"\x00" in chunk:
            state.last_error = "Binary data encountered in tailed file."
            state.stop_event.set()
            return

        if len(state.head_prefix) < _HEAD_SAMPLE_BYTES:
            state.head_prefix = _read_head_prefix(state.path)

        buf = state.partial_buffer + chunk
        last_nl = buf.rfind(b"\n")
        if last_nl == -1:
            if len(buf) > MAX_UPLOAD_BYTES:
                state.last_error = "Partial line exceeded maximum buffer size."
                state.stop_event.set()
                return
            state.partial_buffer = buf
            state.offset += len(chunk)
            return

        complete_bytes = buf[: last_nl + 1]
        remaining_partial = buf[last_nl + 1 :]
        lines = complete_bytes.decode("utf-8", errors="replace").splitlines()
        non_empty = [ln for ln in lines if ln.strip()]

        if not non_empty:
            state.offset += len(chunk)
            state.partial_buffer = remaining_partial
            return

        if not self._semaphore.acquire(timeout=0.5):
            return

        try:
            batch_hash = hashlib.sha256(
                f"{state.path}:{state.offset}:{state.offset + len(chunk)}:".encode("utf-8") + complete_bytes
            ).hexdigest()
            res = ingest_log_lines(
                lines,
                file_sha256=batch_hash,
                filename=state.path.name,
                source_type="tail",
                db_path=self._db_path,
            )
            state.offset += len(chunk)
            state.partial_buffer = remaining_partial
            if not res.get("empty_valid"):
                state.batches_ingested += 1
                state.lines_ingested += res["parsed_lines"]
        finally:
            self._semaphore.release()

    def stop(self, path: Optional[Path] = None) -> list[dict[str, Any]]:
        with self._lock:
            targets = [self._workers[path]] if path and path in self._workers else list(self._workers.values()) if path is None else []

        for state in targets:
            state.stop_event.set()
            if state.thread is not None and state.thread.is_alive():
                state.thread.join(timeout=2.0)
            state.running = False

        return [self._serialize(s) for s in targets]

    def status(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._serialize(s) for s in self._workers.values()]

    @staticmethod
    def _serialize(state: _TailWorkerState) -> dict[str, Any]:
        return {
            "path": str(state.path),
            "running": state.running,
            "poll_interval": state.poll_interval,
            "offset": state.offset,
            "offset_persistence": "in_memory_only",
            "restart_policy": "starts_at_eof_skips_offline_entries",
            "batches_ingested": state.batches_ingested,
            "lines_ingested": state.lines_ingested,
            "rotations_detected": state.rotations_detected,
            "last_error": state.last_error,
        }
