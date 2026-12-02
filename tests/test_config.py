"""Focused tests for environment loading and configuration defaults."""

import importlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import backend.config as config


def test_load_env_reads_dotenv_file_and_respects_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "ADMIN_TOKEN=from-dotenv\n"
        "ALLOWED_ORIGINS=http://localhost:5173, http://127.0.0.1:5173\n"
        "IDS_DB_PATH=custom/test.db\n",
        encoding="utf-8",
    )

    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("IDS_DB_PATH", raising=False)

    assert config.load_env(env_file, override=True) is True
    importlib.reload(config)

    assert config.ADMIN_TOKEN == "from-dotenv"
    assert config.ALLOWED_ORIGINS == ["http://localhost:5173", "http://127.0.0.1:5173"]
    assert config.DEFAULT_DB_PATH == config.PROJECT_ROOT / "custom/test.db"

    # Process environment takes precedence when override=False
    monkeypatch.setenv("ADMIN_TOKEN", "from-process")
    assert config.load_env(env_file, override=False) is True
    importlib.reload(config)
    assert config.ADMIN_TOKEN == "from-process"


def test_empty_db_path_falls_back_to_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("IDS_DB_PATH", "   ")
    importlib.reload(config)
    assert config.DEFAULT_DB_PATH == config.BASE_DIR / "ids_ledger.db"

    # Restore module defaults after test
    monkeypatch.delenv("IDS_DB_PATH", raising=False)
    importlib.reload(config)
