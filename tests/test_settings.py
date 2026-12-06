"""Settings tests: `.env` loading (regression - python-dotenv was never called)."""

from __future__ import annotations

import os

from netsentry import settings as settings_module


def test_dotenv_is_loaded_and_shell_env_wins(tmp_path, monkeypatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "NETSENTRY_MODE=soft-prevention\nNETSENTRY_API_PORT=8123\n", encoding="utf-8"
    )
    monkeypatch.delenv("NETSENTRY_MODE", raising=False)
    monkeypatch.setenv("NETSENTRY_API_PORT", "9999")

    settings_module._load_dotenv(env_file)

    assert os.environ["NETSENTRY_MODE"] == "soft-prevention", ".env must be read"
    assert os.environ["NETSENTRY_API_PORT"] == "9999", "the real env must not be overridden by .env"


def test_missing_dotenv_file_is_ignored(tmp_path) -> None:
    settings_module._load_dotenv(tmp_path / "nope.env")  # must not raise
