from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry import database, settings as settings_module  # noqa: E402


@pytest.fixture()
def workdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolated settings + fresh SQLite database per test."""
    monkeypatch.setenv("NETSENTRY_DB", str(tmp_path / "netsentry.db"))
    settings_module.reset_settings_cache()
    database.reset_db_module_state()

    cfg = settings_module.load_settings()
    cfg.paths.data_dir = tmp_path
    cfg.paths.database = tmp_path / "netsentry.db"
    cfg.paths.log_file = tmp_path / "netsentry.log"
    cfg.paths.models_dir = tmp_path / "models"
    cfg.paths.evidence_dir = tmp_path / "evidence"
    cfg.paths.baseline_dir = tmp_path / "baseline"
    cfg.paths.ensure()
    database.init_db(cfg.paths.database)

    yield cfg

    database.reset_db_module_state()
    settings_module.reset_settings_cache()
