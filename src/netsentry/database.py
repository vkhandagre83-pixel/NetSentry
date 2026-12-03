"""Database engine / session management (thread-safe SQLite with WAL)."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from .models import Base

_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_lock = threading.Lock()
_db_path: Path | None = None


def configure(db_path: Path | str) -> Engine:
    """Engine banao (idempotent). SQLite ko WAL + busy timeout do."""
    global _engine, _session_factory, _db_path
    with _lock:
        resolved = Path(db_path)
        if _engine is not None and _db_path == resolved:
            return _engine

        resolved.parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite+pysqlite:///{resolved.as_posix()}"
        from sqlalchemy import create_engine

        _engine = create_engine(
            url,
            future=True,
            connect_args={"check_same_thread": False, "timeout": 30},
            pool_pre_ping=True,
        )

        @event.listens_for(_engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):  # noqa: ANN001
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        _session_factory = sessionmaker(bind=_engine, expire_on_commit=False, future=True)
        _db_path = resolved
        return _engine


def get_engine() -> Engine:
    if _engine is None:
        from .settings import load_settings

        configure(load_settings().paths.database)
    assert _engine is not None
    return _engine


def init_db(db_path: Path | str | None = None) -> None:
    """Schema create karo (safe to call repeatedly)."""
    if db_path is not None:
        configure(db_path)
    engine = get_engine()
    Base.metadata.create_all(engine)


def get_session() -> Session:
    if _session_factory is None:
        get_engine()
    assert _session_factory is not None
    return _session_factory()


@contextmanager
def session_scope() -> Iterator[Session]:
    session = get_session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def db_stats() -> dict[str, int]:
    """Quick row counts (dashboard ke liye)."""
    counts = {
        "flows": 0,
        "alerts": 0,
        "host_samples": 0,
        "health_snapshots": 0,
        "actions": 0,
    }
    try:
        with session_scope() as session:
            for table in counts:
                counts[table] = int(session.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar() or 0)
    except Exception:
        pass
    return counts


def reset_db_module_state() -> None:
    """Tests ke liye: engine state clear karo."""
    global _engine, _session_factory, _db_path
    with _lock:
        if _engine is not None:
            try:
                _engine.dispose()
            except Exception:
                pass
        _engine = None
        _session_factory = None
        _db_path = None
