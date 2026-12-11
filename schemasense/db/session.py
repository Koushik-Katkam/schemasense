"""Database Connection Pooling and Session Management for SchemaSense 2.0."""

from __future__ import annotations

import logging
import os
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any, Literal

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from schemasense.config import get_platform_config
from schemasense.db.base import Base

logger = logging.getLogger("schemasense.db")

_ENGINE: Engine | None = None
_ENGINE_URL: str | None = None
_SESSION_FACTORY: sessionmaker[Session] | None = None
_POOL_ENGINES: dict[str, Engine] = {}
_POOL_ENGINE_URLS: dict[str, str] = {}
_POOL_FACTORIES: dict[str, sessionmaker[Session]] = {}

PoolRole = Literal["default", "api", "worker", "migration"]


def reset_db_engine() -> None:
    """Disposes cached platform engine and session factory (for test isolation)."""
    global _ENGINE, _ENGINE_URL, _SESSION_FACTORY
    if _ENGINE is not None:
        try:
            _ENGINE.dispose()
        except Exception:  # noqa: BLE001
            pass
    _ENGINE = None
    _ENGINE_URL = None
    _SESSION_FACTORY = None
    for eng in _POOL_ENGINES.values():
        try:
            eng.dispose()
        except Exception:  # noqa: BLE001
            pass
    _POOL_ENGINES.clear()
    _POOL_ENGINE_URLS.clear()
    _POOL_FACTORIES.clear()


def _pool_kwargs_for_url(url: str, pool_role: PoolRole = "default") -> dict[str, Any]:
    engine_kwargs: dict[str, Any] = {"pool_pre_ping": True}
    if "sqlite" in url:
        engine_kwargs["connect_args"] = {"check_same_thread": False}
        return engine_kwargs

    if pool_role == "api":
        pool_size = max(1, int(os.getenv("SCHEMASENSE_API_DB_POOL_SIZE", "10")))
        max_overflow = max(0, int(os.getenv("SCHEMASENSE_API_DB_MAX_OVERFLOW", "5")))
    elif pool_role == "worker":
        pool_size = max(1, int(os.getenv("SCHEMASENSE_WORKER_DB_POOL_SIZE", "6")))
        max_overflow = max(0, int(os.getenv("SCHEMASENSE_WORKER_DB_MAX_OVERFLOW", "3")))
    else:
        pool_size = max(1, int(os.getenv("SCHEMASENSE_DB_POOL_SIZE", "5")))
        max_overflow = max(0, int(os.getenv("SCHEMASENSE_DB_MAX_OVERFLOW", "2")))

    engine_kwargs.update(
        {
            "pool_size": pool_size,
            "max_overflow": max_overflow,
            "pool_recycle": 1800,
        }
    )
    return engine_kwargs


def get_engine(
    db_url: str | None = None,
    *,
    pool_role: PoolRole = "default",
) -> Engine:
    """Returns the platform database engine, initializing role-bounded connection pooling."""
    global _ENGINE, _ENGINE_URL, _SESSION_FACTORY
    url = db_url or get_platform_config().platform_db_url
    if not url:
        raise RuntimeError(
            "SchemaSense platform database is not configured. "
            "Set SCHEMASENSE_PLATFORM_DB_URL or configure Advanced Mode."
        )

    if pool_role != "default" and db_url is None:
        existing = _POOL_ENGINES.get(pool_role)
        if existing is not None and _POOL_ENGINE_URLS.get(pool_role) == url:
            return existing
        if existing is not None:
            try:
                existing.dispose()
            except Exception:  # noqa: BLE001
                pass
        eng = create_engine(url, **_pool_kwargs_for_url(url, pool_role=pool_role))
        _POOL_ENGINES[pool_role] = eng
        _POOL_ENGINE_URLS[pool_role] = url
        _POOL_FACTORIES.pop(pool_role, None)
        return eng

    if _ENGINE is not None and db_url is None and _ENGINE_URL == url:
        return _ENGINE

    if _ENGINE is not None and db_url is None and _ENGINE_URL != url:
        reset_db_engine()

    engine = create_engine(url, **_pool_kwargs_for_url(url, pool_role=pool_role))
    if db_url is None and pool_role == "default":
        _ENGINE = engine
        _ENGINE_URL = url
        _SESSION_FACTORY = None
    return engine


def get_session_factory(
    db_url: str | None = None,
    *,
    pool_role: PoolRole = "default",
) -> sessionmaker[Session]:
    """Returns the thread-safe sessionmaker bound to the platform engine."""
    global _SESSION_FACTORY
    if pool_role != "default" and db_url is None:
        engine = get_engine(pool_role=pool_role)
        cached_factory = _POOL_FACTORIES.get(pool_role)
        if cached_factory is not None:
            return cached_factory
        factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
        _POOL_FACTORIES[pool_role] = factory
        return factory

    engine = get_engine(db_url, pool_role=pool_role)
    if _SESSION_FACTORY is not None and db_url is None:
        return _SESSION_FACTORY

    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    if db_url is None and pool_role == "default":
        _SESSION_FACTORY = factory
    return factory


def apply_tenant_rls_context(session: Session, tenant_id: str) -> None:
    """Binds transaction-local PostgreSQL RLS context via ``set_config(..., is_local=true)``.

    Never uses session-level ``SET``, preventing cross-tenant connection-pool contamination.
    """
    clean_tenant = (tenant_id or "").strip()
    if not clean_tenant:
        raise ValueError("tenant_id must be a non-empty string for RLS context.")

    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        session.execute(
            text("SELECT set_config('app.tenant_id', :tid, true)"),
            {"tid": clean_tenant},
        )


def clear_tenant_rls_context(session: Session) -> None:
    """Explicitly clears transaction-local PostgreSQL RLS tenant context."""
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        session.execute(text("SELECT set_config('app.tenant_id', '', true)"))


@contextmanager
def tenant_session(
    tenant_id: str,
    db_url: str | None = None,
    *,
    pool_role: PoolRole = "default",
) -> Generator[Session, None, None]:
    """Transaction-scoped session wrapper enforcing pool-safe ``app.tenant_id`` RLS."""
    factory = get_session_factory(db_url=db_url, pool_role=pool_role)
    session = factory()
    try:
        apply_tenant_rls_context(session, tenant_id)
        yield session
        clear_tenant_rls_context(session)
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def verify_rls_role_safety(engine: Engine) -> tuple[bool, str]:
    """Verifies on PostgreSQL that the runtime DB role cannot bypass RLS (no BYPASSRLS/superuser)."""
    if engine.dialect.name != "postgresql":
        return True, f"RLS role check skipped for dialect '{engine.dialect.name}'."
    with engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT current_user, rolsuper, rolbypassrls "
                "FROM pg_roles WHERE rolname = CURRENT_USER"
            )
        ).fetchone()
    if not row:
        return False, "Unable to verify PostgreSQL runtime role RLS attributes."
    username, is_super, bypass_rls = row[0], bool(row[1]), bool(row[2])
    if is_super or bypass_rls:
        return (
            False,
            f"Runtime DB role '{username}' has superuser={is_super}, bypassrls={bypass_rls}; "
            "use a dedicated non-BYPASSRLS runtime role separate from the migration role.",
        )
    return True, f"Runtime DB role '{username}' enforces PostgreSQL RLS."


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding an isolated transaction session."""
    factory = get_session_factory()
    session: Session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def create_all_tables(engine: Engine | None = None) -> None:
    """Directly creates all declared platform schema tables (primarily for tests)."""
    target_engine = engine or get_engine()
    Base.metadata.create_all(bind=target_engine)


def drop_all_tables(engine: Engine | None = None) -> None:
    """Drops all declared platform schema tables (primarily for test teardown)."""
    target_engine = engine or get_engine()
    Base.metadata.drop_all(bind=target_engine)
