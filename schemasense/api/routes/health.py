"""Startup, Liveness, and Readiness Health Probes for SchemaSense.

Strictly separates startup validation (/health/startup), process liveness
(/health/live), and bounded infrastructure readiness (/health/ready).
Absence of optional native acceleration core never fails readiness; missing
or unreachable required infrastructure in Advanced Mode returns HTTP 503.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, status
from fastapi.responses import JSONResponse

from schemasense.api.schemas import (
    ComponentHealth,
    LivenessResponse,
    ReadinessResponse,
)
from schemasense.config import get_platform_config

logger = logging.getLogger("schemasense.api.health")

router = APIRouter(tags=["Health & Diagnostics"])


def _evaluate_native_core(*, require_native: bool = False) -> ComponentHealth:
    try:
        from schemasense import is_native_core_available

        if is_native_core_available():
            return ComponentHealth(
                name="native_core",
                status="available",
                details="PyO3 Rust acceleration core active.",
            )
        if require_native:
            return ComponentHealth(
                name="native_core",
                status="unavailable",
                details="Native Rust SQLGuard core unavailable in strict double-lock mode (fail-closed).",
            )
        return ComponentHealth(
            name="native_core",
            status="fallback",
            details="Pure-Python fallback operational (native module absent or disabled).",
        )
    except (ImportError, AttributeError, RuntimeError) as exc:
        if require_native:
            return ComponentHealth(
                name="native_core",
                status="unavailable",
                details=f"Native Rust core failed in strict mode: {exc}",
            )
        return ComponentHealth(
            name="native_core",
            status="fallback",
            details=f"Fallback operational after error: {exc}",
        )


def _check_redis_endpoint(name: str, url: str) -> tuple[ComponentHealth, bool]:
    redis_client = None
    try:
        import redis as redis_lib

        redis_client = redis_lib.from_url(
            url,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        if redis_client.ping():
            return (
                ComponentHealth(
                    name=name,
                    status="available",
                    details="Broker endpoint responsive.",
                ),
                True,
            )
        return (
            ComponentHealth(
                name=name,
                status="unavailable",
                details="Broker PING returned falsy response.",
            ),
            False,
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Redis/broker readiness check '%s' failed: %s", name, exc)
        return (
            ComponentHealth(
                name=name,
                status="unavailable",
                details="Broker endpoint unreachable.",
            ),
            False,
        )
    finally:
        if redis_client is not None and hasattr(redis_client, "close"):
            try:
                redis_client.close()
            except Exception:  # noqa: BLE001
                pass


def _check_celery_broker_endpoint(name: str, url: str) -> tuple[ComponentHealth, bool]:
    if url.startswith(("redis://", "rediss://", "unix://")):
        return _check_redis_endpoint(name, url)

    conn = None
    try:
        import kombu

        conn = kombu.Connection(url, connect_timeout=2)
        conn.ensure_connection(max_retries=1)
        return (
            ComponentHealth(
                name=name,
                status="available",
                details="Celery broker endpoint responsive.",
            ),
            True,
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Celery broker readiness check '%s' failed: %s", name, exc)
        return (
            ComponentHealth(
                name=name,
                status="unavailable",
                details="Celery broker endpoint unreachable.",
            ),
            False,
        )
    finally:
        if conn is not None and hasattr(conn, "release"):
            try:
                conn.release()
            except Exception:  # noqa: BLE001
                pass


@router.get(
    "/health/live",
    response_model=LivenessResponse,
    status_code=status.HTTP_200_OK,
    summary="Process Liveness Probe",
)
async def liveness_probe() -> LivenessResponse:
    """Lightweight, non-blocking liveness check.

    Never checks downstream databases, networks, or caches.
    """
    return LivenessResponse(status="alive")


@router.get(
    "/health/startup",
    response_model=ReadinessResponse,
    summary="Application Startup Configuration Probe",
)
async def startup_probe() -> JSONResponse:
    """Verifies that required configuration invariants for the active mode are satisfied."""
    cfg = get_platform_config()
    components: dict[str, ComponentHealth] = {
        "native_core": _evaluate_native_core(),
    }

    if cfg.is_simple_mode:
        components["configuration"] = ComponentHealth(
            name="configuration",
            status="available",
            details="Simple Mode configuration valid.",
        )
        payload = ReadinessResponse(
            status="ready", mode=cfg.mode, components=components
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK, content=payload.model_dump()
        )

    errors = cfg.validate_advanced_settings()
    if errors:
        components["configuration"] = ComponentHealth(
            name="configuration",
            status="unavailable",
            details=f"Invalid Advanced Mode configuration ({len(errors)} issue(s)).",
        )
        payload = ReadinessResponse(
            status="not_ready", mode=cfg.mode, components=components
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )

    components["configuration"] = ComponentHealth(
        name="configuration",
        status="available",
        details="Advanced Mode startup configuration valid.",
    )
    payload = ReadinessResponse(status="ready", mode=cfg.mode, components=components)
    return JSONResponse(status_code=status.HTTP_200_OK, content=payload.model_dump())


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    summary="System Readiness Probe",
)
def readiness_probe() -> JSONResponse:
    """Bounded readiness probe evaluating platform subsystem availability and schema revision.

    Declared synchronous (`def`) so FastAPI executes blocking DB and broker probes
    in its worker thread pool without blocking the asyncio event loop (/health/live).
    In Advanced Mode, returns HTTP 503 ('not_ready') if configuration is invalid,
    PostgreSQL is unreachable or unmigrated, or Redis/Celery brokers fail a live ping.
    """
    cfg = get_platform_config()
    from schemasense.sql_guard import SQLGuard

    strict_native = SQLGuard.is_strict_double_lock_active()
    native_health = _evaluate_native_core(require_native=strict_native)
    components: dict[str, ComponentHealth] = {
        "native_core": native_health,
    }
    is_ready = native_health.status != "unavailable"

    if cfg.is_simple_mode and is_ready:
        components["mode_engine"] = ComponentHealth(
            name="mode_engine",
            status="available",
            details="Simple Mode active (zero external daemons).",
        )
        payload = ReadinessResponse(
            status="ready", mode=cfg.mode, components=components
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK, content=payload.model_dump()
        )
    if cfg.is_simple_mode and not is_ready:
        payload = ReadinessResponse(
            status="not_ready", mode=cfg.mode, components=components
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )

    # Advanced Mode: validate required settings first
    config_errors = cfg.validate_advanced_settings()
    if config_errors:
        components["configuration"] = ComponentHealth(
            name="configuration",
            status="unavailable",
            details="; ".join(config_errors),
        )
        is_ready = False
    else:
        components["configuration"] = ComponentHealth(
            name="configuration",
            status="available",
            details="Enterprise settings validated.",
        )

    # 1. Bounded Platform DB Connectivity + Alembic Head Alignment Check
    if cfg.platform_db_url:
        engine = None
        try:
            from sqlalchemy import create_engine, text
            from sqlalchemy.exc import SQLAlchemyError

            is_sqlite = cfg.platform_db_url.startswith("sqlite")
            connect_args: dict[str, object] = (
                {"timeout": 2}
                if is_sqlite
                else {"connect_timeout": 2, "options": "-c statement_timeout=2000"}
            )
            engine = create_engine(
                cfg.platform_db_url,
                pool_pre_ping=True,
                connect_args=connect_args,
            )
            with engine.connect() as conn:
                if conn.dialect.name == "postgresql":
                    conn.execute(text("SET SESSION statement_timeout = 2000"))
                conn.execute(text("SELECT 1"))

                # Verify Alembic revision alignment when alembic is available
                revision_detail = "Database responsive."
                try:
                    from alembic.runtime.migration import MigrationContext
                    from alembic.script import ScriptDirectory

                    from schemasense.db.migrate import get_alembic_config

                    alembic_cfg = get_alembic_config(db_url=cfg.platform_db_url)
                    script = ScriptDirectory.from_config(alembic_cfg)
                    heads = set(script.get_heads())
                    current_heads = set(
                        MigrationContext.configure(conn).get_current_heads()
                    )
                    if heads and current_heads != heads:
                        components["platform_db"] = ComponentHealth(
                            name="platform_db",
                            status="unavailable",
                            details=(
                                f"Database migration mismatch: current={sorted(current_heads)} "
                                f"expected={sorted(heads)}."
                            ),
                        )
                        is_ready = False
                    else:
                        components["platform_db"] = ComponentHealth(
                            name="platform_db",
                            status="available",
                            details=f"{revision_detail} Migration revision at head.",
                        )
                except ImportError:
                    components["platform_db"] = ComponentHealth(
                        name="platform_db",
                        status="available",
                        details=revision_detail,
                    )
        except (SQLAlchemyError, OSError, RuntimeError, ValueError) as exc:
            logger.error("Platform DB readiness check failed: %s", exc)
            components["platform_db"] = ComponentHealth(
                name="platform_db",
                status="unavailable",
                details="Database connectivity or migration verification failed.",
            )
            is_ready = False
        finally:
            if engine is not None:
                engine.dispose()
    else:
        components["platform_db"] = ComponentHealth(
            name="platform_db",
            status="unavailable",
            details="SCHEMASENSE_PLATFORM_DB_URL not configured.",
        )
        is_ready = False

    # 2. Bounded Live Redis & Celery Broker Pings
    if cfg.redis_url:
        health, ok = _check_redis_endpoint("redis_broker", cfg.redis_url)
        components["redis_broker"] = health
        if not ok:
            is_ready = False

    if cfg.celery_broker_url and cfg.celery_broker_url != cfg.redis_url:
        broker_health, broker_ok = _check_celery_broker_endpoint(
            "celery_broker", cfg.celery_broker_url
        )
        components["celery_broker"] = broker_health
        if not broker_ok:
            is_ready = False
    elif not cfg.redis_url and not cfg.celery_broker_url:
        components["redis_broker"] = ComponentHealth(
            name="redis_broker",
            status="unavailable",
            details="REDIS_URL / CELERY_BROKER_URL not configured.",
        )
        is_ready = False

    payload = ReadinessResponse(
        status="ready" if is_ready else "not_ready",
        mode=cfg.mode,
        components=components,
    )
    http_code = status.HTTP_200_OK if is_ready else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=http_code, content=payload.model_dump())
