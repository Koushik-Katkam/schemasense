"""Tenant-Scoped Database Connector Enrollment, Secret Resolution & Worker Pools.

Replaces in-memory _CONNECTION_REGISTRY / _ENGINE_REGISTRY for Advanced Mode
with PostgreSQL-backed ConnectionReference records, authenticated encryption /
vault pointers, read-only role enforcement, and dial-time egress checks.
"""

from __future__ import annotations

import logging
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Engine, create_engine, event, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import Session

from schemasense.config import get_platform_config, sanitize_uri_for_display
from schemasense.connection import (
    ConnectionConfigError,
    PrivilegedAccountError,
    build_safe_url,
    dispose_engine,
    inspect_account_privileges,
    validate_connection_egress,
)
from schemasense.db.models import AuditEventRecord, ConnectionReference
from schemasense.db.session import get_session_factory
from schemasense.secrets import (
    SecretResolutionError,
    decrypt_connection_uri,
    encrypt_connection_uri,
    reencrypt_connection_uri,
    resolve_vault_pointer,
)

logger = logging.getLogger("schemasense.connectors")

_DIALECT_LABELS = {
    "postgresql": "PostgreSQL",
    "postgres": "PostgreSQL",
    "postgresql+psycopg2": "PostgreSQL",
    "mysql": "MySQL",
    "mysql+pymysql": "MySQL",
    "sqlite": "SQLite",
}

_CANONICAL_DIALECT = {
    "postgresql": "postgresql",
    "postgres": "postgresql",
    "postgresql+psycopg2": "postgresql",
    "mysql": "mysql",
    "mysql+pymysql": "mysql",
    "sqlite": "sqlite",
}

_WORKER_ENGINE_CACHE: dict[str, tuple[int, Engine]] = {}
_CACHE_LOCK = threading.RLock()


def clear_worker_engine_cache(connection_id: str | None = None) -> None:
    """Disposes and clears cached worker SQLAlchemy engines."""
    with _CACHE_LOCK:
        if connection_id is not None:
            item = _WORKER_ENGINE_CACHE.pop(connection_id, None)
            if item is not None:
                dispose_engine(item[1])
            return
        for _, eng in _WORKER_ENGINE_CACHE.values():
            dispose_engine(eng)
        _WORKER_ENGINE_CACHE.clear()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_dialect(dialect: str) -> tuple[str, str]:
    key = dialect.strip().lower()
    if key not in _CANONICAL_DIALECT:
        raise ConnectionConfigError(
            f"Unsupported database dialect '{dialect}'. Supported: postgresql, mysql, sqlite."
        )
    return _CANONICAL_DIALECT[key], _DIALECT_LABELS[key]


def _extract_uri_metadata(
    uri: str,
) -> tuple[str, str | None, int | None, str | None, str]:
    parsed = make_url(uri)
    canonical_dialect, _ = _normalize_dialect(parsed.drivername)
    ssl_mode = str(
        parsed.query.get("sslmode")
        or ("disable" if canonical_dialect == "sqlite" else "prefer")
    )
    return (
        canonical_dialect,
        parsed.host,
        parsed.port,
        parsed.database,
        ssl_mode,
    )


def _record_audit_event(
    session: Session,
    tenant_id: str,
    user_id: str,
    action: str,
    details: dict[str, Any],
) -> None:
    session.add(
        AuditEventRecord(
            run_id=None,
            tenant_id=tenant_id,
            user_id=user_id,
            action=action,
            actor="user",
            event_type="SECURITY",
            sanitized_details=details,
        )
    )


def _attach_dial_time_egress_guard(
    engine: Engine,
    *,
    canonical_dialect: str,
    target_host: str,
    target_port: int,
    ssl_mode: str,
) -> None:
    """Re-validates DNS & pins verified IP inside SQLAlchemy ``do_connect`` on every socket dial.

    Eliminates TOCTOU DNS rebinding even for long-lived pooled engines.
    """
    if canonical_dialect not in ("postgresql", "mysql"):
        return

    @event.listens_for(engine, "do_connect")
    def _verify_peer_before_dial(dialect, conn_rec, cargs, cparams):  # noqa: ARG001
        cfg = get_platform_config()
        _, verified_ips = validate_connection_egress(
            canonical_dialect,
            host=target_host,
            port=target_port,
            ssl_mode=ssl_mode,
            allowed_dialects=cfg.allowed_db_dialects,
            allowed_hosts=cfg.allowed_db_hosts,
            require_tls_remote=cfg.require_tls_for_remote_db,
            resolve_dns=True,
        )
        if verified_ips:
            if canonical_dialect == "postgresql":
                cparams["hostaddr"] = verified_ips[0]
            elif canonical_dialect == "mysql":
                cparams["host"] = verified_ips[0]


def _build_runtime_engine(
    uri: str,
    *,
    ssl_mode: str = "prefer",
    tls_ca_cert_ref: str | None = None,
    connect_timeout: int = 10,
    enforce_read_only: bool = True,
) -> tuple[Engine, str]:
    """Constructs a bounded SQLAlchemy Engine after dial-time egress & TLS verification."""
    cfg = get_platform_config()
    parsed = make_url(uri)
    canonical_dialect, dialect_label = _normalize_dialect(parsed.drivername)
    eff_host = parsed.host or ""
    eff_port = parsed.port or (5432 if canonical_dialect == "postgresql" else 3306)

    clean_host, verified_ips = validate_connection_egress(
        canonical_dialect,
        host=eff_host,
        port=eff_port,
        ssl_mode=ssl_mode,
        allowed_dialects=cfg.allowed_db_dialects,
        allowed_hosts=cfg.allowed_db_hosts,
        require_tls_remote=cfg.require_tls_for_remote_db,
        resolve_dns=True,
    )

    connect_args: dict[str, Any] = {}
    pool_kwargs: dict[str, Any] = {"pool_pre_ping": True, "pool_recycle": 1800}

    if canonical_dialect in ("postgresql", "mysql"):
        connect_args["connect_timeout"] = connect_timeout
        pool_kwargs.update({"pool_size": 5, "max_overflow": 2, "pool_timeout": 10})

    if canonical_dialect == "postgresql":
        if verified_ips:
            connect_args["hostaddr"] = verified_ips[0]
        if tls_ca_cert_ref:
            connect_args["sslrootcert"] = tls_ca_cert_ref
        if ssl_mode and ssl_mode.lower() not in ("disable", "none", "off"):
            query = dict(parsed.query)
            query["sslmode"] = ssl_mode.lower()
            parsed = URL.create(
                drivername=parsed.drivername,
                username=parsed.username,
                password=parsed.password,
                host=parsed.host,
                port=parsed.port,
                database=parsed.database,
                query=query,
            )
    elif canonical_dialect == "mysql":
        connect_args.update(
            {
                "read_timeout": connect_timeout * 3,
                "write_timeout": connect_timeout * 3,
            }
        )
        if ssl_mode and ssl_mode.lower() not in ("disable", "none", "off"):
            ssl_opts: dict[str, Any] = {}
            upper = ssl_mode.upper()
            if upper in ("REQUIRE", "REQUIRED"):
                ssl_opts["ssl_mode"] = "REQUIRED"
            elif upper in ("VERIFY-CA", "VERIFY_CA"):
                ssl_opts["ssl_mode"] = "VERIFY_CA"
            elif upper in ("VERIFY-FULL", "VERIFY_IDENTITY"):
                ssl_opts["ssl_mode"] = "VERIFY_IDENTITY"
            if tls_ca_cert_ref:
                ssl_opts["ca"] = tls_ca_cert_ref
            if ssl_opts:
                connect_args["ssl"] = ssl_opts

    engine = create_engine(parsed, connect_args=connect_args, **pool_kwargs)
    _attach_dial_time_egress_guard(
        engine,
        canonical_dialect=canonical_dialect,
        target_host=clean_host or eff_host,
        target_port=eff_port,
        ssl_mode=ssl_mode,
    )
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))

        if enforce_read_only:
            report = inspect_account_privileges(engine, db_type=dialect_label)
            if report.is_privileged:
                raise PrivilegedAccountError(f"Connection rejected: {report.summary}")
            return engine, report.current_user
        return engine, "unverified"
    except Exception:
        dispose_engine(engine)
        raise


def enroll_connection(
    session: Session,
    *,
    tenant_id: str,
    actor_user_id: str,
    name: str,
    dialect: str,
    connection_id: str | None = None,
    host: str = "",
    port: int | None = None,
    database_name: str = "",
    username: str = "",
    password: str = "",
    ssl_mode: str = "prefer",
    tls_ca_cert_ref: str | None = None,
    vault_pointer: str | None = None,
    allowed_tables: list[str] | None = None,
    verify_live: bool = True,
) -> ConnectionReference:
    """Enrolls a tenant-scoped database connection with encrypted secrets or vault ref."""
    cfg = get_platform_config()
    canonical_dialect, dialect_label = _normalize_dialect(dialect)
    conn_id = (connection_id or f"conn_{uuid.uuid4().hex[:12]}").strip()
    if "://" in conn_id or "@" in conn_id or not conn_id:
        raise ValueError("Invalid connection_id.")

    if vault_pointer:
        resolved_uri = resolve_vault_pointer(vault_pointer)
        _, parsed_host, parsed_port, parsed_db, parsed_ssl = _extract_uri_metadata(
            resolved_uri
        )
        eff_host = host or parsed_host or ""
        eff_port = (
            port or parsed_port or (5432 if canonical_dialect == "postgresql" else 3306)
        )
        eff_db = database_name or parsed_db or ""
        eff_ssl = ssl_mode if ssl_mode != "prefer" else parsed_ssl
        # Zero plaintext credentials persisted when using a vault pointer
        stored_encrypted_uri = f"vault-ref:{sanitize_uri_for_display(resolved_uri)}"
    else:
        eff_host = host.strip()
        eff_port = port or (
            5432
            if canonical_dialect == "postgresql"
            else 3306
            if canonical_dialect == "mysql"
            else 0
        )
        eff_db = database_name.strip()
        eff_ssl = ssl_mode
        safe_url = build_safe_url(
            dialect_label,
            host=eff_host,
            port=eff_port,
            db_name=eff_db,
            user=username,
            password=password,
            ssl_mode=eff_ssl,
        )
        resolved_uri = safe_url.render_as_string(hide_password=False)
        stored_encrypted_uri = encrypt_connection_uri(resolved_uri)

    # Enforce dialect, host allowlist, TLS, and SSRF protection at enrollment
    validate_connection_egress(
        canonical_dialect,
        host=eff_host,
        port=eff_port or 0,
        ssl_mode=eff_ssl,
        allowed_dialects=cfg.allowed_db_dialects,
        allowed_hosts=cfg.allowed_db_hosts,
        require_tls_remote=cfg.require_tls_for_remote_db,
        resolve_dns=verify_live,
    )

    verified_user: str | None = None
    verified_at: str | None = None
    read_only_verified = False

    if verify_live:
        engine, verified_user = _build_runtime_engine(
            resolved_uri,
            ssl_mode=eff_ssl,
            tls_ca_cert_ref=tls_ca_cert_ref,
            enforce_read_only=True,
        )
        dispose_engine(engine)
        read_only_verified = True
        verified_at = _utc_now_iso()

    record = ConnectionReference(
        id=conn_id,
        tenant_id=tenant_id,
        name=name.strip(),
        dialect=canonical_dialect,
        encrypted_uri=stored_encrypted_uri,
        vault_pointer=vault_pointer.strip() if vault_pointer else None,
        host=eff_host or None,
        port=eff_port if eff_port else None,
        database_name=eff_db or None,
        ssl_mode=eff_ssl,
        tls_ca_cert_ref=tls_ca_cert_ref.strip() if tls_ca_cert_ref else None,
        allowed_tables=list(allowed_tables or []),
        is_read_only_verified=read_only_verified,
        verified_db_user=verified_user,
        last_verified_at=verified_at,
        key_version=1,
        is_active=True,
    )
    session.add(record)
    _record_audit_event(
        session,
        tenant_id=tenant_id,
        user_id=actor_user_id,
        action="connection.enrolled",
        details={
            "connection_id": conn_id,
            "dialect": canonical_dialect,
            "host": eff_host,
            "ssl_mode": eff_ssl,
            "vault_backed": bool(vault_pointer),
            "read_only_verified": read_only_verified,
        },
    )
    session.flush()
    return record


def get_tenant_connection(
    session: Session,
    connection_id: str,
    requesting_tenant_id: str,
) -> ConnectionReference:
    """Retrieves an active ConnectionReference with strict tenant check."""
    record = session.get(ConnectionReference, connection_id.strip())
    if record is None:
        raise KeyError(f"Connection reference '{connection_id}' not found.")
    if record.tenant_id != requesting_tenant_id:
        raise PermissionError(
            f"Tenant '{requesting_tenant_id}' is not authorized to access connection '{connection_id}'."
        )
    if not record.is_active:
        raise PermissionError(
            f"Connection '{connection_id}' has been deactivated or revoked."
        )
    return record


def list_tenant_connections(
    session: Session, tenant_id: str
) -> list[ConnectionReference]:
    """Lists active connection references belonging to ``tenant_id``."""
    stmt = (
        select(ConnectionReference)
        .where(
            ConnectionReference.tenant_id == tenant_id,
            ConnectionReference.is_active.is_(True),
        )
        .order_by(ConnectionReference.name.asc())
    )
    return list(session.scalars(stmt).all())


def _decrypt_or_resolve_record_uri(record: ConnectionReference) -> str:
    if record.vault_pointer:
        return resolve_vault_pointer(record.vault_pointer)
    return decrypt_connection_uri(record.encrypted_uri)


def resolve_database_connection_uri(
    connection_id: str,
    *,
    requesting_tenant_id: str,
    session: Session | None = None,
) -> str:
    """Resolves and dial-time-validates a DB-stored ConnectionReference URI."""
    cfg = get_platform_config()
    own_session = session is None
    db_sess = session or get_session_factory()()
    try:
        record = get_tenant_connection(
            db_sess, connection_id, requesting_tenant_id=requesting_tenant_id
        )
        uri = _decrypt_or_resolve_record_uri(record)
        parsed = make_url(uri)
        canonical_dialect, _ = _normalize_dialect(record.dialect)
        validate_connection_egress(
            canonical_dialect,
            host=parsed.host or record.host or "",
            port=parsed.port or record.port or 0,
            ssl_mode=record.ssl_mode,
            allowed_dialects=cfg.allowed_db_dialects,
            allowed_hosts=cfg.allowed_db_hosts,
            require_tls_remote=cfg.require_tls_for_remote_db,
            resolve_dns=False,
        )
        return uri
    finally:
        if own_session:
            db_sess.close()


def rotate_connection_credentials(
    session: Session,
    *,
    connection_id: str,
    requesting_tenant_id: str,
    actor_user_id: str,
    new_password: str | None = None,
    new_vault_pointer: str | None = None,
    verify_live: bool = True,
) -> ConnectionReference:
    """Rotates credentials or vault pointer, bumps key_version, and invalidates pools."""
    record = get_tenant_connection(
        session, connection_id, requesting_tenant_id=requesting_tenant_id
    )
    if new_vault_pointer:
        new_uri = resolve_vault_pointer(new_vault_pointer)
        record.vault_pointer = new_vault_pointer.strip()
        record.encrypted_uri = f"vault-ref:{sanitize_uri_for_display(new_uri)}"
    elif new_password is not None:
        current_uri = _decrypt_or_resolve_record_uri(record)
        parsed = make_url(current_uri)
        updated_url = URL.create(
            drivername=parsed.drivername,
            username=parsed.username,
            password=new_password,
            host=parsed.host,
            port=parsed.port,
            database=parsed.database,
            query=parsed.query,
        )
        new_uri = updated_url.render_as_string(hide_password=False)
        record.vault_pointer = None
        record.encrypted_uri = encrypt_connection_uri(new_uri)
    else:
        raise ValueError("Either new_password or new_vault_pointer must be supplied.")

    if verify_live:
        engine, verified_user = _build_runtime_engine(
            new_uri,
            ssl_mode=record.ssl_mode,
            tls_ca_cert_ref=record.tls_ca_cert_ref,
            enforce_read_only=True,
        )
        dispose_engine(engine)
        record.is_read_only_verified = True
        record.verified_db_user = verified_user
        record.last_verified_at = _utc_now_iso()

    record.key_version += 1
    clear_worker_engine_cache(record.id)
    _record_audit_event(
        session,
        tenant_id=requesting_tenant_id,
        user_id=actor_user_id,
        action="connection.rotated",
        details={"connection_id": record.id, "key_version": record.key_version},
    )
    session.flush()
    return record


def rotate_tenant_encryption_keys(
    session: Session,
    *,
    tenant_id: str | None = None,
    actor_user_id: str = "system",
) -> int:
    """Re-encrypts stored ``ConnectionReference.encrypted_uri`` ciphertexts with the primary key."""
    stmt = select(ConnectionReference).where(
        ConnectionReference.vault_pointer.is_(None),
        ConnectionReference.is_active.is_(True),
    )
    if tenant_id:
        stmt = stmt.where(ConnectionReference.tenant_id == tenant_id)
    records = list(session.scalars(stmt).all())
    rotated_count = 0
    for rec in records:
        if rec.encrypted_uri.startswith("vault-ref:"):
            continue
        rec.encrypted_uri = reencrypt_connection_uri(rec.encrypted_uri)
        rec.key_version += 1
        clear_worker_engine_cache(rec.id)
        _record_audit_event(
            session,
            tenant_id=rec.tenant_id,
            user_id=actor_user_id,
            action="connection.envelope_rotated",
            details={"connection_id": rec.id, "key_version": rec.key_version},
        )
        rotated_count += 1
    session.flush()
    return rotated_count


def revoke_connection(
    session: Session,
    *,
    connection_id: str,
    requesting_tenant_id: str,
    actor_user_id: str,
) -> None:
    """Deactivates a connection reference and immediately evicts cached worker pools."""
    record = get_tenant_connection(
        session, connection_id, requesting_tenant_id=requesting_tenant_id
    )
    record.is_active = False
    record.key_version += 1
    clear_worker_engine_cache(record.id)
    _record_audit_event(
        session,
        tenant_id=requesting_tenant_id,
        user_id=actor_user_id,
        action="connection.revoked",
        details={"connection_id": record.id},
    )
    session.flush()


def get_or_create_worker_engine(
    connection_id: str,
    tenant_id: str | None = None,
) -> Engine | None:
    """Resolves a worker SQLAlchemy Engine from DB-backed ConnectionReference.

    Cache entries are keyed by ``(connection_id, key_version)`` so rotations or
    revocations immediately invalidate stale worker connection pools.
    """
    cfg = get_platform_config()
    if not cfg.platform_db_url:
        return None

    session = get_session_factory()()
    try:
        record = session.get(ConnectionReference, connection_id.strip())
        if record is None:
            clear_worker_engine_cache(connection_id)
            return None
        if tenant_id is not None and record.tenant_id != tenant_id:
            raise PermissionError(
                f"Tenant '{tenant_id}' is not authorized to access connection '{connection_id}'."
            )
        if not record.is_active:
            clear_worker_engine_cache(connection_id)
            raise PermissionError(f"Connection '{connection_id}' has been revoked.")

        with _CACHE_LOCK:
            cached = _WORKER_ENGINE_CACHE.get(record.id)
            if cached is not None:
                cached_ver, cached_engine = cached
                if cached_ver == record.key_version:
                    return cached_engine
                dispose_engine(cached_engine)
                _WORKER_ENGINE_CACHE.pop(record.id, None)

        uri = _decrypt_or_resolve_record_uri(record)
        engine, _ = _build_runtime_engine(
            uri,
            ssl_mode=record.ssl_mode,
            tls_ca_cert_ref=record.tls_ca_cert_ref,
            enforce_read_only=True,
        )
        with _CACHE_LOCK:
            _WORKER_ENGINE_CACHE[record.id] = (record.key_version, engine)
        return engine
    except SecretResolutionError:
        clear_worker_engine_cache(connection_id)
        raise
    finally:
        session.close()
