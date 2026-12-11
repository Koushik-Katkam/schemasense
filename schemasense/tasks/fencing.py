"""Worker Lease Acquisition, Monotonic Fencing Tokens, Outbox & Idempotency Ledger.

Eliminates duplicate task execution and stale-worker corruption under Celery retries
or mid-run crashes by combining atomic leases, monotonic BIGINT fencing tokens,
transactional outbox dispatch, stale-job recovery, and version-scoped idempotency.
"""

from __future__ import annotations

import logging
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import CursorResult, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from schemasense.db.models import (
    AgentRunRecord,
    IdempotencyRecord,
    OutboxEventRecord,
    ProfilingJobRecord,
)

logger = logging.getLogger("schemasense.tasks.fencing")

# Ephemeral in-memory fencing tokens for unit/Simple Mode runs without Platform DB
_MEM_RUN_FENCING_TOKENS: dict[str, int] = {}
_MEM_FENCING_LOCK = threading.RLock()


class FencingViolationError(RuntimeError):
    """Raised when a stale or evicted worker attempts to mutate state with an old token."""


class LeaseAcquisitionError(RuntimeError):
    """Raised when an execution lease is currently held by another live worker."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).isoformat()


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def clear_memory_fencing_tokens() -> None:
    """Clears in-memory run fencing registry (used for test isolation)."""
    with _MEM_FENCING_LOCK:
        _MEM_RUN_FENCING_TOKENS.clear()


def set_memory_run_fencing_token(run_id: str, token: int) -> None:
    """Registers the authoritative in-memory fencing token for a run."""
    with _MEM_FENCING_LOCK:
        current = _MEM_RUN_FENCING_TOKENS.get(run_id, 0)
        if token < current:
            raise FencingViolationError(
                f"Stale fencing token {token} < active token {current} for run '{run_id}'."
            )
        _MEM_RUN_FENCING_TOKENS[run_id] = token


def validate_memory_fencing_token(run_id: str, token: int | None) -> None:
    """Validates an optional token against in-memory active fencing token."""
    if token is None:
        return
    with _MEM_FENCING_LOCK:
        active = _MEM_RUN_FENCING_TOKENS.get(run_id)
        if active is not None and token < active:
            raise FencingViolationError(
                f"Stale fencing token {token} rejected (active={active}) for run '{run_id}'."
            )


def _acquire_lease_row(
    session: Session,
    model_cls: Any,
    pk_col: Any,
    record_id: str,
    worker_id: str,
    *,
    ttl_seconds: int = 60,
    allowed_statuses: tuple[str, ...] = ("pending", "running", "awaiting_approval"),
) -> int:
    """Atomically claims or steals an expired lease and increments lease_fencing_token."""
    clean_worker = (worker_id or "").strip()
    if not clean_worker:
        raise ValueError("worker_id must be non-empty when acquiring a lease.")

    now_dt = _utc_now()
    now_iso = _utc_iso(now_dt)
    exp_iso = _utc_iso(now_dt + timedelta(seconds=max(5, ttl_seconds)))

    record = session.execute(
        select(model_cls).where(pk_col == record_id)
    ).scalar_one_or_none()
    if record is None:
        raise KeyError(f"{model_cls.__name__} '{record_id}' not found.")

    if record.status not in allowed_statuses:
        raise LeaseAcquisitionError(
            f"Cannot acquire lease for '{record_id}' in terminal/invalid status '{record.status}'."
        )

    existing_exp = _parse_iso(record.lease_expires_at)
    lease_is_free_or_expired = (
        record.lease_owner is None
        or record.lease_owner == clean_worker
        or existing_exp is None
        or existing_exp <= now_dt
    )
    if not lease_is_free_or_expired:
        raise LeaseAcquisitionError(
            f"Lease for '{record_id}' is actively held by '{record.lease_owner}' until {record.lease_expires_at}."
        )

    expected_token = int(record.lease_fencing_token or 0)
    next_token = expected_token + 1

    stmt = (
        update(model_cls)
        .where(
            pk_col == record_id,
            model_cls.lease_fencing_token == expected_token,
            model_cls.status.in_(allowed_statuses),
            or_(
                model_cls.lease_owner.is_(None),
                model_cls.lease_owner == clean_worker,
                model_cls.lease_expires_at.is_(None),
                model_cls.lease_expires_at <= now_iso,
            ),
        )
        .values(
            lease_owner=clean_worker,
            lease_expires_at=exp_iso,
            lease_heartbeat_at=now_iso,
            lease_fencing_token=next_token,
            status="running",
        )
    )
    res: CursorResult[Any] = session.execute(stmt)  # type: ignore[assignment]
    if res.rowcount != 1:
        raise LeaseAcquisitionError(
            f"Concurrent lease race detected for '{record_id}'; aborting duplicate acquisition."
        )
    session.flush()
    return next_token


def acquire_run_lease(
    session: Session,
    run_id: str,
    worker_id: str,
    *,
    ttl_seconds: int = 60,
    allowed_statuses: tuple[str, ...] = ("pending", "running", "awaiting_approval"),
) -> int:
    """Acquires an exclusive lease with a monotonic fencing token on ``AgentRunRecord``."""
    token = _acquire_lease_row(
        session,
        AgentRunRecord,
        AgentRunRecord.run_id,
        run_id,
        worker_id,
        ttl_seconds=ttl_seconds,
        allowed_statuses=allowed_statuses,
    )
    set_memory_run_fencing_token(run_id, token)
    return token


def renew_run_lease(
    session: Session,
    run_id: str,
    worker_id: str,
    fencing_token: int,
    *,
    ttl_seconds: int = 60,
) -> bool:
    """Renews lease TTL only if ``worker_id`` and ``fencing_token`` still match."""
    now_dt = _utc_now()
    now_iso = _utc_iso(now_dt)
    exp_iso = _utc_iso(now_dt + timedelta(seconds=max(5, ttl_seconds)))
    stmt = (
        update(AgentRunRecord)
        .where(
            AgentRunRecord.run_id == run_id,
            AgentRunRecord.lease_owner == worker_id,
            AgentRunRecord.lease_fencing_token == fencing_token,
        )
        .values(lease_heartbeat_at=now_iso, lease_expires_at=exp_iso)
    )
    res: CursorResult[Any] = session.execute(stmt)  # type: ignore[assignment]
    return res.rowcount == 1


def assert_run_fencing(session: Session, run_id: str, fencing_token: int) -> None:
    """Fails closed if ``fencing_token`` no longer matches the persisted run token."""
    active_token = session.execute(
        select(AgentRunRecord.lease_fencing_token).where(
            AgentRunRecord.run_id == run_id
        )
    ).scalar_one_or_none()
    if active_token is None:
        raise FencingViolationError(f"Agent run '{run_id}' does not exist.")
    if int(fencing_token) != int(active_token):
        raise FencingViolationError(
            f"Fencing token mismatch for run '{run_id}': provided={fencing_token}, active={active_token}."
        )


def fenced_update_agent_run(
    session: Session,
    run_id: str,
    fencing_token: int,
    *,
    expected_status: str | tuple[str, ...] | None = None,
    release_lease: bool = False,
    **fields: Any,
) -> None:
    """Atomically commits run updates iff status and monotonic fencing_token still match."""
    values = dict(fields)
    if release_lease:
        values["lease_owner"] = None
        values["lease_expires_at"] = None

    stmt = update(AgentRunRecord).where(
        AgentRunRecord.run_id == run_id,
        AgentRunRecord.lease_fencing_token == fencing_token,
    )
    if expected_status is not None:
        statuses = (
            (expected_status,) if isinstance(expected_status, str) else expected_status
        )
        stmt = stmt.where(AgentRunRecord.status.in_(statuses))

    res: CursorResult[Any] = session.execute(stmt.values(**values))  # type: ignore[assignment]
    if res.rowcount != 1:
        raise FencingViolationError(
            f"Stale worker rejected when updating run '{run_id}' with fencing_token={fencing_token}."
        )
    session.flush()


def recover_stale_run_leases(session: Session) -> list[str]:
    """Sweeps expired running leases and bumps their fencing token to fence crashed workers."""
    now_iso = _utc_iso()
    stale_runs = (
        session.execute(
            select(AgentRunRecord).where(
                AgentRunRecord.status == "running",
                AgentRunRecord.lease_expires_at.is_not(None),
                AgentRunRecord.lease_expires_at <= now_iso,
            )
        )
        .scalars()
        .all()
    )

    recovered_ids: list[str] = []
    for rec in stale_runs:
        prev_token = int(rec.lease_fencing_token or 0)
        res: CursorResult[Any] = session.execute(  # type: ignore[assignment]
            update(AgentRunRecord)
            .where(
                AgentRunRecord.run_id == rec.run_id,
                AgentRunRecord.lease_fencing_token == prev_token,
                AgentRunRecord.lease_expires_at <= now_iso,
            )
            .values(
                status="pending",
                lease_owner=None,
                lease_expires_at=None,
                lease_fencing_token=prev_token + 1,
            )
        )
        if res.rowcount == 1:
            recovered_ids.append(rec.run_id)
            set_memory_run_fencing_token(rec.run_id, prev_token + 1)
    session.flush()
    return recovered_ids


def acquire_profiling_lease(
    session: Session,
    job_id: str,
    worker_id: str,
    *,
    ttl_seconds: int = 120,
) -> int:
    """Acquires an exclusive lease with monotonic fencing token on ``ProfilingJobRecord``."""
    return _acquire_lease_row(
        session,
        ProfilingJobRecord,
        ProfilingJobRecord.job_id,
        job_id,
        worker_id,
        ttl_seconds=ttl_seconds,
        allowed_statuses=("pending", "running"),
    )


def fenced_complete_profiling_job(
    session: Session,
    job_id: str,
    fencing_token: int,
    *,
    status: str,
    result_payload: dict[str, Any] | None = None,
    error_message: str | None = None,
) -> None:
    """Atomically persists profiling outcome iff ``lease_fencing_token`` still matches."""
    res: CursorResult[Any] = session.execute(  # type: ignore[assignment]
        update(ProfilingJobRecord)
        .where(
            ProfilingJobRecord.job_id == job_id,
            ProfilingJobRecord.lease_fencing_token == fencing_token,
            ProfilingJobRecord.status == "running",
        )
        .values(
            status=status,
            result_payload=result_payload,
            error_message=error_message,
            lease_owner=None,
            lease_expires_at=None,
        )
    )
    if res.rowcount != 1:
        raise FencingViolationError(
            f"Stale worker rejected when committing profiling job '{job_id}' (token={fencing_token})."
        )
    session.flush()


def recover_stale_profiling_leases(session: Session) -> list[str]:
    """Reclaims expired profiling jobs and increments fencing tokens."""
    now_iso = _utc_iso()
    stale = (
        session.execute(
            select(ProfilingJobRecord).where(
                ProfilingJobRecord.status == "running",
                ProfilingJobRecord.lease_expires_at.is_not(None),
                ProfilingJobRecord.lease_expires_at <= now_iso,
            )
        )
        .scalars()
        .all()
    )
    recovered: list[str] = []
    for rec in stale:
        prev_token = int(rec.lease_fencing_token or 0)
        res: CursorResult[Any] = session.execute(  # type: ignore[assignment]
            update(ProfilingJobRecord)
            .where(
                ProfilingJobRecord.job_id == rec.job_id,
                ProfilingJobRecord.lease_fencing_token == prev_token,
                ProfilingJobRecord.lease_expires_at <= now_iso,
            )
            .values(
                status="pending",
                lease_owner=None,
                lease_expires_at=None,
                lease_fencing_token=prev_token + 1,
            )
        )
        if res.rowcount == 1:
            recovered.append(rec.job_id)
    session.flush()
    return recovered


# ─────────────────────────────────────────────────────────────
# TRANSACTIONAL OUTBOX HELPERS
# ─────────────────────────────────────────────────────────────


def enqueue_outbox_event(
    session: Session,
    *,
    tenant_id: str,
    aggregate_type: str,
    aggregate_id: str,
    event_type: str,
    payload: dict[str, Any],
    idempotency_key: str | None = None,
) -> OutboxEventRecord:
    """Stages an outbox event inside the caller's active DB transaction."""
    record = OutboxEventRecord(
        id=f"outbox_{uuid.uuid4().hex[:16]}",
        tenant_id=tenant_id,
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id,
        event_type=event_type,
        payload=dict(payload),
        idempotency_key=idempotency_key,
        status="pending",
        attempts=0,
    )
    session.add(record)
    session.flush()
    return record


def claim_pending_outbox_events(
    session: Session, *, limit: int = 50
) -> list[OutboxEventRecord]:
    """Fetches oldest pending outbox events for relay dispatch."""
    return list(
        session.execute(
            select(OutboxEventRecord)
            .where(OutboxEventRecord.status == "pending")
            .order_by(OutboxEventRecord.created_at.asc())
            .limit(max(1, limit))
        )
        .scalars()
        .all()
    )


def mark_outbox_published(session: Session, outbox_id: str) -> bool:
    """Marks an outbox entry published atomically."""
    res: CursorResult[Any] = session.execute(  # type: ignore[assignment]
        update(OutboxEventRecord)
        .where(
            OutboxEventRecord.id == outbox_id,
            OutboxEventRecord.status == "pending",
        )
        .values(
            status="published",
            attempts=OutboxEventRecord.attempts + 1,
            published_at=_utc_iso(),
        )
    )
    return res.rowcount == 1


def mark_outbox_failed(
    session: Session,
    outbox_id: str,
    error_message: str,
    *,
    max_attempts: int = 5,
) -> None:
    """Records a relay attempt failure, transitioning to terminal 'failed' after max_attempts."""
    rec = session.get(OutboxEventRecord, outbox_id)
    if rec is None:
        return
    rec.attempts = int(rec.attempts or 0) + 1
    rec.error_message = error_message[:2000]
    if rec.attempts >= max_attempts:
        rec.status = "failed"
    session.flush()


# ─────────────────────────────────────────────────────────────
# DURABLE IDEMPOTENCY LEDGER
# ─────────────────────────────────────────────────────────────


def get_durable_idempotent_result(
    session: Session,
    *,
    tenant_id: str,
    idempotency_key: str,
    step_seq: int = 0,
    plan_version: int = 0,
) -> dict[str, Any] | None:
    """Retrieves an unexpired cached result for ``(tenant_id, key, step_seq, plan_version)``."""
    row = session.execute(
        select(IdempotencyRecord).where(
            IdempotencyRecord.tenant_id == tenant_id,
            IdempotencyRecord.idempotency_key == idempotency_key,
            IdempotencyRecord.step_seq == step_seq,
            IdempotencyRecord.plan_version == plan_version,
        )
    ).scalar_one_or_none()
    if row is None:
        return None
    exp_dt = _parse_iso(row.expires_at)
    if exp_dt is not None and exp_dt <= _utc_now():
        return None
    return dict(row.result_payload)


def store_durable_idempotent_result(
    session: Session,
    *,
    tenant_id: str,
    idempotency_key: str,
    run_id: str | None,
    result_payload: dict[str, Any],
    step_seq: int = 0,
    plan_version: int = 0,
    fencing_token: int = 0,
    ttl_seconds: int = 86400,
) -> IdempotencyRecord:
    """Stores an idempotent result guarded against concurrent or stale-fencing overwrites."""
    existing = session.execute(
        select(IdempotencyRecord).where(
            IdempotencyRecord.tenant_id == tenant_id,
            IdempotencyRecord.idempotency_key == idempotency_key,
            IdempotencyRecord.step_seq == step_seq,
            IdempotencyRecord.plan_version == plan_version,
        )
    ).scalar_one_or_none()

    if existing is not None:
        if (
            fencing_token
            and existing.fencing_token
            and fencing_token < existing.fencing_token
        ):
            raise FencingViolationError(
                f"Stale fencing token {fencing_token} cannot overwrite idempotency record '{idempotency_key}'."
            )
        return existing

    exp_iso = _utc_iso(_utc_now() + timedelta(seconds=max(60, ttl_seconds)))
    rec = IdempotencyRecord(
        id=f"idem_{uuid.uuid4().hex[:16]}",
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        run_id=run_id,
        step_seq=step_seq,
        plan_version=plan_version,
        fencing_token=fencing_token,
        status="completed",
        result_payload=dict(result_payload),
        expires_at=exp_iso,
    )
    try:
        with session.begin_nested():
            session.add(rec)
            session.flush()
    except IntegrityError:
        existing_row = session.execute(
            select(IdempotencyRecord).where(
                IdempotencyRecord.tenant_id == tenant_id,
                IdempotencyRecord.idempotency_key == idempotency_key,
                IdempotencyRecord.step_seq == step_seq,
                IdempotencyRecord.plan_version == plan_version,
            )
        ).scalar_one()
        return existing_row
    return rec
