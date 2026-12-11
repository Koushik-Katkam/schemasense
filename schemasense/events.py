"""Sequenced Event Contracts & Store for SchemaSense.

Placed below the API transport layer so background workers and API routes
can record and stream events without creating package import cycles.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncGenerator

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select

from schemasense.telemetry import redact_sensitive_string

logger = logging.getLogger("schemasense.events")

_SAFE_KEY_EXCEPTIONS: frozenset[str] = frozenset(
    {"idempotency_key", "key_version", "metric_key"}
)
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "secret",
    "token",
    "api_key",
    "encryption_key",
    "private_key",
    "secret_key",
    "connection_uri",
    "database_uri",
    "encrypted_uri",
    "authorization",
    "credential",
    "dsn",
)


class CursorExpiredError(RuntimeError):
    """Raised when a client reconnects with an event ID older than retention."""

    def __init__(self, run_id: str, since_id: int, earliest_id: int) -> None:
        self.run_id = run_id
        self.since_id = since_id
        self.earliest_id = earliest_id
        super().__init__(
            f"Cursor {since_id} expired for run '{run_id}'; earliest available event is {earliest_id}."
        )


def _sanitize_value(val: Any) -> Any:
    if isinstance(val, dict):
        return _sanitize_event_payload(val)
    if isinstance(val, list):
        return [_sanitize_value(item) for item in val]
    if isinstance(val, str):
        return redact_sensitive_string(val)
    return val


def _sanitize_event_payload(data: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively redacts sensitive keys and credential strings before SSE storage/emission."""
    clean: dict[str, Any] = {}
    for key, val in (data or {}).items():
        lower = str(key).lower()
        if lower not in _SAFE_KEY_EXCEPTIONS and (
            any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)
            or lower in ("uri", "key")
        ):
            clean[key] = "[REDACTED]"
        else:
            clean[key] = _sanitize_value(val)
    return clean


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class SSEEvent(BaseModel):
    """A sequenced Server-Sent Event conforming to the W3C SSE standard."""

    model_config = ConfigDict(extra="ignore")

    event_id: int
    run_id: str
    event_type: str
    data: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=_utc_now_iso)

    def to_sse_frame(self) -> str:
        """Formats the event into a standard text/event-stream frame."""
        serialized_data = json.dumps(self.data, default=str)
        return (
            f"id: {self.event_id}\n"
            f"event: {self.event_type}\n"
            f"data: {serialized_data}\n\n"
        )


class EventStore:
    """Thread-safe and async-safe sequenced event store with replay support.

    Maintains a sequenced buffer of events per run_id, allowing clients
    reconnecting with `Last-Event-ID` to replay missed events before receiving live updates.
    """

    def __init__(self, max_buffer_per_run: int = 500) -> None:
        self.max_buffer_per_run = max_buffer_per_run
        self._buffers: dict[str, list[SSEEvent]] = defaultdict(list)
        self._counters: dict[str, int] = defaultdict(int)
        self._min_retained_ids: dict[str, int] = {}
        self._run_tenants: dict[str, str] = {}
        self._subscribers: dict[str, set[asyncio.Queue[SSEEvent | None]]] = defaultdict(
            set
        )
        self._closed_runs: set[str] = set()
        self._lock = threading.RLock()

    def _get_redis_client(self) -> Any | None:
        try:
            from schemasense.config import get_platform_config

            cfg = get_platform_config()
            if not cfg.redis_url:
                return None
            import redis as redis_lib

            return redis_lib.from_url(
                cfg.redis_url,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
                decode_responses=True,
            )
        except Exception:  # noqa: BLE001
            return None

    def _publish_redis_event(self, event: SSEEvent) -> None:
        client = self._get_redis_client()
        if client is None:
            return
        try:
            client.publish(
                f"schemasense:sse:{event.run_id}",
                event.model_dump_json(),
            )
        except Exception:  # noqa: BLE001
            logger.debug("Redis SSE Pub/Sub publish failed for '%s'.", event.run_id)
        finally:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    def _persist_db_event(
        self,
        *,
        run_id: str,
        tenant_id: str | None,
        event_type: str,
        data: dict[str, Any],
        fencing_token: int | None,
        ts: str,
    ) -> int | None:
        try:
            from schemasense.config import get_platform_config

            cfg = get_platform_config()
            if not cfg.platform_db_url:
                return None

            from schemasense.db.models import AgentEventRecord, AgentRunRecord
            from schemasense.db.session import (
                apply_tenant_rls_context,
                get_session_factory,
            )
            from schemasense.tasks.fencing import FencingViolationError

            factory = get_session_factory(pool_role="worker")
            with factory() as session:
                run_rec = session.get(AgentRunRecord, run_id)
                if run_rec is None:
                    return None
                effective_tenant = tenant_id or run_rec.tenant_id
                apply_tenant_rls_context(session, effective_tenant)

                if fencing_token is not None and int(fencing_token) < int(
                    run_rec.lease_fencing_token or 0
                ):
                    raise FencingViolationError(
                        f"Stale worker fencing_token={fencing_token} cannot emit SSE event for run '{run_id}' "
                        f"(active={run_rec.lease_fencing_token})."
                    )

                max_seq = session.execute(
                    select(func.coalesce(func.max(AgentEventRecord.seq), 0)).where(
                        AgentEventRecord.run_id == run_id
                    )
                ).scalar_one()
                next_seq = int(max_seq or 0) + 1
                row = AgentEventRecord(
                    id=f"ev_{uuid.uuid4().hex[:16]}",
                    run_id=run_id,
                    tenant_id=effective_tenant,
                    seq=next_seq,
                    fencing_token=int(
                        fencing_token
                        if fencing_token is not None
                        else (run_rec.lease_fencing_token or 0)
                    ),
                    event_type=event_type,
                    data=data,
                    emitted_at=ts,
                )
                session.add(row)
                session.commit()
                return next_seq
        except Exception as exc:
            from schemasense.tasks.fencing import FencingViolationError

            if isinstance(exc, FencingViolationError):
                raise
            logger.debug("DB SSE persistence skipped/failed for '%s': %s", run_id, exc)
            return None

    def record_event(
        self,
        run_id: str,
        event_type: str,
        data: dict[str, Any] | None = None,
        *,
        fencing_token: int | None = None,
        tenant_id: str | None = None,
    ) -> SSEEvent:
        """Records a fenced, redacted, sequenced event to memory/DB and broadcasts live."""
        from schemasense.tasks.fencing import validate_memory_fencing_token

        validate_memory_fencing_token(run_id, fencing_token)
        clean_data = _sanitize_event_payload(data)
        ts = _utc_now_iso()
        db_seq = self._persist_db_event(
            run_id=run_id,
            tenant_id=tenant_id,
            event_type=event_type,
            data=clean_data,
            fencing_token=fencing_token,
            ts=ts,
        )

        with self._lock:
            resolved_tenant = tenant_id or clean_data.get("tenant_id")
            if resolved_tenant:
                self._run_tenants[run_id] = str(resolved_tenant)
            if db_seq is not None:
                self._counters[run_id] = max(self._counters[run_id], db_seq)
                event_id = db_seq
            else:
                self._counters[run_id] += 1
                event_id = self._counters[run_id]

            event = SSEEvent(
                event_id=event_id,
                run_id=run_id,
                event_type=event_type,
                data=clean_data,
                timestamp=ts,
            )

            # Store in ring buffer and track earliest retained ID for 410 expiry detection
            buffer = self._buffers[run_id]
            buffer.append(event)
            if len(buffer) > self.max_buffer_per_run:
                buffer.pop(0)
            if buffer:
                self._min_retained_ids[run_id] = max(
                    self._min_retained_ids.get(run_id, 1), buffer[0].event_id
                )

            active_queues = list(self._subscribers[run_id])

        self._publish_redis_event(event)

        for q in active_queues:
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                logger.warning(
                    "Subscriber queue full for run '%s'; dropping live frame.", run_id
                )

        return event

    def close_stream(self, run_id: str) -> None:
        """Signals end-of-stream to all active subscribers for the run."""
        with self._lock:
            self._closed_runs.add(run_id)
            active_queues = list(self._subscribers[run_id])
        for q in active_queues:
            try:
                q.put_nowait(None)
            except Exception:  # noqa: BLE001
                pass

    def prune_run_events(
        self,
        run_id: str,
        *,
        keep_after_seq: int | None = None,
        older_than_hours: int | None = None,
    ) -> int:
        """Retention cleanup removing aged events while updating earliest cursor boundary."""
        removed = 0
        with self._lock:
            buf = self._buffers.get(run_id, [])
            if keep_after_seq is not None and buf:
                kept = [e for e in buf if e.event_id >= keep_after_seq]
                removed += len(buf) - len(kept)
                self._buffers[run_id] = kept
                self._min_retained_ids[run_id] = max(
                    self._min_retained_ids.get(run_id, 1),
                    keep_after_seq,
                )

        try:
            from schemasense.config import get_platform_config

            cfg = get_platform_config()
            if cfg.platform_db_url:
                from schemasense.db.models import AgentEventRecord
                from schemasense.db.session import get_session_factory

                factory = get_session_factory(pool_role="worker")
                with factory() as session:
                    stmt = delete(AgentEventRecord).where(
                        AgentEventRecord.run_id == run_id
                    )
                    if keep_after_seq is not None:
                        stmt = stmt.where(AgentEventRecord.seq < keep_after_seq)
                    if older_than_hours is not None:
                        cutoff = (
                            datetime.now(timezone.utc)
                            - timedelta(hours=older_than_hours)
                        ).isoformat()
                        stmt = stmt.where(AgentEventRecord.emitted_at < cutoff)
                    res = session.execute(stmt)
                    removed = max(removed, int(getattr(res, "rowcount", 0) or 0))
                    session.commit()
        except Exception:  # noqa: BLE001
            pass
        return removed

    def get_earliest_event_id(self, run_id: str) -> int | None:
        """Returns the smallest event_id still retained for ``run_id``."""
        try:
            from schemasense.config import get_platform_config

            cfg = get_platform_config()
            if cfg.platform_db_url:
                from schemasense.db.models import AgentEventRecord
                from schemasense.db.session import get_session_factory

                with get_session_factory(pool_role="api")() as session:
                    min_db = session.execute(
                        select(func.min(AgentEventRecord.seq)).where(
                            AgentEventRecord.run_id == run_id
                        )
                    ).scalar_one_or_none()
                    if min_db is not None:
                        return int(min_db)
        except Exception:  # noqa: BLE001
            pass

        with self._lock:
            min_mem = self._min_retained_ids.get(run_id)
            if min_mem is not None:
                return min_mem
            buf = self._buffers.get(run_id, [])
            return buf[0].event_id if buf else None

    def is_cursor_expired(self, run_id: str, since_id: int) -> bool:
        """Returns True iff ``since_id > 0`` falls before the retention window."""
        if since_id <= 0:
            return False
        earliest = self.get_earliest_event_id(run_id)
        if earliest is None:
            with self._lock:
                # Events existed once (counter or min_retained > 1) and were pruned
                return (
                    self._counters.get(run_id, 0) > 0
                    or run_id in self._min_retained_ids
                )
        return since_id < (earliest - 1)

    def get_events(self, run_id: str, since_id: int = 0) -> list[SSEEvent]:
        """Retrieves all retained events for a run with event_id > since_id (for replay)."""
        try:
            from schemasense.config import get_platform_config

            cfg = get_platform_config()
            if cfg.platform_db_url:
                from schemasense.db.models import AgentEventRecord
                from schemasense.db.session import get_session_factory

                with get_session_factory(pool_role="api")() as session:
                    rows = (
                        session.execute(
                            select(AgentEventRecord)
                            .where(
                                AgentEventRecord.run_id == run_id,
                                AgentEventRecord.seq > since_id,
                            )
                            .order_by(AgentEventRecord.seq.asc())
                        )
                        .scalars()
                        .all()
                    )
                    if rows:
                        return [
                            SSEEvent(
                                event_id=row.seq,
                                run_id=row.run_id,
                                event_type=row.event_type,
                                data=dict(row.data),
                                timestamp=row.emitted_at,
                            )
                            for row in rows
                        ]
        except Exception:  # noqa: BLE001
            pass

        with self._lock:
            buffer = self._buffers.get(run_id, [])
            return [e for e in buffer if e.event_id > since_id]

    async def subscribe(
        self,
        run_id: str,
        since_id: int = 0,
        heartbeat_interval_sec: float = 15.0,
    ) -> AsyncGenerator[str, None]:
        """Async generator yielding gapless SSE frames (replay -> live handoff + dedup)."""
        if self.is_cursor_expired(run_id, since_id):
            earliest = self.get_earliest_event_id(run_id) or (
                self._counters.get(run_id, 0) + 1
            )
            raise CursorExpiredError(run_id, since_id, earliest)

        # Register live subscriber queue BEFORE replay lookup so concurrent events aren't missed
        queue: asyncio.Queue[SSEEvent | None] = asyncio.Queue(maxsize=200)
        with self._lock:
            is_closed = run_id in self._closed_runs
            if not is_closed:
                self._subscribers[run_id].add(queue)

        last_yielded_seq = since_id
        try:
            # 1. Replay missed events from durable store / ring buffer
            replay_events = self.get_events(run_id, since_id=since_id)
            for past_event in replay_events:
                if past_event.event_id > last_yielded_seq:
                    last_yielded_seq = past_event.event_id
                    yield past_event.to_sse_frame()

            if is_closed:
                return

            while True:
                try:
                    live_event: SSEEvent | None = await asyncio.wait_for(
                        queue.get(),
                        timeout=heartbeat_interval_sec,
                    )
                    if live_event is None:
                        break
                    if live_event.event_id <= last_yielded_seq:
                        continue
                    last_yielded_seq = live_event.event_id
                    yield live_event.to_sse_frame()
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            with self._lock:
                self._subscribers[run_id].discard(queue)

    def get_run_tenant(self, run_id: str) -> str | None:
        """Returns the cached owning tenant_id for a run even if early events were pruned."""
        with self._lock:
            return self._run_tenants.get(run_id)

    def clear(self) -> None:
        """Clears all buffered events and subscribers (used in test cleanup)."""
        with self._lock:
            self._buffers.clear()
            self._counters.clear()
            self._min_retained_ids.clear()
            self._run_tenants.clear()
            self._subscribers.clear()
            self._closed_runs.clear()


# Global Singleton Event Store
_GLOBAL_EVENT_STORE: EventStore = EventStore()


def get_event_store() -> EventStore:
    """Returns the platform singleton event store."""
    return _GLOBAL_EVENT_STORE
