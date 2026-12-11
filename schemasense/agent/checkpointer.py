"""Durable, Fenced, and In-Memory Checkpointer Provider for SchemaSense Agent Lifecycle.

Supports MemorySaver, SqliteSaver, and AsyncPostgresSaver (explicitly initialized during
migrations/bootstrap, never lazily in hot paths), wrapped in ``FencedCheckpointSaver``
so evicted/stale workers cannot commit late checkpoints or poison LangGraph state.
"""

from __future__ import annotations

import logging
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver

logger = logging.getLogger("schemasense.agent.checkpointer")


def _extract_run_and_fencing(config: Any) -> tuple[str | None, int | None]:
    if not isinstance(config, dict):
        return None, None
    configurable = config.get("configurable")
    if not isinstance(configurable, dict):
        return None, None
    thread_id = configurable.get("thread_id")
    token = configurable.get("fencing_token")
    return (
        str(thread_id) if thread_id is not None else None,
        int(token) if token is not None else None,
    )


def _assert_checkpoint_fencing(config: Any) -> None:
    run_id, fencing_token = _extract_run_and_fencing(config)
    if not run_id or fencing_token is None:
        return

    from schemasense.config import get_platform_config
    from schemasense.tasks.fencing import (
        assert_run_fencing,
        validate_memory_fencing_token,
    )

    validate_memory_fencing_token(run_id, fencing_token)

    cfg = get_platform_config()
    if cfg.platform_db_url:
        try:
            from schemasense.db.models import AgentRunRecord
            from schemasense.db.session import get_session_factory

            with get_session_factory(pool_role="worker")() as session:
                if session.get(AgentRunRecord, run_id) is not None:
                    assert_run_fencing(session, run_id, fencing_token)
        except Exception as exc:
            from schemasense.tasks.fencing import FencingViolationError

            if isinstance(exc, FencingViolationError):
                raise
            logger.debug("DB checkpoint fencing verification skipped: %s", exc)


class FencedCheckpointSaver(BaseCheckpointSaver[Any]):
    """Checkpointer proxy enforcing monotonic worker fencing tokens on every write."""

    def __init__(self, inner: BaseCheckpointSaver[Any]) -> None:
        super().__init__(serde=inner.serde)
        self.inner = inner

    def get_tuple(self, config: Any) -> Any:
        return self.inner.get_tuple(config)

    def list(
        self,
        config: Any,
        *,
        filter: dict[str, Any] | None = None,
        before: Any = None,
        limit: int | None = None,
    ) -> Any:
        return self.inner.list(config, filter=filter, before=before, limit=limit)

    def put(
        self,
        config: Any,
        checkpoint: Any,
        metadata: Any,
        new_versions: Any,
    ) -> Any:
        _assert_checkpoint_fencing(config)
        return self.inner.put(config, checkpoint, metadata, new_versions)

    def put_writes(
        self,
        config: Any,
        writes: Any,
        task_id: str,
        task_path: str = "",
    ) -> None:
        _assert_checkpoint_fencing(config)
        return self.inner.put_writes(config, writes, task_id, task_path)

    async def aget_tuple(self, config: Any) -> Any:
        return await self.inner.aget_tuple(config)

    async def alist(
        self,
        config: Any,
        *,
        filter: dict[str, Any] | None = None,
        before: Any = None,
        limit: int | None = None,
    ) -> Any:
        async for item in self.inner.alist(
            config, filter=filter, before=before, limit=limit
        ):
            yield item

    async def aput(
        self,
        config: Any,
        checkpoint: Any,
        metadata: Any,
        new_versions: Any,
    ) -> Any:
        _assert_checkpoint_fencing(config)
        return await self.inner.aput(config, checkpoint, metadata, new_versions)

    async def aput_writes(
        self,
        config: Any,
        writes: Any,
        task_id: str,
        task_path: str = "",
    ) -> None:
        _assert_checkpoint_fencing(config)
        return await self.inner.aput_writes(config, writes, task_id, task_path)


def initialize_postgres_checkpointer(connection_uri: str) -> bool:
    """Explicitly initializes LangGraph PostgreSQL checkpointer tables during setup/migration."""
    try:
        from langgraph.checkpoint.postgres import (  # type: ignore[import-not-found]
            PostgresSaver,
        )

        with PostgresSaver.from_conn_string(connection_uri) as saver:
            saver.setup()
        return True
    except ImportError:
        try:
            from langgraph_checkpoint_postgres.aio import (  # type: ignore[import-not-found]
                AsyncPostgresSaver,
            )

            logger.info(
                "PostgresSaver sync helper absent; AsyncPostgresSaver available (%s).",
                AsyncPostgresSaver.__name__,
            )
            return False
        except ImportError:
            logger.debug("langgraph-checkpoint-postgres package not installed.")
            return False


def get_checkpointer(
    checkpointer_type: str = "memory",
    connection_uri: str | None = None,
    *,
    fenced: bool = True,
) -> Any:
    """Returns a LangGraph-compatible checkpointer instance wrapped with fencing checks."""
    mode = (checkpointer_type or "memory").lower().strip()
    inner: BaseCheckpointSaver[Any]

    if mode == "memory":
        inner = MemorySaver()
    elif mode == "sqlite":
        try:
            from langgraph.checkpoint.sqlite import (  # type: ignore[import-not-found]
                SqliteSaver,
            )

            db_path = connection_uri or ":memory:"
            inner = SqliteSaver.from_conn_string(db_path)
        except (ImportError, AttributeError) as exc:
            logger.warning(
                "SqliteSaver unavailable (%s); falling back to MemorySaver.", exc
            )
            inner = MemorySaver()
    elif mode in ("postgres", "postgresql"):
        try:
            from langgraph_checkpoint_postgres.aio import (  # type: ignore[import-not-found]
                AsyncPostgresSaver,
            )

            if connection_uri:
                inner = AsyncPostgresSaver.from_conn_string(connection_uri)
            else:
                inner = MemorySaver()
        except (ImportError, AttributeError) as exc:
            logger.warning(
                "AsyncPostgresSaver unavailable (%s); falling back to MemorySaver.",
                exc,
            )
            inner = MemorySaver()
    else:
        logger.warning(
            "Unknown checkpointer_type '%s'; defaulting to MemorySaver.",
            checkpointer_type,
        )
        inner = MemorySaver()

    return FencedCheckpointSaver(inner) if fenced else inner
