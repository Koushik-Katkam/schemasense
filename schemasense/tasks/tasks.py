"""Celery background tasks for durable agent execution and asynchronous schema profiling."""

from __future__ import annotations

import logging
import threading
from typing import Any

from schemasense.agent import (
    AgentState,
    ApprovalAction,
    ApprovalStatus,
    InspectSchemaTool,
    resume_agent_run,
    start_agent_run,
)
from schemasense.agent.tools import ExecutionContext
from schemasense.config import get_platform_config
from schemasense.events import get_event_store
from schemasense.observability.metrics import (
    record_agent_run,
    record_queue_task,
    record_tool_invocation,
)
from schemasense.tasks.celery_app import get_celery_app
from schemasense.tasks.fencing import (
    acquire_run_lease,
    fenced_update_agent_run,
    get_durable_idempotent_result,
    store_durable_idempotent_result,
)

logger = logging.getLogger("schemasense.tasks.tasks")

# In-memory idempotency cache for deduplication
_IDEMPOTENCY_CACHE: dict[str, dict[str, Any]] = {}
_IDEMPOTENCY_LOCK = threading.RLock()


def is_idempotent(key: str) -> bool:
    """Checks if an execution with the given idempotency key has already completed."""
    with _IDEMPOTENCY_LOCK:
        return key in _IDEMPOTENCY_CACHE


def record_idempotency_result(key: str, result: dict[str, Any]) -> None:
    """Stores the execution result for an idempotency key."""
    with _IDEMPOTENCY_LOCK:
        _IDEMPOTENCY_CACHE[key] = result


def clear_idempotency_cache() -> None:
    """Clears the idempotency cache (used for test teardown)."""
    with _IDEMPOTENCY_LOCK:
        _IDEMPOTENCY_CACHE.clear()


# ─────────────────────────────────────────────────────────────
# CORE TASK LOGIC (INDEPENDENT OF CELERY RUNTIME)
# ─────────────────────────────────────────────────────────────
def _worker_id(explicit: str | None = None) -> str:
    import os
    import socket

    if explicit and explicit.strip():
        return explicit.strip()
    return f"{socket.gethostname()}:{os.getpid()}"


def run_agent_lifecycle_core(
    run_id: str,
    tenant_id: str,
    user_id: str,
    connection_id: str,
    goal: str,
    user_roles: list[str] | None = None,
    context: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
    worker_id: str | None = None,
) -> dict[str, Any]:
    """Core execution engine for agent lifecycle runs with fencing, outbox, and SSE."""
    event_store = get_event_store()
    cfg = get_platform_config()

    # 1. Durable & In-Memory Idempotency Check
    if idempotency_key:
        if cfg.platform_db_url:
            try:
                from schemasense.db.session import (
                    apply_tenant_rls_context,
                    get_session_factory,
                )

                with get_session_factory(pool_role="worker")() as session:
                    apply_tenant_rls_context(session, tenant_id)
                    cached_db = get_durable_idempotent_result(
                        session,
                        tenant_id=tenant_id,
                        idempotency_key=idempotency_key,
                    )
                    if cached_db is not None:
                        event_store.record_event(
                            run_id=run_id,
                            event_type="idempotent_replay",
                            data={"idempotency_key": idempotency_key, "run_id": run_id},
                            tenant_id=tenant_id,
                        )
                        return cached_db
            except Exception:  # noqa: BLE001
                pass
        if is_idempotent(idempotency_key):
            logger.info(
                "Idempotent hit for key '%s'; returning cached result.", idempotency_key
            )
            cached = _IDEMPOTENCY_CACHE[idempotency_key]
            event_store.record_event(
                run_id=run_id,
                event_type="idempotent_replay",
                data={"idempotency_key": idempotency_key, "run_id": run_id},
                tenant_id=tenant_id,
            )
            return cached

    # Acquire fenced DB lease if AgentRunRecord exists
    fencing_token = 0
    if cfg.platform_db_url:
        try:
            from schemasense.db.models import AgentRunRecord
            from schemasense.db.session import (
                apply_tenant_rls_context,
                get_session_factory,
            )

            with get_session_factory(pool_role="worker")() as session:
                apply_tenant_rls_context(session, tenant_id)
                if session.get(AgentRunRecord, run_id) is not None:
                    fencing_token = acquire_run_lease(
                        session, run_id, _worker_id(worker_id)
                    )
                    session.commit()
        except Exception as exc:
            from schemasense.tasks.fencing import LeaseAcquisitionError

            if isinstance(exc, LeaseAcquisitionError):
                raise
            logger.debug("DB lease step skipped for run '%s': %s", run_id, exc)

    # 2. Emit Fenced Run Started Event
    event_store.record_event(
        run_id=run_id,
        event_type="run_started",
        data={
            "run_id": run_id,
            "tenant_id": tenant_id,
            "user_id": user_id,
            "connection_id": connection_id,
            "goal": goal,
        },
        fencing_token=fencing_token or None,
        tenant_id=tenant_id,
    )

    # 3. Instantiate State & Run 12-State Graph
    state = AgentState(
        run_id=run_id,
        tenant_id=tenant_id,
        user_id=user_id,
        user_roles=user_roles or ["user"],
        connection_id=connection_id,
        goal=goal,
        context=context or {},
        fencing_token=fencing_token,
    )

    final_state = start_agent_run(state)

    # 4. Record Fenced State Transitions in Sequenced Event Stream
    for st_name in final_state.state_history:
        event_store.record_event(
            run_id=run_id,
            event_type="state_transition",
            data={"state": st_name, "run_id": run_id},
            fencing_token=fencing_token or None,
            tenant_id=tenant_id,
        )

    # 5. Handle Approval Interruption Gate
    if (
        final_state.requires_approval
        and final_state.approval_status == ApprovalStatus.PENDING
    ):
        if cfg.platform_db_url and fencing_token > 0:
            try:
                from schemasense.db.session import (
                    apply_tenant_rls_context,
                    get_session_factory,
                )

                with get_session_factory(pool_role="worker")() as session:
                    apply_tenant_rls_context(session, tenant_id)
                    fenced_update_agent_run(
                        session,
                        run_id,
                        fencing_token,
                        release_lease=True,
                        status="awaiting_approval",
                        current_state=final_state.current_state.value,
                        confidence_score=final_state.confidence_score,
                        generated_sql=final_state.generated_sql,
                        plan_version=final_state.plan_version,
                    )
                    session.commit()
            except Exception as exc:
                from schemasense.tasks.fencing import FencingViolationError

                if isinstance(exc, FencingViolationError):
                    raise
                logger.debug("DB awaiting_approval commit skipped: %s", exc)

        record_agent_run(tenant_id=tenant_id, status="pending_approval")
        event_store.record_event(
            run_id=run_id,
            event_type="approval_required",
            data={
                "run_id": run_id,
                "gate_reason": final_state.approval_gate_reason,
                "confidence_score": final_state.confidence_score,
                "generated_sql": final_state.generated_sql,
                "plan_id": final_state.plan_id,
                "sql_digest": final_state.sql_digest,
            },
            fencing_token=fencing_token or None,
            tenant_id=tenant_id,
        )
        return final_state.to_safe_dict()

    # 6. Terminal Closure (Fenced Commit)
    result_dict = final_state.to_safe_dict()
    if cfg.platform_db_url and fencing_token > 0:
        from schemasense.db.session import apply_tenant_rls_context, get_session_factory

        with get_session_factory(pool_role="worker")() as session:
            apply_tenant_rls_context(session, tenant_id)
            fenced_update_agent_run(
                session,
                run_id,
                fencing_token,
                release_lease=True,
                status="failed" if final_state.error else "completed",
                current_state=final_state.current_state.value,
                confidence_score=final_state.confidence_score,
                generated_sql=final_state.generated_sql,
                final_response=final_state.final_response,
                error_message=final_state.error,
                step_seq=len(final_state.state_history),
                plan_version=final_state.plan_version,
            )
            if idempotency_key:
                store_durable_idempotent_result(
                    session,
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    run_id=run_id,
                    result_payload=result_dict,
                    step_seq=len(final_state.state_history),
                    plan_version=final_state.plan_version,
                    fencing_token=fencing_token,
                )
            session.commit()

    if final_state.error:
        record_agent_run(tenant_id=tenant_id, status="failed")
        event_store.record_event(
            run_id=run_id,
            event_type="run_failed",
            data={"error": final_state.error, "run_id": run_id},
            fencing_token=fencing_token or None,
            tenant_id=tenant_id,
        )
    else:
        record_agent_run(tenant_id=tenant_id, status="completed")
        event_store.record_event(
            run_id=run_id,
            event_type="run_completed",
            data={
                "run_id": run_id,
                "confidence_score": final_state.confidence_score,
                "has_deliverable": final_state.final_response is not None,
            },
            fencing_token=fencing_token or None,
            tenant_id=tenant_id,
        )

    if idempotency_key:
        record_idempotency_result(idempotency_key, result_dict)

    event_store.close_stream(run_id)
    return result_dict


def resume_agent_lifecycle_core(
    run_id: str,
    tenant_id: str,
    action: ApprovalAction | str,
    actor: str,
    reason: str | None = None,
    worker_id: str | None = None,
) -> dict[str, Any]:
    """Fenced worker execution core for resuming a gated run after human decision."""
    event_store = get_event_store()
    cfg = get_platform_config()

    fencing_token = 0
    if cfg.platform_db_url:
        try:
            from schemasense.db.models import AgentRunRecord
            from schemasense.db.session import (
                apply_tenant_rls_context,
                get_session_factory,
            )

            with get_session_factory(pool_role="worker")() as session:
                apply_tenant_rls_context(session, tenant_id)
                if session.get(AgentRunRecord, run_id) is not None:
                    fencing_token = acquire_run_lease(
                        session,
                        run_id,
                        _worker_id(worker_id),
                        allowed_statuses=("awaiting_approval", "running", "pending"),
                    )
                    session.commit()
        except Exception as exc:
            from schemasense.tasks.fencing import LeaseAcquisitionError

            if isinstance(exc, LeaseAcquisitionError):
                raise
            logger.debug("DB resume lease skipped for '%s': %s", run_id, exc)

    resumed_state = resume_agent_run(
        run_id=run_id,
        action=action,
        actor=actor,
        reason=reason,
        fencing_token=fencing_token or None,
    )

    if cfg.platform_db_url and fencing_token > 0:
        from schemasense.db.session import apply_tenant_rls_context, get_session_factory

        with get_session_factory(pool_role="worker")() as session:
            apply_tenant_rls_context(session, tenant_id)
            fenced_update_agent_run(
                session,
                run_id,
                fencing_token,
                release_lease=True,
                status="failed" if resumed_state.error else "completed",
                current_state=resumed_state.current_state.value,
                confidence_score=resumed_state.confidence_score,
                generated_sql=resumed_state.generated_sql,
                final_response=resumed_state.final_response,
                error_message=resumed_state.error,
                step_seq=len(resumed_state.state_history),
                plan_version=resumed_state.plan_version,
            )
            session.commit()

    if resumed_state.is_terminal:
        if resumed_state.error:
            record_agent_run(tenant_id=tenant_id, status="failed")
            event_store.record_event(
                run_id=run_id,
                event_type="run_failed",
                data={"error": resumed_state.error, "run_id": run_id},
                fencing_token=fencing_token or None,
                tenant_id=tenant_id,
            )
        else:
            record_agent_run(tenant_id=tenant_id, status="completed")
            event_store.record_event(
                run_id=run_id,
                event_type="run_completed",
                data={
                    "run_id": run_id,
                    "confidence_score": resumed_state.confidence_score,
                    "has_deliverable": resumed_state.final_response is not None,
                },
                fencing_token=fencing_token or None,
                tenant_id=tenant_id,
            )
        event_store.close_stream(run_id)

    return resumed_state.to_safe_dict()


def run_profiling_core(
    connection_id: str,
    tenant_id: str,
    user_id: str,
    table_names: list[str] | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Core execution engine for asynchronous schema profiling."""
    if idempotency_key and is_idempotent(idempotency_key):
        return _IDEMPOTENCY_CACHE[idempotency_key]

    tool = InspectSchemaTool()
    ctx = ExecutionContext(
        tenant_id=tenant_id,
        user_id=user_id,
        user_roles=["analyst"],
        connection_id=connection_id,
    )
    result = tool.execute(
        parameters={"table_names": table_names},
        context=ctx,
    )
    record_tool_invocation(
        tool_name="inspect_schema", status="success" if result.success else "error"
    )

    summary = {
        "connection_id": connection_id,
        "tenant_id": tenant_id,
        "success": result.success,
        "output": result.output,
        "error": result.error,
        "duration_ms": result.duration_ms,
    }

    if idempotency_key and result.success:
        record_idempotency_result(idempotency_key, summary)

    return summary


# ─────────────────────────────────────────────────────────────
# CELERY TASK WRAPPERS (Decorated when Celery is available)
# ─────────────────────────────────────────────────────────────
celery_app = get_celery_app()

if celery_app is not None:

    @celery_app.task(
        bind=True,
        max_retries=3,
        name="schemasense.tasks.execute_agent_run",
    )
    def execute_agent_run_task(
        self: Any,
        run_id: str,
        tenant_id: str,
        user_id: str,
        connection_id: str,
        goal: str,
        user_roles: list[str] | None = None,
        context: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Celery worker task with bounded retries and exponential backoff."""
        try:
            record_queue_task(task_name="execute_agent_run", status="running")
            res = run_agent_lifecycle_core(
                run_id=run_id,
                tenant_id=tenant_id,
                user_id=user_id,
                connection_id=connection_id,
                goal=goal,
                user_roles=user_roles,
                context=context,
                idempotency_key=idempotency_key,
            )
            record_queue_task(task_name="execute_agent_run", status="success")
            return res
        except Exception as exc:  # noqa: BLE001
            record_queue_task(task_name="execute_agent_run", status="failure")
            logger.exception("Error executing agent run task %s: %s", run_id, exc)
            if self.request.retries < self.max_retries:
                countdown = 2**self.request.retries
                raise self.retry(exc=exc, countdown=countdown) from exc
            raise

    @celery_app.task(
        bind=True,
        max_retries=3,
        name="schemasense.tasks.resume_agent_run",
    )
    def execute_agent_resume_task(
        self: Any,
        run_id: str,
        tenant_id: str,
        action: str,
        actor: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Celery worker task for resuming an approved/rejected agent run."""
        try:
            record_queue_task(task_name="resume_agent_run", status="running")
            res = resume_agent_lifecycle_core(
                run_id=run_id,
                tenant_id=tenant_id,
                action=action,
                actor=actor,
                reason=reason,
            )
            record_queue_task(task_name="resume_agent_run", status="success")
            return res
        except Exception as exc:  # noqa: BLE001
            record_queue_task(task_name="resume_agent_run", status="failure")
            logger.exception("Error resuming agent run task %s: %s", run_id, exc)
            if self.request.retries < self.max_retries:
                countdown = 2**self.request.retries
                raise self.retry(exc=exc, countdown=countdown) from exc
            raise

    @celery_app.task(
        bind=True,
        max_retries=3,
        name="schemasense.tasks.execute_profiling",
    )
    def execute_profiling_task(
        self: Any,
        connection_id: str,
        tenant_id: str,
        user_id: str,
        table_names: list[str] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Celery worker task for async schema profiling."""
        try:
            record_queue_task(task_name="execute_profiling", status="running")
            res = run_profiling_core(
                connection_id=connection_id,
                tenant_id=tenant_id,
                user_id=user_id,
                table_names=table_names,
                idempotency_key=idempotency_key,
            )
            record_queue_task(task_name="execute_profiling", status="success")
            return res
        except Exception as exc:  # noqa: BLE001
            record_queue_task(task_name="execute_profiling", status="failure")
            logger.exception(
                "Error executing profiling task for %s: %s", connection_id, exc
            )
            if self.request.retries < self.max_retries:
                countdown = 2**self.request.retries
                raise self.retry(exc=exc, countdown=countdown) from exc
            raise
else:
    execute_agent_run_task = None  # type: ignore[assignment]
    execute_agent_resume_task = None  # type: ignore[assignment]
    execute_profiling_task = None  # type: ignore[assignment]
