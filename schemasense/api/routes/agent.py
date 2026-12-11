"""FastAPI routes for Agent lifecycle management, approval gating, and sequenced SSE streaming."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from fastapi.responses import StreamingResponse

from schemasense.agent import (
    ApprovalAction,
    ApprovalExpiredError,
    ApprovalPolicyError,
    PlanTamperingError,
    decide_proposed_plan,
    get_agent_run_state,
)
from schemasense.api.auth import get_current_identity
from schemasense.api.policy import (
    enforce_resource_access,
    has_action_permission,
)
from schemasense.api.schemas import (
    AgentRunCreateRequest,
    AgentRunDetailResponse,
    AgentRunSummaryResponse,
    AsyncProfilingRequest,
    AuthenticatedIdentity,
    HumanApprovalActionRequest,
    ProfilingTaskResponse,
)
from schemasense.config import get_platform_config, resolve_connection_reference
from schemasense.events import CursorExpiredError, get_event_store
from schemasense.tasks import QueueUnavailableError, TaskDispatcher

logger = logging.getLogger("schemasense.api.routes.agent")

router = APIRouter(prefix="/agent", tags=["Agent Orchestration"])


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@router.post(
    "/runs",
    response_model=AgentRunSummaryResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Initiate Agent Lifecycle Run",
)
async def create_agent_run(
    request: AgentRunCreateRequest,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
) -> AgentRunSummaryResponse:
    """Initiates an agent execution run with verified server-side identity and connection resolution.

    Client-provided identity fields are completely ignored; user_id, tenant_id,
    and roles are derived strictly from the cryptographic auth context.
    """
    # 1. Enforce role + tenant-scoped connection authorization (default-deny)
    enforce_resource_access(
        identity,
        action="runs:create",
        resource_tenant_id=identity.tenant_id,
    )
    try:
        resolve_connection_reference(
            request.connection_id,
            requesting_tenant_id=identity.tenant_id,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connection reference '{request.connection_id}' not found.",
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    run_id = f"run_{uuid.uuid4().hex[:12]}"
    now = _utc_now_iso()
    idempotency_key = request.parameters.get("idempotency_key")
    cfg = get_platform_config()

    outbox_id: str | None = None
    if cfg.platform_db_url:
        try:
            from schemasense.db.models import (
                AgentRunRecord,
                ConnectionReference,
                Tenant,
            )
            from schemasense.db.session import (
                apply_tenant_rls_context,
                get_session_factory,
            )
            from schemasense.tasks.fencing import enqueue_outbox_event

            with get_session_factory(pool_role="api")() as session:
                apply_tenant_rls_context(session, identity.tenant_id)
                if (
                    session.get(Tenant, identity.tenant_id) is not None
                    and session.get(ConnectionReference, request.connection_id)
                    is not None
                ):
                    run_row = AgentRunRecord(
                        run_id=run_id,
                        tenant_id=identity.tenant_id,
                        user_id=identity.user_id,
                        connection_id=request.connection_id,
                        prompt=request.prompt,
                        status="pending",
                        current_state="receive",
                        execution_mode=cfg.mode,
                    )
                    session.add(run_row)
                    outbox_row = enqueue_outbox_event(
                        session,
                        tenant_id=identity.tenant_id,
                        aggregate_type="agent_run",
                        aggregate_id=run_id,
                        event_type="dispatch_agent_run",
                        payload={
                            "run_id": run_id,
                            "connection_id": request.connection_id,
                        },
                        idempotency_key=idempotency_key,
                    )
                    outbox_id = outbox_row.id
                    session.commit()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Transactional outbox staging skipped: %s", exc)

    # 2. Dispatch task via Dual-Mode task dispatcher
    try:
        TaskDispatcher.dispatch_agent_run(
            run_id=run_id,
            tenant_id=identity.tenant_id,
            user_id=identity.user_id,
            connection_id=request.connection_id,
            goal=request.prompt,
            user_roles=identity.roles,
            context=request.parameters,
            idempotency_key=idempotency_key,
        )
    except QueueUnavailableError as exc:
        if outbox_id and cfg.platform_db_url:
            try:
                from schemasense.db.session import (
                    apply_tenant_rls_context,
                    get_session_factory,
                )
                from schemasense.tasks.fencing import mark_outbox_failed

                with get_session_factory(pool_role="api")() as session:
                    apply_tenant_rls_context(session, identity.tenant_id)
                    mark_outbox_failed(session, outbox_id, str(exc))
                    session.commit()
            except Exception:  # noqa: BLE001
                pass
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    if outbox_id and cfg.platform_db_url:
        try:
            from schemasense.db.session import (
                apply_tenant_rls_context,
                get_session_factory,
            )
            from schemasense.tasks.fencing import mark_outbox_published

            with get_session_factory(pool_role="api")() as session:
                apply_tenant_rls_context(session, identity.tenant_id)
                mark_outbox_published(session, outbox_id)
                session.commit()
        except Exception:  # noqa: BLE001
            pass

    return AgentRunSummaryResponse(
        run_id=run_id,
        tenant_id=identity.tenant_id,
        user_id=identity.user_id,
        connection_id=request.connection_id,
        current_state="receive",
        created_at=now,
        updated_at=now,
        event_stream_url=f"/api/v1/agent/runs/{run_id}/events",
    )


@router.get(
    "/runs/{run_id}",
    response_model=AgentRunDetailResponse,
    summary="Get Agent Run State",
)
async def get_agent_run(
    run_id: str,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
) -> AgentRunDetailResponse:
    """Retrieves full execution details and state transitions for a run."""
    state = get_agent_run_state(run_id)
    if state is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent run '{run_id}' not found.",
        )

    # Cross-tenant isolation + role verification (strict tenant boundary)
    enforce_resource_access(
        identity,
        action="runs:read",
        resource_tenant_id=state.tenant_id,
    )

    now = _utc_now_iso()
    return AgentRunDetailResponse(
        run_id=state.run_id,
        tenant_id=state.tenant_id,
        user_id=state.user_id,
        connection_id=state.connection_id,
        goal=state.goal,
        current_state=state.current_state.value,
        state_history=state.state_history,
        requires_approval=state.requires_approval,
        approval_status=state.approval_status.value,
        approval_gate_reason=state.approval_gate_reason,
        approval_decision_by=state.approval_decision_by,
        plan_id=state.plan_id,
        plan_version=state.plan_version,
        sql_digest=state.sql_digest,
        fencing_token=state.fencing_token,
        confidence_score=state.confidence_score,
        generated_sql=state.generated_sql,
        tool_results=[r.model_dump() for r in state.tool_results],
        final_response=state.final_response,
        error=state.error,
        is_terminal=state.is_terminal,
        event_stream_url=f"/api/v1/agent/runs/{run_id}/events",
        created_at=now,
        updated_at=now,
    )


@router.post(
    "/runs/{run_id}/approval",
    response_model=AgentRunDetailResponse,
    summary="Submit Human Approval Decision",
)
async def submit_approval_decision(
    run_id: str,
    request: HumanApprovalActionRequest,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
) -> AgentRunDetailResponse:
    """Processes a human approval decision (APPROVE, REJECT, CANCEL, EXPIRE) on a gated run."""
    # Enforce role-based permission: only analysts or admins can decide
    if not has_action_permission(identity, "runs:approve"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Only analysts or admins are authorized to grant or reject execution approvals.",
        )

    state = get_agent_run_state(run_id)
    if state is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent run '{run_id}' not found.",
        )

    # Strict cross-tenant isolation
    enforce_resource_access(
        identity,
        action="runs:approve",
        resource_tenant_id=state.tenant_id,
    )

    action_enum = ApprovalAction(request.action)
    if state.plan_id:
        try:
            decide_proposed_plan(
                state.plan_id,
                action=action_enum.value,
                reviewer_user_id=identity.user_id,
                tenant_id=state.tenant_id,
                comment=request.comment,
                expected_sql_digest=state.sql_digest,
                by_run_id=False,
            )
        except ApprovalPolicyError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(exc),
            ) from exc
        except ApprovalExpiredError as exc:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail=str(exc),
            ) from exc
        except PlanTamperingError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
    elif (
        get_platform_config().is_advanced_mode and action_enum == ApprovalAction.APPROVE
    ):
        if identity.user_id == state.user_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Enterprise approval policy violation: requester cannot approve their own execution plan.",
            )

    event_store = get_event_store()
    event_store.record_event(
        run_id=run_id,
        event_type="approval_decision",
        data={
            "action": request.action,
            "decision_by": identity.user_id,
            "reason": request.comment,
            "plan_id": state.plan_id,
        },
        tenant_id=state.tenant_id,
    )

    try:
        TaskDispatcher.dispatch_agent_resume(
            run_id=run_id,
            tenant_id=state.tenant_id,
            action=action_enum.value,
            actor=identity.user_id,
            reason=request.comment,
        )
    except QueueUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    resumed_state = get_agent_run_state(run_id) or state

    now = _utc_now_iso()
    return AgentRunDetailResponse(
        run_id=resumed_state.run_id,
        tenant_id=resumed_state.tenant_id,
        user_id=resumed_state.user_id,
        connection_id=resumed_state.connection_id,
        goal=resumed_state.goal,
        current_state=resumed_state.current_state.value,
        state_history=resumed_state.state_history,
        requires_approval=resumed_state.requires_approval,
        approval_status=resumed_state.approval_status.value,
        approval_gate_reason=resumed_state.approval_gate_reason,
        approval_decision_by=resumed_state.approval_decision_by,
        plan_id=resumed_state.plan_id,
        plan_version=resumed_state.plan_version,
        sql_digest=resumed_state.sql_digest,
        fencing_token=resumed_state.fencing_token,
        confidence_score=resumed_state.confidence_score,
        generated_sql=resumed_state.generated_sql,
        tool_results=[r.model_dump() for r in resumed_state.tool_results],
        final_response=resumed_state.final_response,
        error=resumed_state.error,
        is_terminal=resumed_state.is_terminal,
        event_stream_url=f"/api/v1/agent/runs/{run_id}/events",
        created_at=now,
        updated_at=now,
    )


@router.get(
    "/runs/{run_id}/events",
    summary="Sequenced SSE Event Stream with Replay",
)
async def stream_agent_events(
    run_id: str,
    last_event_id_header: str | None = Header(None, alias="Last-Event-ID"),
    last_event_id_query: int = Query(0, alias="last_event_id"),
    identity: AuthenticatedIdentity = Depends(get_current_identity),
) -> StreamingResponse:
    """Streams sequenced Server-Sent Events with reconnection replay support.

    If Last-Event-ID header (or query param) is present, replays all missed events
    before streaming live progress frames.
    """
    # Parse last event ID (header takes precedence)
    since_id = 0
    if last_event_id_header and last_event_id_header.isdigit():
        since_id = int(last_event_id_header)
    elif last_event_id_query > 0:
        since_id = last_event_id_query

    event_store = get_event_store()

    # Resolve owning tenant for strict authorization before opening SSE stream
    run_tenant_id: str | None = None
    state = get_agent_run_state(run_id)
    if state is not None:
        run_tenant_id = state.tenant_id
    else:
        run_tenant_id = event_store.get_run_tenant(run_id)
        existing_events = event_store.get_events(run_id)
        if run_tenant_id is None:
            for ev in existing_events:
                ev_tenant = (
                    ev.data.get("tenant_id") if isinstance(ev.data, dict) else None
                )
                if ev_tenant:
                    run_tenant_id = str(ev_tenant)
                    break
        if run_tenant_id is None:
            from schemasense.config import get_platform_config

            if get_platform_config().platform_db_url:
                try:
                    from schemasense.db.models import AgentRunRecord
                    from schemasense.db.session import get_session_factory

                    with get_session_factory()() as session:
                        rec = session.get(AgentRunRecord, run_id)
                        if rec is not None:
                            run_tenant_id = rec.tenant_id
                except Exception:  # noqa: BLE001
                    pass

        if run_tenant_id is None and not existing_events:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Agent run '{run_id}' not found.",
            )

    if not run_tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: Run tenant ownership could not be verified.",
        )

    enforce_resource_access(
        identity,
        action="runs:stream",
        resource_tenant_id=run_tenant_id,
    )

    if since_id > 0 and event_store.is_cursor_expired(run_id, since_id):
        earliest = event_store.get_earliest_event_id(run_id)
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail=(
                f"Event cursor {since_id} expired beyond retention window for run '{run_id}'. "
                f"Earliest available event_id is {earliest}; resync via GET /api/v1/agent/runs/{run_id}."
            ),
        )

    try:
        stream = event_store.subscribe(run_id=run_id, since_id=since_id)
    except CursorExpiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail=str(exc),
        ) from exc

    return StreamingResponse(
        stream,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post(
    "/profiling",
    response_model=ProfilingTaskResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Initiate Asynchronous Schema Profiling",
)
async def create_profiling_task(
    request: AsyncProfilingRequest,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
) -> ProfilingTaskResponse:
    """Dispatches background schema profiling and quality inspection."""
    # Enforce role + tenant-scoped connection authorization
    enforce_resource_access(
        identity,
        action="profiling:create",
        resource_tenant_id=identity.tenant_id,
    )
    try:
        resolve_connection_reference(
            request.connection_id,
            requesting_tenant_id=identity.tenant_id,
        )
    except (KeyError, PermissionError) as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    try:
        task_id = TaskDispatcher.dispatch_profiling(
            connection_id=request.connection_id,
            tenant_id=identity.tenant_id,
            user_id=identity.user_id,
            table_names=request.table_names,
            idempotency_key=request.idempotency_key,
        )
    except QueueUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    return ProfilingTaskResponse(
        task_id=task_id,
        connection_id=request.connection_id,
        tenant_id=identity.tenant_id,
        status="completed" if task_id.startswith("sync_") else "queued",
        table_count=len(request.table_names) if request.table_names else 0,
        message="Profiling job accepted and processed.",
    )
