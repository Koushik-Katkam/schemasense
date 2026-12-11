"""Asynchronous task execution and distributed Celery orchestration for SchemaSense 2.0."""

from __future__ import annotations

from schemasense.tasks.celery_app import get_celery_app, is_celery_available
from schemasense.tasks.dispatcher import QueueUnavailableError, TaskDispatcher
from schemasense.tasks.fencing import (
    FencingViolationError,
    LeaseAcquisitionError,
    acquire_profiling_lease,
    acquire_run_lease,
    assert_run_fencing,
    claim_pending_outbox_events,
    clear_memory_fencing_tokens,
    enqueue_outbox_event,
    fenced_complete_profiling_job,
    fenced_update_agent_run,
    get_durable_idempotent_result,
    mark_outbox_failed,
    mark_outbox_published,
    recover_stale_profiling_leases,
    recover_stale_run_leases,
    renew_run_lease,
    store_durable_idempotent_result,
)
from schemasense.tasks.tasks import (
    clear_idempotency_cache,
    is_idempotent,
    run_agent_lifecycle_core,
    run_profiling_core,
)

__all__ = [
    "FencingViolationError",
    "LeaseAcquisitionError",
    "QueueUnavailableError",
    "TaskDispatcher",
    "acquire_profiling_lease",
    "acquire_run_lease",
    "assert_run_fencing",
    "claim_pending_outbox_events",
    "clear_idempotency_cache",
    "clear_memory_fencing_tokens",
    "enqueue_outbox_event",
    "fenced_complete_profiling_job",
    "fenced_update_agent_run",
    "get_celery_app",
    "get_durable_idempotent_result",
    "is_celery_available",
    "is_idempotent",
    "mark_outbox_failed",
    "mark_outbox_published",
    "recover_stale_profiling_leases",
    "recover_stale_run_leases",
    "renew_run_lease",
    "run_agent_lifecycle_core",
    "run_profiling_core",
    "store_durable_idempotent_result",
]
