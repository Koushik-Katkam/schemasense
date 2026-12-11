"""SchemaSense 2.0 Platform Database Layer."""

from __future__ import annotations

from schemasense.db.base import Base
from schemasense.db.models import (
    AgentEventRecord,
    AgentRunRecord,
    AiEgressPolicyRecord,
    ApiKey,
    AuditEventRecord,
    BenchmarkEvaluationRecord,
    ConnectionReference,
    IdempotencyRecord,
    OutboxEventRecord,
    ProfilingJobRecord,
    ProposedPlanRecord,
    Tenant,
    User,
)
from schemasense.db.session import (
    apply_tenant_rls_context,
    clear_tenant_rls_context,
    create_all_tables,
    drop_all_tables,
    get_db,
    get_engine,
    get_session_factory,
    reset_db_engine,
    tenant_session,
    verify_rls_role_safety,
)

__all__ = [
    "Base",
    "Tenant",
    "User",
    "ApiKey",
    "ConnectionReference",
    "AgentRunRecord",
    "AgentEventRecord",
    "OutboxEventRecord",
    "IdempotencyRecord",
    "ProposedPlanRecord",
    "ProfilingJobRecord",
    "AiEgressPolicyRecord",
    "AuditEventRecord",
    "BenchmarkEvaluationRecord",
    "get_engine",
    "get_session_factory",
    "get_db",
    "reset_db_engine",
    "apply_tenant_rls_context",
    "clear_tenant_rls_context",
    "tenant_session",
    "verify_rls_role_safety",
    "create_all_tables",
    "drop_all_tables",
]
