"""Platform State Relational Models for SchemaSense 2.0 (Advanced Mode).

Defines entities for Tenants, Users, API Keys, Secure Connection References,
Agent Execution Runs, Privacy-Safe Audit Trails, and Capability Benchmarks.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from schemasense.db.base import Base, TenantScopedMixin, TimestampMixin, generate_uuid


class Tenant(Base, TimestampMixin):
    """Multi-tenant boundary for organizations or customer workspaces."""

    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=generate_uuid)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    slug: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    users: Mapped[list[User]] = relationship(
        "User", back_populates="tenant", cascade="all, delete-orphan"
    )
    connections: Mapped[list[ConnectionReference]] = relationship(
        "ConnectionReference", back_populates="tenant", cascade="all, delete-orphan"
    )
    agent_runs: Mapped[list[AgentRunRecord]] = relationship(
        "AgentRunRecord", back_populates="tenant", cascade="all, delete-orphan"
    )
    proposed_plans: Mapped[list[ProposedPlanRecord]] = relationship(
        "ProposedPlanRecord", back_populates="tenant", cascade="all, delete-orphan"
    )
    profiling_jobs: Mapped[list[ProfilingJobRecord]] = relationship(
        "ProfilingJobRecord", back_populates="tenant", cascade="all, delete-orphan"
    )
    ai_egress_policy: Mapped[AiEgressPolicyRecord | None] = relationship(
        "AiEgressPolicyRecord",
        back_populates="tenant",
        cascade="all, delete-orphan",
        uselist=False,
    )


class User(Base, TenantScopedMixin, TimestampMixin):
    """Authenticated user entity within a specific tenant organization."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=generate_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    email: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    hashed_password: Mapped[str | None] = mapped_column(String(255), nullable=True)
    roles: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    tenant: Mapped[Tenant] = relationship("Tenant", back_populates="users")
    api_keys: Mapped[list[ApiKey]] = relationship(
        "ApiKey", back_populates="user", cascade="all, delete-orphan"
    )
    agent_runs: Mapped[list[AgentRunRecord]] = relationship(
        "AgentRunRecord", back_populates="user"
    )


class ApiKey(Base, TenantScopedMixin, TimestampMixin):
    """Hashed API keys for programmatic service-to-service access."""

    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=generate_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    user_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    key_prefix: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    hashed_secret: Mapped[str] = mapped_column(String(255), nullable=False)
    name: Mapped[str] = mapped_column(
        String(128), default="service-key", nullable=False
    )
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    last_used_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    user: Mapped[User] = relationship("User", back_populates="api_keys")


class ConnectionReference(Base, TenantScopedMixin, TimestampMixin):
    """Secure database connection pointer.

    Strictly satisfies Master Security Requirement Item 7:
    Never persists plain-text credentials, passwords, or raw URIs.
    """

    __tablename__ = "connection_references"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True
    )  # e.g., "conn_prod_analytics"
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    dialect: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # "postgres", "mysql", "sqlite"
    encrypted_uri: Mapped[str] = mapped_column(Text, nullable=False)
    vault_pointer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    database_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ssl_mode: Mapped[str] = mapped_column(String(32), default="prefer", nullable=False)
    tls_ca_cert_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    allowed_tables: Mapped[list[str]] = mapped_column(
        JSON, default=list, nullable=False
    )
    is_read_only_verified: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    verified_db_user: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_verified_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    tenant: Mapped[Tenant] = relationship("Tenant", back_populates="connections")
    agent_runs: Mapped[list[AgentRunRecord]] = relationship(
        "AgentRunRecord", back_populates="connection"
    )


class AgentRunRecord(Base, TenantScopedMixin, TimestampMixin):
    """Authoritative execution record for an AI agent intelligence run."""

    __tablename__ = "agent_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    connection_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("connection_references.id", ondelete="CASCADE"),
        nullable=False,
    )
    prompt: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="pending", index=True, nullable=False
    )  # "pending", "running", "awaiting_approval", "completed", "failed", "cancelled"
    current_state: Mapped[str] = mapped_column(
        String(32), default="receive", nullable=False
    )  # 12-state lifecycle step
    confidence_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    generated_sql: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )
    lease_expires_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_heartbeat_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_fencing_token: Mapped[int] = mapped_column(
        BigInteger, default=0, nullable=False
    )
    plan_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    step_seq: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    final_response: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    execution_mode: Mapped[str] = mapped_column(
        String(16), default="simple", nullable=False
    )

    tenant: Mapped[Tenant] = relationship("Tenant", back_populates="agent_runs")
    user: Mapped[User | None] = relationship("User", back_populates="agent_runs")
    connection: Mapped[ConnectionReference] = relationship(
        "ConnectionReference", back_populates="agent_runs"
    )
    audit_events: Mapped[list[AuditEventRecord]] = relationship(
        "AuditEventRecord", back_populates="agent_run", cascade="all, delete-orphan"
    )
    stream_events: Mapped[list[AgentEventRecord]] = relationship(
        "AgentEventRecord", back_populates="agent_run", cascade="all, delete-orphan"
    )
    proposed_plans: Mapped[list[ProposedPlanRecord]] = relationship(
        "ProposedPlanRecord", back_populates="agent_run", cascade="all, delete-orphan"
    )


class AuditEventRecord(Base, TenantScopedMixin, TimestampMixin):
    """Tamper-evident, privacy-preserving audit log of agent and security actions.

    Satisfies Master Requirement Item 18:
    Guaranteed sanitized: strictly excludes raw customer data, credentials, and plaintext SQL.
    """

    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=generate_uuid)
    run_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("agent_runs.run_id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    user_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    actor: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # "user", "agent", "system"
    event_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # "SECURITY", "LIFECYCLE", "TOOL"
    sanitized_details: Mapped[dict[str, Any]] = mapped_column(
        JSON, default=dict, nullable=False
    )

    agent_run: Mapped[AgentRunRecord | None] = relationship(
        "AgentRunRecord", back_populates="audit_events"
    )


class BenchmarkEvaluationRecord(Base, TimestampMixin):
    """Standardized AI Agent Capability Evaluation & Benchmarking compliance register.

    Directly implements the ai-agent-evaluation-benchmarking skill specification.
    """

    __tablename__ = "benchmark_evaluations"

    benchmark_run_id: Mapped[str] = mapped_column(
        String(64), primary_key=True
    )  # e.g., "BENCH-001"
    agent_model: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    suite_domain: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    tasks_evaluated: Mapped[int] = mapped_column(Integer, nullable=False)
    pass_rate: Mapped[float] = mapped_column(Float, nullable=False)
    tool_hallucination_rate: Mapped[float] = mapped_column(Float, nullable=False)
    avg_tokens_per_task: Mapped[int] = mapped_column(Integer, nullable=False)
    cost_per_solved_task: Mapped[float] = mapped_column(Float, nullable=False)
    regression_verdict: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # "Superior", "Parity Baseline", "Regression Failure"
    evaluation_lead: Mapped[str] = mapped_column(String(64), nullable=False)


class OutboxEventRecord(Base, TenantScopedMixin, TimestampMixin):
    """Transactional outbox record guaranteeing reliable asynchronous dispatch."""

    __tablename__ = "outbox_events"
    __table_args__ = (Index("ix_outbox_events_status_created", "status", "created_at"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=generate_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    aggregate_type: Mapped[str] = mapped_column(String(64), nullable=False)
    aggregate_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(
        String(128), index=True, nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(32), default="pending", index=True, nullable=False
    )  # "pending", "published", "failed"
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    published_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class AgentEventRecord(Base, TenantScopedMixin, TimestampMixin):
    """Durable, fenced, monotonically sequenced SSE event log per agent run."""

    __tablename__ = "agent_events"
    __table_args__ = (
        UniqueConstraint("run_id", "seq", name="uq_agent_events_run_seq"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=generate_uuid)
    run_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("agent_runs.run_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    fencing_token: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    emitted_at: Mapped[str] = mapped_column(String(64), nullable=False)

    agent_run: Mapped[AgentRunRecord] = relationship(
        "AgentRunRecord", back_populates="stream_events"
    )


class IdempotencyRecord(Base, TenantScopedMixin, TimestampMixin):
    """Idempotent execution result ledger keyed by tenant, key, step_seq, plan_version."""

    __tablename__ = "idempotency_records"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            "step_seq",
            "plan_version",
            name="uq_idempotency_scope",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=generate_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    idempotency_key: Mapped[str] = mapped_column(
        String(128), index=True, nullable=False
    )
    run_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    step_seq: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    plan_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    fencing_token: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    result_payload: Mapped[dict[str, Any]] = mapped_column(
        JSON, default=dict, nullable=False
    )
    expires_at: Mapped[str | None] = mapped_column(String(64), nullable=True)


class ProposedPlanRecord(Base, TenantScopedMixin, TimestampMixin):
    """Immutable, digest-verified, plan-bound SQL approval artifact."""

    __tablename__ = "proposed_plans"
    __table_args__ = (
        UniqueConstraint("run_id", "plan_version", name="uq_proposed_plan_run_version"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=generate_uuid)
    run_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("agent_runs.run_id", ondelete="CASCADE"),
        index=True,
        nullable=True,
    )
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    connection_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    plan_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    requester_user_id: Mapped[str] = mapped_column(
        String(64), index=True, nullable=False
    )
    reviewer_user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approval_status: Mapped[str] = mapped_column(
        String(32), default="pending", index=True, nullable=False
    )  # "pending", "approved", "rejected", "expired", "cancelled", "executed"
    sql_text: Mapped[str] = mapped_column(Text, nullable=False)
    sql_digest: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    dialect: Mapped[str] = mapped_column(String(32), default="postgres", nullable=False)
    allowed_tables: Mapped[list[str]] = mapped_column(
        JSON, default=list, nullable=False
    )
    target_tables: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    max_rows: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    timeout_sec: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    catalog_snapshot_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    gate_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    fencing_token: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    expires_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decided_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    executed_at: Mapped[str | None] = mapped_column(String(64), nullable=True)

    tenant: Mapped[Tenant] = relationship("Tenant", back_populates="proposed_plans")
    agent_run: Mapped[AgentRunRecord | None] = relationship(
        "AgentRunRecord", back_populates="proposed_plans"
    )


class ProfilingJobRecord(Base, TenantScopedMixin, TimestampMixin):
    """Durable, fenced record for asynchronous schema profiling jobs."""

    __tablename__ = "profiling_jobs"

    job_id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=generate_uuid
    )
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    connection_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    table_names: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="pending", index=True, nullable=False
    )  # "pending", "running", "completed", "failed", "cancelled"
    lease_owner: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )
    lease_expires_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_heartbeat_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_fencing_token: Mapped[int] = mapped_column(
        BigInteger, default=0, nullable=False
    )
    idempotency_key: Mapped[str | None] = mapped_column(
        String(128), index=True, nullable=True
    )
    result_payload: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    tenant: Mapped[Tenant] = relationship("Tenant", back_populates="profiling_jobs")


class AiEgressPolicyRecord(Base, TenantScopedMixin, TimestampMixin):
    """Default-deny tenant policy governing confidential AI data egress."""

    __tablename__ = "ai_egress_policies"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=generate_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    allow_schema_metadata: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    allow_sql_queries: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    allow_rule_documents: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    allow_pii_classifications: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    allow_sampled_values: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    allowed_providers: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["local"], nullable=False
    )
    redact_identifiers: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    local_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_by_user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    authorized_at: Mapped[str | None] = mapped_column(String(64), nullable=True)

    tenant: Mapped[Tenant] = relationship("Tenant", back_populates="ai_egress_policy")
