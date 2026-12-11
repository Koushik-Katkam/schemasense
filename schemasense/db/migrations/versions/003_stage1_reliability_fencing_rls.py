"""003 Stage 1 Reliability, Worker Fencing, Plan Approvals & PostgreSQL RLS.

Revision ID: 003_stage1_reliability_fencing_rls
Revises: 002_identity_and_connectors
Create Date: 2026-12-11 12:15:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "003_stage1_reliability_fencing_rls"
down_revision = "002_identity_and_connectors"
branch_labels = None
depends_on = None

_TENANT_RLS_TABLES: tuple[str, ...] = (
    "users",
    "api_keys",
    "connection_references",
    "agent_runs",
    "audit_events",
    "outbox_events",
    "agent_events",
    "idempotency_records",
    "proposed_plans",
    "profiling_jobs",
    "ai_egress_policies",
)


def upgrade() -> None:
    # 1. Expand agent_runs with worker lease, fencing, plan, and execution mode columns
    op.add_column(
        "agent_runs",
        sa.Column("lease_owner", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "agent_runs",
        sa.Column("lease_expires_at", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "agent_runs",
        sa.Column("lease_heartbeat_at", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "agent_runs",
        sa.Column(
            "lease_fencing_token",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "agent_runs",
        sa.Column("plan_version", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "agent_runs",
        sa.Column("step_seq", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "agent_runs",
        sa.Column("final_response", sa.JSON(), nullable=True),
    )
    op.add_column(
        "agent_runs",
        sa.Column(
            "execution_mode",
            sa.String(length=16),
            nullable=False,
            server_default="simple",
        ),
    )
    op.create_index("ix_agent_runs_lease_owner", "agent_runs", ["lease_owner"])

    # 2. Transactional outbox_events
    op.create_table(
        "outbox_events",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=64),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("aggregate_type", sa.String(length=64), nullable=False),
        sa.Column("aggregate_id", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default="pending"
        ),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("published_at", sa.String(length=64), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_outbox_events_tenant_id", "outbox_events", ["tenant_id"])
    op.create_index("ix_outbox_events_aggregate_id", "outbox_events", ["aggregate_id"])
    op.create_index(
        "ix_outbox_events_idempotency_key", "outbox_events", ["idempotency_key"]
    )
    op.create_index("ix_outbox_events_status", "outbox_events", ["status"])
    op.create_index(
        "ix_outbox_events_status_created",
        "outbox_events",
        ["status", "created_at"],
    )

    # 3. Sequenced fenced SSE events
    op.create_table(
        "agent_events",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "run_id",
            sa.String(length=64),
            sa.ForeignKey("agent_runs.run_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "tenant_id",
            sa.String(length=64),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("fencing_token", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("emitted_at", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("run_id", "seq", name="uq_agent_events_run_seq"),
    )
    op.create_index("ix_agent_events_run_id", "agent_events", ["run_id"])
    op.create_index("ix_agent_events_tenant_id", "agent_events", ["tenant_id"])

    # 4. Idempotent result ledger
    op.create_table(
        "idempotency_records",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=64),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=True),
        sa.Column("step_seq", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("plan_version", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("fencing_token", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default="completed"
        ),
        sa.Column("result_payload", sa.JSON(), nullable=False),
        sa.Column("expires_at", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            "step_seq",
            "plan_version",
            name="uq_idempotency_scope",
        ),
    )
    op.create_index(
        "ix_idempotency_records_tenant_id", "idempotency_records", ["tenant_id"]
    )
    op.create_index(
        "ix_idempotency_records_idempotency_key",
        "idempotency_records",
        ["idempotency_key"],
    )
    op.create_index("ix_idempotency_records_run_id", "idempotency_records", ["run_id"])

    # 5. Immutable plan-bound approvals
    op.create_table(
        "proposed_plans",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "run_id",
            sa.String(length=64),
            sa.ForeignKey("agent_runs.run_id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column(
            "tenant_id",
            sa.String(length=64),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("connection_id", sa.String(length=64), nullable=False),
        sa.Column("plan_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("requester_user_id", sa.String(length=64), nullable=False),
        sa.Column("reviewer_user_id", sa.String(length=64), nullable=True),
        sa.Column(
            "approval_status",
            sa.String(length=32),
            nullable=False,
            server_default="pending",
        ),
        sa.Column("sql_text", sa.Text(), nullable=False),
        sa.Column("sql_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "dialect", sa.String(length=32), nullable=False, server_default="postgres"
        ),
        sa.Column("allowed_tables", sa.JSON(), nullable=False),
        sa.Column("target_tables", sa.JSON(), nullable=False),
        sa.Column("max_rows", sa.Integer(), nullable=False, server_default="100"),
        sa.Column("timeout_sec", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("catalog_snapshot_id", sa.String(length=64), nullable=True),
        sa.Column("gate_reason", sa.Text(), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=True),
        sa.Column("fencing_token", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("expires_at", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.String(length=64), nullable=True),
        sa.Column("executed_at", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "run_id", "plan_version", name="uq_proposed_plan_run_version"
        ),
    )
    op.create_index("ix_proposed_plans_run_id", "proposed_plans", ["run_id"])
    op.create_index("ix_proposed_plans_tenant_id", "proposed_plans", ["tenant_id"])
    op.create_index(
        "ix_proposed_plans_connection_id", "proposed_plans", ["connection_id"]
    )
    op.create_index(
        "ix_proposed_plans_requester_user_id",
        "proposed_plans",
        ["requester_user_id"],
    )
    op.create_index(
        "ix_proposed_plans_approval_status", "proposed_plans", ["approval_status"]
    )
    op.create_index("ix_proposed_plans_sql_digest", "proposed_plans", ["sql_digest"])

    # 6. Fenced asynchronous profiling jobs
    op.create_table(
        "profiling_jobs",
        sa.Column("job_id", sa.String(length=64), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=64),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("user_id", sa.String(length=64), nullable=True),
        sa.Column("connection_id", sa.String(length=64), nullable=False),
        sa.Column("table_names", sa.JSON(), nullable=False),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default="pending"
        ),
        sa.Column("lease_owner", sa.String(length=128), nullable=True),
        sa.Column("lease_expires_at", sa.String(length=64), nullable=True),
        sa.Column("lease_heartbeat_at", sa.String(length=64), nullable=True),
        sa.Column(
            "lease_fencing_token",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("result_payload", sa.JSON(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_profiling_jobs_tenant_id", "profiling_jobs", ["tenant_id"])
    op.create_index(
        "ix_profiling_jobs_connection_id", "profiling_jobs", ["connection_id"]
    )
    op.create_index("ix_profiling_jobs_status", "profiling_jobs", ["status"])
    op.create_index("ix_profiling_jobs_lease_owner", "profiling_jobs", ["lease_owner"])
    op.create_index(
        "ix_profiling_jobs_idempotency_key", "profiling_jobs", ["idempotency_key"]
    )

    # 7. Default-deny tenant AI egress policies
    op.create_table(
        "ai_egress_policies",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=64),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "allow_schema_metadata",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "allow_sql_queries",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "allow_rule_documents",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "allow_pii_classifications",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "allow_sampled_values",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column("allowed_providers", sa.JSON(), nullable=False),
        sa.Column(
            "redact_identifiers",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column(
            "local_only",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column("updated_by_user_id", sa.String(length=64), nullable=True),
        sa.Column("authorized_at", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_ai_egress_policies_tenant_id",
        "ai_egress_policies",
        ["tenant_id"],
        unique=True,
    )

    # 8. Enable default-deny pool-safe Row-Level Security on PostgreSQL
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in _TENANT_RLS_TABLES:
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(
                f"CREATE POLICY {table}_tenant_isolation ON {table} "
                "USING ("
                "NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL "
                "AND tenant_id = current_setting('app.tenant_id', true)"
                ") "
                "WITH CHECK ("
                "NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL "
                "AND tenant_id = current_setting('app.tenant_id', true)"
                ")"
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in reversed(_TENANT_RLS_TABLES):
            op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table}")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")

    op.drop_index("ix_ai_egress_policies_tenant_id", table_name="ai_egress_policies")
    op.drop_table("ai_egress_policies")

    op.drop_index("ix_profiling_jobs_idempotency_key", table_name="profiling_jobs")
    op.drop_index("ix_profiling_jobs_lease_owner", table_name="profiling_jobs")
    op.drop_index("ix_profiling_jobs_status", table_name="profiling_jobs")
    op.drop_index("ix_profiling_jobs_connection_id", table_name="profiling_jobs")
    op.drop_index("ix_profiling_jobs_tenant_id", table_name="profiling_jobs")
    op.drop_table("profiling_jobs")

    op.drop_index("ix_proposed_plans_sql_digest", table_name="proposed_plans")
    op.drop_index("ix_proposed_plans_approval_status", table_name="proposed_plans")
    op.drop_index("ix_proposed_plans_requester_user_id", table_name="proposed_plans")
    op.drop_index("ix_proposed_plans_connection_id", table_name="proposed_plans")
    op.drop_index("ix_proposed_plans_tenant_id", table_name="proposed_plans")
    op.drop_index("ix_proposed_plans_run_id", table_name="proposed_plans")
    op.drop_table("proposed_plans")

    op.drop_index("ix_idempotency_records_run_id", table_name="idempotency_records")
    op.drop_index(
        "ix_idempotency_records_idempotency_key", table_name="idempotency_records"
    )
    op.drop_index("ix_idempotency_records_tenant_id", table_name="idempotency_records")
    op.drop_table("idempotency_records")

    op.drop_index("ix_agent_events_tenant_id", table_name="agent_events")
    op.drop_index("ix_agent_events_run_id", table_name="agent_events")
    op.drop_table("agent_events")

    op.drop_index("ix_outbox_events_status_created", table_name="outbox_events")
    op.drop_index("ix_outbox_events_status", table_name="outbox_events")
    op.drop_index("ix_outbox_events_idempotency_key", table_name="outbox_events")
    op.drop_index("ix_outbox_events_aggregate_id", table_name="outbox_events")
    op.drop_index("ix_outbox_events_tenant_id", table_name="outbox_events")
    op.drop_table("outbox_events")

    op.drop_index("ix_agent_runs_lease_owner", table_name="agent_runs")
    op.drop_column("agent_runs", "execution_mode")
    op.drop_column("agent_runs", "final_response")
    op.drop_column("agent_runs", "step_seq")
    op.drop_column("agent_runs", "plan_version")
    op.drop_column("agent_runs", "lease_fencing_token")
    op.drop_column("agent_runs", "lease_heartbeat_at")
    op.drop_column("agent_runs", "lease_expires_at")
    op.drop_column("agent_runs", "lease_owner")
