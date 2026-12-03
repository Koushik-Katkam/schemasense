"""002 Trusted Identity and Connector Enrollment.

Revision ID: 002_trusted_identity_and_connectors
Revises: 001_initial_platform_schema
Create Date: 2026-12-03 18:55:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "002_trusted_identity_and_connectors"
down_revision = "001_initial_platform_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. API Key metadata, scopes, and usage audit
    op.add_column(
        "api_keys",
        sa.Column(
            "name",
            sa.String(length=128),
            nullable=False,
            server_default="service-key",
        ),
    )
    op.add_column(
        "api_keys",
        sa.Column("scopes", sa.JSON(), nullable=False, server_default="[]"),
    )
    op.add_column(
        "api_keys",
        sa.Column("last_used_at", sa.String(length=64), nullable=True),
    )

    # 2. Connector enrollment metadata, TLS/egress config, verification & rotation
    op.add_column(
        "connection_references",
        sa.Column("host", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "connection_references",
        sa.Column("port", sa.Integer(), nullable=True),
    )
    op.add_column(
        "connection_references",
        sa.Column("database_name", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "connection_references",
        sa.Column(
            "ssl_mode",
            sa.String(length=32),
            nullable=False,
            server_default="prefer",
        ),
    )
    op.add_column(
        "connection_references",
        sa.Column("tls_ca_cert_ref", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "connection_references",
        sa.Column("allowed_tables", sa.JSON(), nullable=False, server_default="[]"),
    )
    op.add_column(
        "connection_references",
        sa.Column(
            "is_read_only_verified",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.add_column(
        "connection_references",
        sa.Column("verified_db_user", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "connection_references",
        sa.Column("last_verified_at", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "connection_references",
        sa.Column(
            "key_version",
            sa.Integer(),
            nullable=False,
            server_default="1",
        ),
    )
    op.add_column(
        "connection_references",
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
    )


def downgrade() -> None:
    op.drop_column("connection_references", "is_active")
    op.drop_column("connection_references", "key_version")
    op.drop_column("connection_references", "last_verified_at")
    op.drop_column("connection_references", "verified_db_user")
    op.drop_column("connection_references", "is_read_only_verified")
    op.drop_column("connection_references", "allowed_tables")
    op.drop_column("connection_references", "tls_ca_cert_ref")
    op.drop_column("connection_references", "ssl_mode")
    op.drop_column("connection_references", "database_name")
    op.drop_column("connection_references", "port")
    op.drop_column("connection_references", "host")

    op.drop_column("api_keys", "last_used_at")
    op.drop_column("api_keys", "scopes")
    op.drop_column("api_keys", "name")
