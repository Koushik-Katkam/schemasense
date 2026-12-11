"""Tenant-Level Default-Deny AI Data-Egress Policy & Prompt Redaction.

Enforces strict data governance before schema metadata, SQL queries, business-rule
documents, PII classifications, or sampled values leave a tenant boundary or reach
external AI model providers.
"""

from __future__ import annotations

import re
import threading
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from schemasense.config import get_platform_config
from schemasense.db.models import AiEgressPolicyRecord, Tenant
from schemasense.telemetry import redact_sensitive_string

_MEM_AI_POLICIES: dict[str, dict[str, Any]] = {}
_MEM_POLICY_LOCK = threading.RLock()

_LOCAL_PROVIDERS: frozenset[str] = frozenset({"local", "llama_cpp"})


class AiEgressCategory(str, Enum):
    SCHEMA_METADATA = "schema_metadata"
    SQL_QUERIES = "sql_queries"
    RULE_DOCUMENTS = "rule_documents"
    PII_CLASSIFICATIONS = "pii_classifications"
    SAMPLED_VALUES = "sampled_values"


class AiEgressDeniedError(PermissionError):
    """Raised when a tenant AI egress policy blocks a provider or confidential category."""


class AiEgressPolicy(BaseModel):
    """Normalized tenant AI egress policy (default-deny across all confidential classes)."""

    tenant_id: str
    allow_schema_metadata: bool = False
    allow_sql_queries: bool = False
    allow_rule_documents: bool = False
    allow_pii_classifications: bool = False
    allow_sampled_values: bool = False
    allowed_providers: list[str] = Field(default_factory=lambda: ["local"])
    redact_identifiers: bool = True
    local_only: bool = True
    updated_by_user_id: str | None = None
    authorized_at: str | None = None


def clear_memory_ai_policies() -> None:
    """Clears in-memory tenant AI egress policies (for test isolation)."""
    with _MEM_POLICY_LOCK:
        _MEM_AI_POLICIES.clear()


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row_to_policy(row: AiEgressPolicyRecord) -> AiEgressPolicy:
    return AiEgressPolicy(
        tenant_id=row.tenant_id,
        allow_schema_metadata=bool(row.allow_schema_metadata),
        allow_sql_queries=bool(row.allow_sql_queries),
        allow_rule_documents=bool(row.allow_rule_documents),
        allow_pii_classifications=bool(row.allow_pii_classifications),
        allow_sampled_values=bool(row.allow_sampled_values),
        allowed_providers=list(row.allowed_providers or ["local"]),
        redact_identifiers=bool(row.redact_identifiers),
        local_only=bool(row.local_only),
        updated_by_user_id=row.updated_by_user_id,
        authorized_at=row.authorized_at,
    )


def get_ai_egress_policy(
    tenant_id: str,
    *,
    session: Session | None = None,
) -> AiEgressPolicy:
    """Retrieves tenant AI egress policy, returning strict default-deny if unconfigured."""
    cfg = get_platform_config()
    if session is not None or cfg.platform_db_url:
        try:
            from schemasense.db.session import (
                apply_tenant_rls_context,
                get_session_factory,
            )

            def _read(db: Session) -> AiEgressPolicy | None:
                apply_tenant_rls_context(db, tenant_id)
                row = (
                    db.execute(
                        select(AiEgressPolicyRecord).where(
                            AiEgressPolicyRecord.tenant_id == tenant_id
                        )
                    )
                    .scalars()
                    .first()
                )
                return _row_to_policy(row) if row is not None else None

            if session is not None:
                found = _read(session)
            else:
                with get_session_factory(pool_role="api")() as db:
                    found = _read(db)
            if found is not None:
                return found
        except Exception:  # noqa: BLE001
            if session is not None:
                raise

    with _MEM_POLICY_LOCK:
        raw = _MEM_AI_POLICIES.get(tenant_id)
        if raw is not None:
            return AiEgressPolicy.model_validate(raw)
    return AiEgressPolicy(tenant_id=tenant_id)


def set_ai_egress_policy(
    tenant_id: str,
    *,
    updated_by_user_id: str,
    allow_schema_metadata: bool = False,
    allow_sql_queries: bool = False,
    allow_rule_documents: bool = False,
    allow_pii_classifications: bool = False,
    allow_sampled_values: bool = False,
    allowed_providers: Sequence[str] | None = None,
    redact_identifiers: bool = True,
    local_only: bool = True,
    session: Session | None = None,
) -> AiEgressPolicy:
    """Persists an explicit, auditable tenant AI data-egress opt-in policy."""
    norm_providers = sorted(
        {
            str(p).strip().lower()
            for p in (allowed_providers or ["local"])
            if str(p).strip()
        }
    ) or ["local"]
    auth_ts = _utc_iso()
    policy = AiEgressPolicy(
        tenant_id=tenant_id,
        allow_schema_metadata=allow_schema_metadata,
        allow_sql_queries=allow_sql_queries,
        allow_rule_documents=allow_rule_documents,
        allow_pii_classifications=allow_pii_classifications,
        allow_sampled_values=allow_sampled_values,
        allowed_providers=norm_providers,
        redact_identifiers=redact_identifiers,
        local_only=local_only,
        updated_by_user_id=updated_by_user_id,
        authorized_at=auth_ts,
    )

    with _MEM_POLICY_LOCK:
        _MEM_AI_POLICIES[tenant_id] = policy.model_dump()

    cfg = get_platform_config()
    if session is not None or cfg.platform_db_url:
        try:
            from schemasense.db.session import (
                apply_tenant_rls_context,
                get_session_factory,
            )

            def _write(db: Session) -> None:
                apply_tenant_rls_context(db, tenant_id)
                if db.get(Tenant, tenant_id) is None:
                    return
                row = (
                    db.execute(
                        select(AiEgressPolicyRecord).where(
                            AiEgressPolicyRecord.tenant_id == tenant_id
                        )
                    )
                    .scalars()
                    .first()
                )
                if row is None:
                    row = AiEgressPolicyRecord(
                        id=f"aipol_{uuid.uuid4().hex[:14]}",
                        tenant_id=tenant_id,
                    )
                    db.add(row)
                row.allow_schema_metadata = policy.allow_schema_metadata
                row.allow_sql_queries = policy.allow_sql_queries
                row.allow_rule_documents = policy.allow_rule_documents
                row.allow_pii_classifications = policy.allow_pii_classifications
                row.allow_sampled_values = policy.allow_sampled_values
                row.allowed_providers = list(policy.allowed_providers)
                row.redact_identifiers = policy.redact_identifiers
                row.local_only = policy.local_only
                row.updated_by_user_id = policy.updated_by_user_id
                row.authorized_at = policy.authorized_at
                db.flush()

            if session is not None:
                _write(session)
            else:
                with get_session_factory(pool_role="api")() as db:
                    _write(db)
                    db.commit()
        except Exception:  # noqa: BLE001
            if session is not None:
                raise
    return policy


def authorize_ai_egress(
    tenant_id: str,
    *,
    provider: str,
    categories: Sequence[AiEgressCategory | str],
    session: Session | None = None,
) -> AiEgressPolicy:
    """Validates provider allowlist & data-category opt-in; fails closed on denial."""
    policy = get_ai_egress_policy(tenant_id, session=session)
    norm_provider = (provider or "").strip().lower()
    is_local_provider = norm_provider in _LOCAL_PROVIDERS

    if policy.local_only and not is_local_provider:
        raise AiEgressDeniedError(
            f"AI egress policy for tenant '{tenant_id}' enforces local-only models; "
            f"external provider '{provider}' is denied."
        )

    allowed_set = {p.strip().lower() for p in policy.allowed_providers}
    if norm_provider not in allowed_set:
        raise AiEgressDeniedError(
            f"AI provider '{provider}' is not in tenant '{tenant_id}' egress allowlist ({sorted(allowed_set)})."
        )

    category_flags = {
        AiEgressCategory.SCHEMA_METADATA.value: policy.allow_schema_metadata,
        AiEgressCategory.SQL_QUERIES.value: policy.allow_sql_queries,
        AiEgressCategory.RULE_DOCUMENTS.value: policy.allow_rule_documents,
        AiEgressCategory.PII_CLASSIFICATIONS.value: policy.allow_pii_classifications,
        AiEgressCategory.SAMPLED_VALUES.value: policy.allow_sampled_values,
    }

    denied: list[str] = []
    for raw_cat in categories:
        cat_val = (
            raw_cat.value if isinstance(raw_cat, AiEgressCategory) else str(raw_cat)
        )
        if not category_flags.get(cat_val, False):
            denied.append(cat_val)

    if denied:
        raise AiEgressDeniedError(
            f"AI egress denied for tenant '{tenant_id}' by default-deny policy: "
            f"unapproved confidential category/categories {denied}."
        )
    return policy


def redact_prompt_identifiers(
    text: str,
    *,
    table_names: Sequence[str] | None = None,
    column_names: Sequence[str] | None = None,
) -> str:
    """Redacts sensitive credentials and optional schema identifiers prior to AI egress."""
    clean = redact_sensitive_string(text or "")
    for idx, tbl in enumerate(
        sorted({t for t in (table_names or []) if t}, key=len, reverse=True), 1
    ):
        clean = re.sub(rf"\b{re.escape(tbl)}\b", f"TABLE_{idx}", clean)
    for idx, col in enumerate(
        sorted({c for c in (column_names or []) if c}, key=len, reverse=True), 1
    ):
        clean = re.sub(rf"\b{re.escape(col)}\b", f"COLUMN_{idx}", clean)
    return clean
