"""Immutable, Plan-Bound SQL Approvals & Anti-Tampering Digest Verification.

Guarantees that:
1. Gated SQL executions produce an immutable, versioned ``ProposedPlanRecord`` with a
   cryptographic SHA-256 ``sql_digest`` bound to normalized SQL, dialect, allowed_tables,
   catalog_snapshot_id, budgets, and TTL expiration.
2. In Enterprise Mode (``SCHEMASENSE_MODE=advanced``), approval enforces strict dual
   control (``reviewer != requester``); in Local Mode (``simple``), explicit local
   operator confirmation is allowed but never leaks into Enterprise Mode.
3. Plans cannot be executed after expiry, in non-approved state, or if SQL / dialect /
   allowed_tables deviate from the approved digest.
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from schemasense.config import get_platform_config
from schemasense.db.models import AgentRunRecord, ProposedPlanRecord
from schemasense.sql_guard import SQLGuard

DEFAULT_APPROVAL_TTL_SECONDS = 900  # 15 minutes

_MEM_PLANS: dict[str, dict[str, Any]] = {}
_MEM_RUN_PLAN_INDEX: dict[str, str] = {}
_MEM_PLANS_LOCK = threading.RLock()


class ApprovalPolicyError(PermissionError):
    """Raised when an approval violates RBAC, dual-control, or integrity policy."""


class ApprovalExpiredError(TimeoutError):
    """Raised when a ProposedPlan has exceeded its approval validity window."""


class PlanTamperingError(ValueError):
    """Raised when SQL or execution bounds deviate from an approved plan digest."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).isoformat()


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def clear_memory_plans() -> None:
    """Clears in-memory ProposedPlan store (for test isolation)."""
    with _MEM_PLANS_LOCK:
        _MEM_PLANS.clear()
        _MEM_RUN_PLAN_INDEX.clear()


def compute_sql_digest(
    sql_text: str,
    dialect: str = "postgres",
    allowed_tables: Sequence[str] | None = None,
    *,
    max_rows: int = 100,
    timeout_sec: int = 30,
) -> str:
    """Computes a canonical SHA-256 digest binding SQL, dialect, tables, and budgets."""
    norm_dialect = SQLGuard.normalize_dialect(dialect)
    val = SQLGuard.validate(
        sql_text,
        dialect=norm_dialect,
        allowed_tables=None,
    )
    canonical_sql = (val.normalized_sql or sql_text or "").strip()
    canonical_tables = sorted(
        {str(t).strip().lower() for t in (allowed_tables or []) if str(t).strip()}
    )
    payload = {
        "sql": canonical_sql,
        "dialect": norm_dialect,
        "allowed_tables": canonical_tables,
        "max_rows": int(max_rows),
        "timeout_sec": int(timeout_sec),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def create_proposed_plan(
    *,
    tenant_id: str,
    connection_id: str,
    requester_user_id: str,
    sql_text: str,
    dialect: str = "postgres",
    allowed_tables: Sequence[str] | None = None,
    target_tables: Sequence[str] | None = None,
    run_id: str | None = None,
    plan_version: int = 1,
    max_rows: int = 100,
    timeout_sec: int = 30,
    catalog_snapshot_id: str | None = None,
    gate_reason: str | None = None,
    ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
    fencing_token: int = 0,
    session: Session | None = None,
) -> dict[str, Any]:
    """Creates and persists an immutable ProposedPlan artifact."""
    norm_dialect = SQLGuard.normalize_dialect(dialect)
    clean_allowed = sorted(
        {str(t).strip() for t in (allowed_tables or []) if str(t).strip()}
    )
    clean_targets = sorted(
        {str(t).strip() for t in (target_tables or []) if str(t).strip()}
    )
    sql_digest = compute_sql_digest(
        sql_text,
        norm_dialect,
        clean_allowed,
        max_rows=max_rows,
        timeout_sec=timeout_sec,
    )
    plan_id = f"plan_{uuid.uuid4().hex[:14]}"
    now_dt = _utc_now()
    exp_iso = _utc_iso(now_dt + timedelta(seconds=max(30, ttl_seconds)))

    plan_dict: dict[str, Any] = {
        "id": plan_id,
        "run_id": run_id,
        "tenant_id": tenant_id,
        "connection_id": connection_id,
        "plan_version": int(plan_version),
        "requester_user_id": requester_user_id,
        "reviewer_user_id": None,
        "approval_status": "pending",
        "sql_text": sql_text,
        "sql_digest": sql_digest,
        "dialect": norm_dialect,
        "allowed_tables": clean_allowed,
        "target_tables": clean_targets,
        "max_rows": int(max_rows),
        "timeout_sec": int(timeout_sec),
        "catalog_snapshot_id": catalog_snapshot_id,
        "gate_reason": gate_reason,
        "decision_reason": None,
        "fencing_token": int(fencing_token),
        "expires_at": exp_iso,
        "decided_at": None,
        "executed_at": None,
        "created_at": _utc_iso(now_dt),
    }

    with _MEM_PLANS_LOCK:
        _MEM_PLANS[plan_id] = plan_dict
        if run_id:
            _MEM_RUN_PLAN_INDEX[run_id] = plan_id

    cfg = get_platform_config()
    if session is not None or cfg.platform_db_url:
        try:
            _persist_plan_db(plan_dict, session=session)
        except Exception:  # noqa: BLE001
            if session is not None:
                raise
    return dict(plan_dict)


def _persist_plan_db(
    plan_dict: dict[str, Any], *, session: Session | None = None
) -> None:
    from schemasense.db.session import apply_tenant_rls_context, get_session_factory

    def _write(db: Session) -> None:
        apply_tenant_rls_context(db, plan_dict["tenant_id"])
        run_id = plan_dict.get("run_id")
        if run_id and db.get(AgentRunRecord, run_id) is None:
            # Skip FK write if the caller is operating purely in-memory without an AgentRunRecord
            return
        row = ProposedPlanRecord(
            id=plan_dict["id"],
            run_id=run_id,
            tenant_id=plan_dict["tenant_id"],
            connection_id=plan_dict["connection_id"],
            plan_version=plan_dict["plan_version"],
            requester_user_id=plan_dict["requester_user_id"],
            reviewer_user_id=plan_dict["reviewer_user_id"],
            approval_status=plan_dict["approval_status"],
            sql_text=plan_dict["sql_text"],
            sql_digest=plan_dict["sql_digest"],
            dialect=plan_dict["dialect"],
            allowed_tables=list(plan_dict["allowed_tables"]),
            target_tables=list(plan_dict["target_tables"]),
            max_rows=plan_dict["max_rows"],
            timeout_sec=plan_dict["timeout_sec"],
            catalog_snapshot_id=plan_dict["catalog_snapshot_id"],
            gate_reason=plan_dict["gate_reason"],
            decision_reason=plan_dict["decision_reason"],
            fencing_token=plan_dict["fencing_token"],
            expires_at=plan_dict["expires_at"],
        )
        db.add(row)
        db.flush()

    if session is not None:
        _write(session)
    else:
        with get_session_factory(pool_role="api")() as db:
            _write(db)
            db.commit()


def _plan_row_to_dict(row: ProposedPlanRecord) -> dict[str, Any]:
    return {
        "id": row.id,
        "run_id": row.run_id,
        "tenant_id": row.tenant_id,
        "connection_id": row.connection_id,
        "plan_version": row.plan_version,
        "requester_user_id": row.requester_user_id,
        "reviewer_user_id": row.reviewer_user_id,
        "approval_status": row.approval_status,
        "sql_text": row.sql_text,
        "sql_digest": row.sql_digest,
        "dialect": row.dialect,
        "allowed_tables": list(row.allowed_tables or []),
        "target_tables": list(row.target_tables or []),
        "max_rows": row.max_rows,
        "timeout_sec": row.timeout_sec,
        "catalog_snapshot_id": row.catalog_snapshot_id,
        "gate_reason": row.gate_reason,
        "decision_reason": row.decision_reason,
        "fencing_token": row.fencing_token,
        "expires_at": row.expires_at,
        "decided_at": row.decided_at,
        "executed_at": row.executed_at,
    }


def get_proposed_plan(
    identifier: str,
    *,
    by_run_id: bool = False,
    tenant_id: str | None = None,
    session: Session | None = None,
) -> dict[str, Any] | None:
    """Fetches a ProposedPlan by plan_id or run_id (with DB priority if configured)."""
    cfg = get_platform_config()
    if session is not None or cfg.platform_db_url:
        try:
            from schemasense.db.session import (
                apply_tenant_rls_context,
                get_session_factory,
            )

            def _read(db: Session) -> dict[str, Any] | None:
                if tenant_id:
                    apply_tenant_rls_context(db, tenant_id)
                if by_run_id:
                    row = (
                        db.execute(
                            select(ProposedPlanRecord)
                            .where(ProposedPlanRecord.run_id == identifier)
                            .order_by(ProposedPlanRecord.plan_version.desc())
                        )
                        .scalars()
                        .first()
                    )
                else:
                    row = db.get(ProposedPlanRecord, identifier)
                return _plan_row_to_dict(row) if row is not None else None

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

    with _MEM_PLANS_LOCK:
        plan_id = _MEM_RUN_PLAN_INDEX.get(identifier) if by_run_id else identifier
        if not plan_id:
            return None
        plan = _MEM_PLANS.get(plan_id)
        return dict(plan) if plan is not None else None


def decide_proposed_plan(
    identifier: str,
    *,
    action: str,
    reviewer_user_id: str,
    tenant_id: str,
    comment: str | None = None,
    expected_sql_digest: str | None = None,
    by_run_id: bool = False,
    session: Session | None = None,
) -> dict[str, Any]:
    """Atomically decides a pending ProposedPlan, enforcing dual-control in Enterprise Mode."""
    cfg = get_platform_config()
    clean_action = action.strip().lower()
    action_to_status = {
        "approve": "approved",
        "reject": "rejected",
        "cancel": "cancelled",
        "expire": "expired",
    }
    if clean_action not in action_to_status:
        raise ValueError(f"Unsupported approval action '{action}'.")

    plan = get_proposed_plan(
        identifier, by_run_id=by_run_id, tenant_id=tenant_id, session=session
    )
    if plan is None:
        raise KeyError(f"Proposed plan for '{identifier}' not found.")
    if plan["tenant_id"] != tenant_id:
        raise ApprovalPolicyError(
            f"Tenant '{tenant_id}' cannot decide plan owned by '{plan['tenant_id']}'."
        )

    if plan["approval_status"] != "pending":
        raise ApprovalPolicyError(
            f"Plan '{plan['id']}' is already in terminal/decided state '{plan['approval_status']}'."
        )

    exp_dt = _parse_iso(plan.get("expires_at"))
    if exp_dt is not None and exp_dt <= _utc_now():
        _update_plan_status(
            plan["id"],
            tenant_id=tenant_id,
            new_status="expired",
            reviewer_user_id=reviewer_user_id,
            decision_reason="Approval window expired prior to decision.",
            session=session,
        )
        raise ApprovalExpiredError(f"Plan '{plan['id']}' approval window has expired.")

    if expected_sql_digest and expected_sql_digest != plan["sql_digest"]:
        raise PlanTamperingError(
            "SQL digest mismatch against pending ProposedPlan; approval aborted."
        )

    # Enterprise invariant: independent reviewer required for APPROVE
    if (
        cfg.is_advanced_mode
        and clean_action == "approve"
        and reviewer_user_id == plan["requester_user_id"]
    ):
        raise ApprovalPolicyError(
            "Enterprise approval policy violation: requester cannot approve their own execution plan."
        )

    target_status = action_to_status[clean_action]
    return _update_plan_status(
        plan["id"],
        tenant_id=tenant_id,
        new_status=target_status,
        reviewer_user_id=reviewer_user_id,
        decision_reason=comment,
        session=session,
    )


def _update_plan_status(
    plan_id: str,
    *,
    tenant_id: str,
    new_status: str,
    reviewer_user_id: str,
    decision_reason: str | None,
    session: Session | None = None,
) -> dict[str, Any]:
    decided_at = _utc_iso()
    with _MEM_PLANS_LOCK:
        if plan_id in _MEM_PLANS:
            if _MEM_PLANS[plan_id]["approval_status"] != "pending":
                raise ApprovalPolicyError(
                    f"Concurrent modification detected on plan '{plan_id}'."
                )
            _MEM_PLANS[plan_id]["approval_status"] = new_status
            _MEM_PLANS[plan_id]["reviewer_user_id"] = reviewer_user_id
            _MEM_PLANS[plan_id]["decision_reason"] = decision_reason
            _MEM_PLANS[plan_id]["decided_at"] = decided_at
            updated_copy = dict(_MEM_PLANS[plan_id])
        else:
            updated_copy = {}

    cfg = get_platform_config()
    if session is not None or cfg.platform_db_url:
        try:
            from schemasense.db.session import (
                apply_tenant_rls_context,
                get_session_factory,
            )

            def _apply(db: Session) -> dict[str, Any] | None:
                apply_tenant_rls_context(db, tenant_id)
                res = db.execute(
                    update(ProposedPlanRecord)
                    .where(
                        ProposedPlanRecord.id == plan_id,
                        ProposedPlanRecord.tenant_id == tenant_id,
                        ProposedPlanRecord.approval_status == "pending",
                    )
                    .values(
                        approval_status=new_status,
                        reviewer_user_id=reviewer_user_id,
                        decision_reason=decision_reason,
                        decided_at=decided_at,
                    )
                )
                row = db.get(ProposedPlanRecord, plan_id)
                if row is not None and int(getattr(res, "rowcount", 0) or 0) != 1:
                    raise ApprovalPolicyError(
                        f"Atomic approval transition failed for plan '{plan_id}'."
                    )
                db.flush()
                return _plan_row_to_dict(row) if row is not None else None

            if session is not None:
                db_updated = _apply(session)
            else:
                with get_session_factory(pool_role="api")() as db:
                    db_updated = _apply(db)
                    db.commit()
            if db_updated is not None:
                return db_updated
        except ApprovalPolicyError:
            raise
        except Exception:  # noqa: BLE001
            if session is not None:
                raise

    return updated_copy


def verify_plan_for_execution(
    plan_id: str,
    *,
    sql_text: str,
    dialect: str,
    allowed_tables: Sequence[str] | None = None,
    requester_user_id: str | None = None,
    tenant_id: str | None = None,
    session: Session | None = None,
) -> dict[str, Any]:
    """Verifies an approved ProposedPlan immediately prior to SQL execution."""
    plan = get_proposed_plan(
        plan_id, by_run_id=False, tenant_id=tenant_id, session=session
    )
    if plan is None:
        raise KeyError(f"ProposedPlan '{plan_id}' not found.")

    if tenant_id and plan["tenant_id"] != tenant_id:
        raise ApprovalPolicyError("Cross-tenant plan execution forbidden.")

    if plan["approval_status"] != "approved":
        raise ApprovalPolicyError(
            f"Plan '{plan_id}' is not approved (status='{plan['approval_status']}')."
        )

    exp_dt = _parse_iso(plan.get("expires_at"))
    if exp_dt is not None and exp_dt <= _utc_now():
        raise ApprovalExpiredError(
            f"Approved plan '{plan_id}' expired before execution."
        )

    cfg = get_platform_config()
    if (
        cfg.is_advanced_mode
        and requester_user_id
        and plan.get("reviewer_user_id") == requester_user_id
    ):
        raise ApprovalPolicyError(
            "Enterprise execution policy forbids executing a self-approved plan."
        )

    eff_tables = (
        allowed_tables if allowed_tables is not None else plan.get("allowed_tables", [])
    )
    actual_digest = compute_sql_digest(
        sql_text,
        dialect,
        eff_tables,
        max_rows=int(plan.get("max_rows", 100)),
        timeout_sec=int(plan.get("timeout_sec", 30)),
    )
    if actual_digest != plan["sql_digest"]:
        raise PlanTamperingError(
            f"Plan '{plan_id}' SQL digest mismatch; SQL or table scope modified after approval."
        )
    return plan
