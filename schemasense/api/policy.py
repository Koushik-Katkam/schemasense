"""Unified Default-Deny Authorization Policy Evaluator for SchemaSense.

Centralizes RBAC action checks and strict tenant-isolation boundaries across all
API endpoints and worker tasks. Eliminates blanket cross-tenant admin bypasses;
cross-tenant support access requires an explicit, time-bounded, audited grant.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import HTTPException, status

from schemasense.api.schemas import AuthenticatedIdentity

logger = logging.getLogger("schemasense.api.policy")

_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset(
        {
            "runs:create",
            "runs:read",
            "runs:stream",
            "connections:read",
        }
    ),
    "user": frozenset(
        {
            "runs:create",
            "runs:read",
            "runs:stream",
            "profiling:create",
            "connections:read",
        }
    ),
    "service": frozenset(
        {
            "runs:create",
            "runs:read",
            "runs:stream",
            "profiling:create",
            "connections:read",
        }
    ),
    "analyst": frozenset(
        {
            "runs:create",
            "runs:read",
            "runs:stream",
            "runs:approve",
            "profiling:create",
            "connections:read",
        }
    ),
    "operator": frozenset(
        {
            "runs:create",
            "runs:read",
            "runs:stream",
            "runs:approve",
            "profiling:create",
            "connections:read",
            "connections:enroll",
            "connections:rotate",
        }
    ),
    "data_steward": frozenset(
        {
            "runs:create",
            "runs:read",
            "runs:stream",
            "runs:approve",
            "profiling:create",
            "connections:read",
            "connections:enroll",
            "connections:rotate",
        }
    ),
    "admin": frozenset(
        {
            "runs:create",
            "runs:read",
            "runs:stream",
            "runs:approve",
            "profiling:create",
            "connections:read",
            "connections:enroll",
            "connections:rotate",
            "connections:delete",
            "api_keys:manage",
        }
    ),
}


@dataclass(frozen=True)
class SupportAccessGrant:
    """Explicit, audited, time-bounded break-glass cross-tenant support grant."""

    ticket_id: str
    target_tenant_id: str
    expires_at: str


@dataclass(frozen=True)
class PolicyDecision:
    """Result of an authorization policy evaluation."""

    allowed: bool
    reason: str
    via_support_grant: bool = False


def has_action_permission(identity: AuthenticatedIdentity, action: str) -> bool:
    """Evaluates whether any role assigned to identity grants ``action``."""
    for role in identity.roles:
        perms = _ROLE_PERMISSIONS.get(role)
        if perms and action in perms:
            return True
    return False


def evaluate_resource_access(
    identity: AuthenticatedIdentity,
    action: str,
    resource_tenant_id: str,
    *,
    support_grant: SupportAccessGrant | None = None,
) -> PolicyDecision:
    """Evaluates default-deny role + tenant boundary policy for a resource."""
    # 1. Explicit action permission check (default-deny)
    if not has_action_permission(identity, action):
        return PolicyDecision(
            allowed=False,
            reason=f"Insufficient role permissions for action '{action}'.",
        )

    # 2. Same-tenant match (strictly enforced even for tenant 'admin')
    if resource_tenant_id == identity.tenant_id:
        return PolicyDecision(allowed=True, reason="Authorized same-tenant access.")

    # 3. Explicit, audited, time-bounded cross-tenant support grant ONLY
    if (
        support_grant is not None
        and "platform_support" in identity.roles
        and support_grant.target_tenant_id == resource_tenant_id
        and support_grant.ticket_id.strip()
    ):
        try:
            exp_dt = datetime.fromisoformat(
                support_grant.expires_at.replace("Z", "+00:00")
            )
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) < exp_dt:
                logger.warning(
                    "AUDITED_SUPPORT_ACCESS: actor='%s' target_tenant='%s' action='%s' ticket='%s'",
                    identity.user_id,
                    resource_tenant_id,
                    action,
                    support_grant.ticket_id,
                )
                return PolicyDecision(
                    allowed=True,
                    reason="Authorized via active time-bounded support grant.",
                    via_support_grant=True,
                )
        except ValueError:
            pass

    return PolicyDecision(
        allowed=False,
        reason="Access forbidden: Resource belongs to a different tenant context.",
    )


def enforce_resource_access(
    identity: AuthenticatedIdentity,
    action: str,
    resource_tenant_id: str,
    *,
    support_grant: SupportAccessGrant | None = None,
    detail_override: str | None = None,
) -> PolicyDecision:
    """Enforces ``evaluate_resource_access``, raising HTTP 403 on denial."""
    decision = evaluate_resource_access(
        identity,
        action,
        resource_tenant_id,
        support_grant=support_grant,
    )
    if not decision.allowed:
        logger.warning(
            "POLICY_DENIED: user='%s' tenant='%s' action='%s' target_tenant='%s' reason='%s'",
            identity.user_id,
            identity.tenant_id,
            action,
            resource_tenant_id,
            decision.reason,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail_override or decision.reason,
        )
    return decision
