"""FastAPI routes for Tenant-Scoped Connector Enrollment and Service API Keys."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from schemasense.api.auth import generate_api_key_pair, get_current_identity
from schemasense.api.policy import enforce_resource_access
from schemasense.api.schemas import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeySummaryResponse,
    AuthenticatedIdentity,
    ConnectionEnrollRequest,
    ConnectionRotateRequest,
    ConnectionSummaryResponse,
)
from schemasense.config import get_platform_config
from schemasense.connection import (
    ConnectionConfigError,
    PrivilegedAccountError,
    SSRFProtectionError,
)
from schemasense.connectors import (
    enroll_connection,
    get_tenant_connection,
    list_tenant_connections,
    revoke_connection,
    rotate_connection_credentials,
)
from schemasense.db.models import ApiKey, ConnectionReference, User
from schemasense.db.session import get_db
from schemasense.secrets import SecretResolutionError

logger = logging.getLogger("schemasense.api.routes.connections")

router = APIRouter(tags=["Connectors & Identity"])


def _require_platform_db() -> None:
    if not get_platform_config().platform_db_url:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Platform database must be configured for persisted connectors and API keys.",
        )


def _to_connection_summary(record: ConnectionReference) -> ConnectionSummaryResponse:
    return ConnectionSummaryResponse(
        connection_id=record.id,
        tenant_id=record.tenant_id,
        name=record.name,
        dialect=record.dialect,
        host=record.host,
        port=record.port,
        database_name=record.database_name,
        ssl_mode=record.ssl_mode,
        vault_backed=bool(record.vault_pointer),
        allowed_tables=list(record.allowed_tables or []),
        is_read_only_verified=record.is_read_only_verified,
        verified_db_user=record.verified_db_user,
        last_verified_at=record.last_verified_at,
        key_version=record.key_version,
        is_active=record.is_active,
    )


@router.post(
    "/connections",
    response_model=ConnectionSummaryResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Enroll Verified Read-Only Database Connection",
)
def api_enroll_connection(
    payload: ConnectionEnrollRequest,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    session: Session = Depends(get_db),
) -> ConnectionSummaryResponse:
    _require_platform_db()
    enforce_resource_access(identity, "connections:enroll", identity.tenant_id)
    try:
        record = enroll_connection(
            session,
            tenant_id=identity.tenant_id,
            actor_user_id=identity.user_id,
            connection_id=payload.connection_id,
            name=payload.name,
            dialect=payload.dialect,
            host=payload.host,
            port=payload.port,
            database_name=payload.database_name,
            username=payload.username,
            password=payload.password,
            ssl_mode=payload.ssl_mode,
            tls_ca_cert_ref=payload.tls_ca_cert_ref,
            vault_pointer=payload.vault_pointer,
            allowed_tables=payload.allowed_tables,
            verify_live=payload.verify_live,
        )
        return _to_connection_summary(record)
    except PrivilegedAccountError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except (
        ConnectionConfigError,
        SSRFProtectionError,
        SecretResolutionError,
        ValueError,
    ) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A connection with that ID already exists.",
        ) from exc


@router.get(
    "/connections",
    response_model=list[ConnectionSummaryResponse],
    summary="List Tenant Connection References",
)
def api_list_connections(
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    session: Session = Depends(get_db),
) -> list[ConnectionSummaryResponse]:
    _require_platform_db()
    enforce_resource_access(identity, "connections:read", identity.tenant_id)
    records = list_tenant_connections(session, identity.tenant_id)
    return [_to_connection_summary(rec) for rec in records]


@router.get(
    "/connections/{connection_id}",
    response_model=ConnectionSummaryResponse,
    summary="Get Tenant Connection Reference Metadata",
)
def api_get_connection(
    connection_id: str,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    session: Session = Depends(get_db),
) -> ConnectionSummaryResponse:
    _require_platform_db()
    enforce_resource_access(identity, "connections:read", identity.tenant_id)
    try:
        rec = get_tenant_connection(
            session, connection_id, requesting_tenant_id=identity.tenant_id
        )
        return _to_connection_summary(rec)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc


@router.post(
    "/connections/{connection_id}/rotate",
    response_model=ConnectionSummaryResponse,
    summary="Rotate Connection Credentials & Invalidate Worker Pools",
)
def api_rotate_connection(
    connection_id: str,
    payload: ConnectionRotateRequest,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    session: Session = Depends(get_db),
) -> ConnectionSummaryResponse:
    _require_platform_db()
    enforce_resource_access(identity, "connections:rotate", identity.tenant_id)
    try:
        rec = rotate_connection_credentials(
            session,
            connection_id=connection_id,
            requesting_tenant_id=identity.tenant_id,
            actor_user_id=identity.user_id,
            new_password=payload.new_password,
            new_vault_pointer=payload.new_vault_pointer,
            verify_live=payload.verify_live,
        )
        return _to_connection_summary(rec)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except (PermissionError, PrivilegedAccountError) as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except (ValueError, SecretResolutionError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.delete(
    "/connections/{connection_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke Connection Reference",
)
def api_revoke_connection(
    connection_id: str,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    session: Session = Depends(get_db),
) -> Response:
    _require_platform_db()
    enforce_resource_access(identity, "connections:delete", identity.tenant_id)
    try:
        revoke_connection(
            session,
            connection_id=connection_id,
            requesting_tenant_id=identity.tenant_id,
            actor_user_id=identity.user_id,
        )
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc


@router.post(
    "/api-keys",
    response_model=ApiKeyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue Tenant-Scoped Service API Key",
)
def api_create_api_key(
    payload: ApiKeyCreateRequest,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    session: Session = Depends(get_db),
) -> ApiKeyCreatedResponse:
    _require_platform_db()
    enforce_resource_access(identity, "api_keys:manage", identity.tenant_id)

    target_user = session.get(User, payload.user_id)
    if target_user is None or target_user.tenant_id != identity.tenant_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found in caller tenant.",
        )

    plaintext, key_prefix, hashed_secret = generate_api_key_pair()
    key_record = ApiKey(
        tenant_id=identity.tenant_id,
        user_id=target_user.id,
        key_prefix=key_prefix,
        hashed_secret=hashed_secret,
        name=payload.name,
        scopes=list(payload.scopes),
        expires_at=payload.expires_at,
        is_active=True,
    )
    session.add(key_record)
    session.flush()

    return ApiKeyCreatedResponse(
        key_id=key_record.id,
        tenant_id=key_record.tenant_id,
        user_id=key_record.user_id,
        key_prefix=key_record.key_prefix,
        name=key_record.name,
        scopes=list(key_record.scopes),
        expires_at=key_record.expires_at,
        last_used_at=key_record.last_used_at,
        is_active=key_record.is_active,
        api_key=plaintext,
    )


@router.get(
    "/api-keys",
    response_model=list[ApiKeySummaryResponse],
    summary="List Tenant Service API Keys",
)
def api_list_api_keys(
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    session: Session = Depends(get_db),
) -> list[ApiKeySummaryResponse]:
    _require_platform_db()
    enforce_resource_access(identity, "api_keys:manage", identity.tenant_id)
    stmt = select(ApiKey).where(ApiKey.tenant_id == identity.tenant_id)
    records = list(session.scalars(stmt).all())
    return [
        ApiKeySummaryResponse(
            key_id=rec.id,
            tenant_id=rec.tenant_id,
            user_id=rec.user_id,
            key_prefix=rec.key_prefix,
            name=rec.name,
            scopes=list(rec.scopes or []),
            expires_at=rec.expires_at,
            last_used_at=rec.last_used_at,
            is_active=rec.is_active,
        )
        for rec in records
    ]


@router.delete(
    "/api-keys/{key_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke Tenant Service API Key",
)
def api_revoke_api_key(
    key_id: str,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    session: Session = Depends(get_db),
) -> Response:
    _require_platform_db()
    enforce_resource_access(identity, "api_keys:manage", identity.tenant_id)
    rec = session.get(ApiKey, key_id)
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"API key '{key_id}' not found.",
        )
    if rec.tenant_id != identity.tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: API key belongs to a different tenant context.",
        )
    rec.is_active = False
    session.flush()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
