"""Server-Side Verified Authentication and Identity Derivation for SchemaSense.

Derives user, tenant, and role claims strictly from cryptographically verified
OIDC/JWKS tokens, signed Google IAP assertions, or DB-backed hashed service API
keys. Unsigned proxy headers and raw client identity fields are rejected.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
from datetime import datetime, timezone
from typing import Any

import httpx
import jwt
from fastapi import Depends, Header, HTTPException, Request, status

from schemasense.api.schemas import AuthenticatedIdentity
from schemasense.auth import is_production_environment
from schemasense.config import get_platform_config

logger = logging.getLogger("schemasense.api.auth")

_JWKS_CLIENTS: dict[str, jwt.PyJWKClient] = {}
_DISCOVERED_JWKS_URLS: dict[str, str] = {}
_API_KEY_HASH_SCHEME = "pbkdf2_sha256"
_PBKDF2_ITERATIONS = 120_000


def clear_auth_caches() -> None:
    """Clears cached JWKS clients and OIDC discovery entries (for tests)."""
    _JWKS_CLIENTS.clear()
    _DISCOVERED_JWKS_URLS.clear()


def hash_api_key_secret(raw_secret: str, salt_hex: str | None = None) -> str:
    """Computes a salted PBKDF2-HMAC-SHA256 digest for persistent ApiKey storage."""
    salt = salt_hex or secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        raw_secret.encode("utf-8"),
        salt.encode("utf-8"),
        _PBKDF2_ITERATIONS,
    ).hex()
    return f"{_API_KEY_HASH_SCHEME}${_PBKDF2_ITERATIONS}${salt}${derived}"


def verify_api_key_secret(raw_secret: str, stored_hash: str) -> bool:
    """Verifies a raw API key secret against its stored PBKDF2 digest in constant time."""
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != _API_KEY_HASH_SCHEME:
        return False
    try:
        iterations = int(parts[1])
    except ValueError:
        return False
    salt, expected_hex = parts[2], parts[3]
    actual_hex = hashlib.pbkdf2_hmac(
        "sha256",
        raw_secret.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    ).hex()
    return hmac.compare_digest(actual_hex, expected_hex)


def generate_api_key_pair() -> tuple[str, str, str]:
    """Generates (plaintext_token, key_prefix, hashed_secret) for service accounts."""
    prefix = f"ssk_{secrets.token_hex(6)}"  # 16 chars exact
    secret_part = secrets.token_urlsafe(32)
    plaintext = f"{prefix}.{secret_part}"
    return plaintext, prefix, hash_api_key_secret(secret_part)


def _get_jwks_client(jwks_url: str) -> jwt.PyJWKClient:
    client = _JWKS_CLIENTS.get(jwks_url)
    if client is None:
        client = jwt.PyJWKClient(
            jwks_url,
            cache_keys=True,
            lifespan=300,
            timeout=5,
        )
        _JWKS_CLIENTS[jwks_url] = client
    return client


def _resolve_oidc_jwks_url(issuer: str, explicit_jwks_url: str | None) -> str:
    if explicit_jwks_url:
        return explicit_jwks_url
    cached = _DISCOVERED_JWKS_URLS.get(issuer)
    if cached:
        return cached
    discovery_url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    resp = httpx.get(discovery_url, timeout=5.0)
    resp.raise_for_status()
    jwks_uri = resp.json().get("jwks_uri")
    if not isinstance(jwks_uri, str) or not jwks_uri.startswith("https://"):
        raise ValueError("OIDC discovery document missing valid HTTPS jwks_uri.")
    _DISCOVERED_JWKS_URLS[issuer] = jwks_uri
    return jwks_uri


def _decode_with_jwk_json(
    token: str,
    jwks_json: str,
    *,
    algorithms: list[str],
    issuer: str | None,
    audience: str | None,
    options: dict[str, Any],
) -> dict[str, Any]:
    """Verifies JWT directly against every key in a configured JWKS without unverified header inspection."""
    jwks_data = json.loads(jwks_json)
    jwk_set = jwt.PyJWKSet.from_dict(jwks_data)
    if not jwk_set.keys:
        raise ValueError("Configured JWKS contains no verification keys.")

    last_sig_err: Exception | None = None
    for jwk in jwk_set.keys:
        try:
            return jwt.decode(
                token,
                jwk.key,
                algorithms=algorithms,
                issuer=issuer,
                audience=audience,
                options=options,  # type: ignore[arg-type]
            )
        except (
            jwt.InvalidSignatureError,
            jwt.InvalidKeyError,
            TypeError,
            ValueError,
        ) as exc:
            last_sig_err = exc
            continue
    raise last_sig_err or ValueError("JWT signature verification failed against JWKS.")


def _verify_oidc_jwt(token: str) -> dict[str, Any]:
    cfg = get_platform_config()
    decode_options: dict[str, Any] = {
        "verify_signature": True,
        "verify_exp": True,
        "verify_nbf": True,
        "verify_iss": bool(cfg.oidc_issuer),
        "verify_aud": bool(cfg.oidc_audience),
        "require": ["exp", "sub"] + (["iss"] if cfg.oidc_issuer else []),
    }

    if cfg.oidc_jwks_json:
        return _decode_with_jwk_json(
            token,
            cfg.oidc_jwks_json,
            algorithms=cfg.oidc_algorithms,
            issuer=cfg.oidc_issuer,
            audience=cfg.oidc_audience,
            options=decode_options,
        )

    if not cfg.oidc_jwks_url and not cfg.oidc_issuer:
        raise ValueError("OIDC JWKS URL or issuer must be configured.")
    jwks_url = _resolve_oidc_jwks_url(
        cfg.oidc_issuer or "",
        cfg.oidc_jwks_url,
    )
    signing_key = _get_jwks_client(jwks_url).get_signing_key_from_jwt(token)

    return jwt.decode(
        token,
        signing_key.key,
        algorithms=cfg.oidc_algorithms,
        issuer=cfg.oidc_issuer,
        audience=cfg.oidc_audience,
        options=decode_options,  # type: ignore[arg-type]
    )


def _verify_local_hs256_jwt(token: str, secret: str) -> dict[str, Any]:
    """Verifies symmetric HS256 JWTs for local/non-production test environments."""
    return jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        options={
            "verify_signature": True,
            "verify_exp": True,
            "verify_aud": False,
        },
    )


def _verify_iap_jwt(assertion: str) -> dict[str, Any]:
    cfg = get_platform_config()
    if not cfg.iap_audience:
        raise ValueError("SCHEMASENSE_IAP_AUDIENCE must be configured for IAP.")

    iap_options: dict[str, Any] = {
        "verify_signature": True,
        "verify_exp": True,
        "verify_iss": True,
        "verify_aud": True,
        "require": ["exp", "iss", "aud", "sub"],
    }

    if cfg.iap_jwks_json:
        return _decode_with_jwk_json(
            assertion,
            cfg.iap_jwks_json,
            algorithms=["ES256"],
            issuer="https://cloud.google.com/iap",
            audience=cfg.iap_audience,
            options=iap_options,
        )

    signing_key = _get_jwks_client(cfg.iap_jwks_url).get_signing_key_from_jwt(assertion)

    return jwt.decode(
        assertion,
        signing_key.key,
        algorithms=["ES256"],
        issuer="https://cloud.google.com/iap",
        audience=cfg.iap_audience,
        options={
            "verify_signature": True,
            "verify_exp": True,
            "verify_iss": True,
            "verify_aud": True,
            "require": ["exp", "iss", "aud", "sub"],
        },
    )


def _authenticate_api_key(raw_key: str) -> AuthenticatedIdentity:
    """Validates a tenant-scoped X-API-Key against the PostgreSQL/Platform DB."""
    cfg = get_platform_config()
    if not cfg.platform_db_url:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Service API key verification requires configured platform database.",
        )

    clean_key = raw_key.strip()
    if "." not in clean_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key format.",
        )
    prefix, secret_part = clean_key.split(".", 1)
    if not prefix or not secret_part or len(prefix) > 16:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key format.",
        )

    from sqlalchemy import select

    from schemasense.db.models import ApiKey, Tenant, User
    from schemasense.db.session import get_session_factory

    factory = get_session_factory()
    session = factory()
    try:
        stmt = (
            select(ApiKey, User, Tenant)
            .join(User, ApiKey.user_id == User.id)
            .join(Tenant, ApiKey.tenant_id == Tenant.id)
            .where(ApiKey.key_prefix == prefix)
        )
        rows = session.execute(stmt).all()
        now = datetime.now(timezone.utc)
        for api_key, user, tenant in rows:
            if not verify_api_key_secret(secret_part, api_key.hashed_secret):
                continue
            if not (api_key.is_active and user.is_active and tenant.is_active):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="API key, user, or tenant has been deactivated.",
                )
            if api_key.expires_at:
                exp_dt = datetime.fromisoformat(
                    api_key.expires_at.replace("Z", "+00:00")
                )
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now >= exp_dt:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="API key has expired.",
                    )

            api_key.last_used_at = now.isoformat()
            session.commit()

            user_roles = list(user.roles or ["service"])
            if api_key.scopes:
                effective_roles = [r for r in api_key.scopes if r in user_roles]
            else:
                effective_roles = user_roles

            return AuthenticatedIdentity(
                user_id=user.id,
                tenant_id=api_key.tenant_id,
                email=user.email,
                roles=effective_roles,
                auth_method="api_key",
            )
    except HTTPException:
        session.rollback()
        raise
    except Exception as exc:  # noqa: BLE001
        session.rollback()
        logger.warning("API key lookup error: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key provided.",
        ) from exc
    finally:
        session.close()

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid API key provided.",
    )


async def get_current_identity(
    request: Request,
    authorization: str | None = Header(None, alias="Authorization"),
    x_api_key: str | None = Header(None, alias="X-API-Key"),
    iap_jwt_assertion: str | None = Header(None, alias="X-Goog-IAP-JWT-Assertion"),
    iap_user: str | None = Header(None, alias="X-Goog-Authenticated-User-Email"),
) -> AuthenticatedIdentity:
    """FastAPI dependency to extract and cryptographically verify the caller's identity.

    Derived user_id, tenant_id, and roles are authoritative; client body fields are ignored.
    """
    cfg = get_platform_config()

    # 1. Bearer Token Authentication (OIDC/JWKS or explicitly bounded local HS256)
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        try:
            if cfg.is_oidc_configured:
                claims = _verify_oidc_jwt(token)
                raw_tenant = claims.get("tenant_id") or claims.get("org_id")
                if not raw_tenant or not str(raw_tenant).strip():
                    raise ValueError("OIDC token is missing required tenant_id claim.")
                tenant_id = str(raw_tenant).strip()
            else:
                if is_production_environment() and cfg.is_advanced_mode:
                    raise ValueError(
                        "OIDC/JWKS authentication is required in production Advanced Mode."
                    )
                claims = _verify_local_hs256_jwt(token, cfg.jwt_secret_key)
                tenant_id = str(claims.get("tenant_id") or "default").strip()

            user_id = str(claims.get("sub") or claims.get("user_id") or "").strip()
            if not user_id:
                raise ValueError("JWT is missing subject ('sub') claim.")
            email = claims.get("email")
            roles = claims.get("roles") or ["user"]
            if isinstance(roles, str):
                roles = [roles]

            return AuthenticatedIdentity(
                user_id=user_id,
                tenant_id=tenant_id,
                email=email,
                roles=list(roles),
                auth_method="oidc_bearer" if cfg.is_oidc_configured else "jwt_bearer",
            )
        except Exception as e:
            logger.warning("Bearer token validation failed: %s", e)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or expired authentication token: {e}",
                headers={"WWW-Authenticate": "Bearer"},
            ) from e

    # 2. Tenant-Scoped Service API Key Authentication
    if x_api_key:
        return _authenticate_api_key(x_api_key)

    # 3. Signed Cloud Identity-Aware Proxy (IAP) JWT Verification
    if cfg.iap_enabled and iap_jwt_assertion:
        try:
            claims = _verify_iap_jwt(iap_jwt_assertion.strip())
            sub = str(claims.get("sub") or "").strip()
            email = str(claims.get("email") or "").strip() or None
            raw_tenant = claims.get("tenant_id") or claims.get("org_id")
            if not raw_tenant:
                if cfg.is_simple_mode and not is_production_environment():
                    raw_tenant = "default"
                else:
                    raise ValueError("Signed IAP assertion missing tenant_id claim.")
            roles = claims.get("roles") or ["user"]
            if isinstance(roles, str):
                roles = [roles]
            return AuthenticatedIdentity(
                user_id=sub,
                tenant_id=str(raw_tenant).strip(),
                email=email,
                roles=list(roles),
                auth_method="iap_jwt",
            )
        except Exception as exc:
            logger.warning("Signed IAP assertion verification failed: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid IAP JWT assertion: {exc}",
            ) from exc

    if iap_user and not iap_jwt_assertion:
        logger.warning("Rejected unsigned X-Goog-Authenticated-User-Email header.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unsigned IAP headers are rejected; signed IAP assertion required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication credentials were not provided or recognized.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_role(required_role: str):
    """Dependency factory enforcing role-based access control (RBAC)."""

    async def _role_checker(
        identity: AuthenticatedIdentity = Depends(get_current_identity),
    ) -> AuthenticatedIdentity:
        if required_role not in identity.roles and "admin" not in identity.roles:
            logger.warning(
                "Access denied for user '%s': missing role '%s' (has %s)",
                identity.user_id,
                required_role,
                identity.roles,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions: requires role '{required_role}'.",
            )
        return identity

    return _role_checker
