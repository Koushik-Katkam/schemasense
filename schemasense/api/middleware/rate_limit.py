"""Sliding-Window Rate Limiting Middleware for SchemaSense API Gateway.

Derives rate-limit buckets strictly from cryptographically verified principals
(JWT/OIDC/API key/signed IAP) or source IP—never from untrusted ``X-Tenant-ID``
request headers—preventing tenant quota exhaustion and metric label spoofing.
"""

from __future__ import annotations

import logging
from typing import Awaitable, Callable

from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from schemasense.api.auth import get_current_identity
from schemasense.config import get_platform_config
from schemasense.observability.metrics import (
    normalize_endpoint_label,
    record_rate_limit_rejection,
)
from schemasense.observability.rate_limiter import get_platform_rate_limiter

logger = logging.getLogger("schemasense.api.ratelimit")

EXEMPT_PATHS = {
    "/health/live",
    "/health/ready",
    "/health/startup",
    "/api/v1/health/live",
    "/api/v1/health/ready",
    "/api/v1/health/startup",
    "/metrics",
    "/api/v1/metrics",
    "/docs",
    "/redoc",
    "/openapi.json",
}


async def _resolve_rate_limit_principal(
    request: Request,
) -> tuple[str, str]:
    """Extracts verified ``(client_key, verified_tenant_id)`` without trusting ``X-Tenant-ID``."""
    auth_header = request.headers.get("Authorization")
    x_api_key = request.headers.get("X-API-Key")
    iap_jwt = request.headers.get("X-Goog-IAP-JWT-Assertion")

    if auth_header or x_api_key or iap_jwt:
        try:
            identity = await get_current_identity(
                request,
                authorization=auth_header,
                x_api_key=x_api_key,
                iap_jwt_assertion=iap_jwt,
                iap_user=None,
            )
            return (
                f"principal:{identity.tenant_id}:{identity.user_id}",
                identity.tenant_id,
            )
        except HTTPException:
            # Invalid or unverified credentials fall back to source IP (never spoofed headers)
            pass
        except Exception:  # noqa: BLE001
            pass

    if request.client and request.client.host:
        return f"ip:{request.client.host}", "anonymous"
    return "ip:unknown", "anonymous"


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Enforces sliding-window rate limits per verified principal/IP on API endpoints."""

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        cfg = get_platform_config()
        if not cfg.rate_limit_enabled:
            return await call_next(request)

        path = request.url.path
        if path in EXEMPT_PATHS:
            return await call_next(request)

        client_key, verified_tenant_id = await _resolve_rate_limit_principal(request)
        norm_path = normalize_endpoint_label(path)

        limiter = get_platform_rate_limiter(limit_per_minute=cfg.rate_limit_per_minute)
        is_allowed, remaining, reset_seconds = limiter.check(
            key=f"{client_key}:{norm_path}",
            limit=cfg.rate_limit_per_minute,
        )

        if not is_allowed:
            record_rate_limit_rejection(
                tenant_id=verified_tenant_id, endpoint=norm_path
            )
            logger.warning(
                "Rate limit exceeded for '%s' on '%s'. Quota reset in %ds",
                client_key,
                norm_path,
                reset_seconds,
            )
            return JSONResponse(
                status_code=429,
                content={
                    "detail": f"Rate limit exceeded. Try again in {reset_seconds} seconds."
                },
                headers={
                    "Retry-After": str(reset_seconds),
                    "X-RateLimit-Limit": str(cfg.rate_limit_per_minute),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(reset_seconds),
                },
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(cfg.rate_limit_per_minute)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Reset"] = str(reset_seconds)
        return response
