"""Prometheus Metrics Endpoint for SchemaSense API Gateway.

Restricts exposition to internal network scrapers, dedicated ``X-Metrics-Token``
callers, or authenticated ``admin`` / ``platform_support`` principals.
"""

from __future__ import annotations

import hmac
import ipaddress
import os

from fastapi import APIRouter, HTTPException, Request, Response, status

from schemasense.api.auth import get_current_identity
from schemasense.observability.metrics import get_metrics_registry

router = APIRouter(tags=["Observability"])


_INTERNAL_SCRAPER_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_internal_scraper_request(request: Request) -> bool:
    if request.headers.get("X-Forwarded-For") or request.headers.get("Forwarded"):
        # Traffic arriving through an external reverse proxy must authenticate explicitly
        return False
    host = request.client.host if request.client else ""
    if host in ("127.0.0.1", "::1", "localhost", "testclient"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return any(ip in net for net in _INTERNAL_SCRAPER_NETWORKS)
    except ValueError:
        return False


async def _authorize_metrics_request(request: Request) -> None:
    if os.getenv("SCHEMASENSE_METRICS_PUBLIC", "").lower() in ("true", "1", "yes"):
        return

    configured_token = os.getenv("SCHEMASENSE_METRICS_TOKEN", "").strip()
    provided_token = request.headers.get("X-Metrics-Token", "").strip()
    if (
        configured_token
        and provided_token
        and hmac.compare_digest(provided_token, configured_token)
    ):
        return

    auth_header = request.headers.get("Authorization")
    if auth_header:
        identity = await get_current_identity(
            request,
            authorization=auth_header,
            x_api_key=None,
            iap_jwt_assertion=None,
            iap_user=None,
        )
        if any(r in ("admin", "platform_support", "metrics") for r in identity.roles):
            return
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Metrics access requires admin, platform_support, or metrics role.",
        )

    if _is_internal_scraper_request(request):
        return

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Metrics endpoint restricted to internal network or authorized monitoring principals.",
    )


@router.get("/metrics", summary="Export Prometheus Platform Metrics")
async def export_metrics(request: Request) -> Response:
    """Exports sanitized application, agent, tool, and system metrics in Prometheus format."""
    await _authorize_metrics_request(request)
    registry = get_metrics_registry()
    exposition_text = registry.generate_exposition()
    return Response(
        content=exposition_text,
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
