"""SchemaSense 2.0 Configuration Management.

Enforces strict separation between Simple Mode (zero external daemons) and
Advanced Mode (enterprise platform), with secure connection references,
trusted CORS origin controls, and authenticated context derivation.
"""

from __future__ import annotations

import logging
import os
from typing import Literal
from urllib.parse import quote, urlparse

from sqlalchemy.engine import URL

logger = logging.getLogger("schemasense.config")

# Deployment Modes
DeploymentMode = Literal["simple", "advanced"]

_INSECURE_DEFAULT_SECRETS: frozenset[str] = frozenset(
    {
        "schemasense-insecure-dev-secret-change-in-prod",
        "schemasense-production-enterprise-jwt-key",
        "changeme",
        "change-me",
        "secret",
        "dev-secret",
    }
)


class PlatformConfig:
    """Immutable, validated configuration for SchemaSense."""

    def __init__(
        self,
        mode: DeploymentMode | None = None,
        cors_allowed_origins: list[str] | None = None,
        jwt_secret_key: str | None = None,
        jwt_algorithm: str = "HS256",
        platform_db_url: str | None = None,
        redis_url: str | None = None,
        rate_limit_enabled: bool | None = None,
        rate_limit_per_minute: int | None = None,
        telemetry_enabled: bool | None = None,
        otel_exporter_endpoint: str | None = None,
        strict_startup: bool | None = None,
    ) -> None:
        raw_strict = (
            strict_startup
            if strict_startup is not None
            else os.getenv("SCHEMASENSE_STRICT_STARTUP", "false").lower() == "true"
        )
        self.strict_startup: bool = raw_strict

        mode_str = mode or os.getenv("SCHEMASENSE_MODE") or "simple"
        raw_mode = mode_str.strip().lower()

        if raw_mode not in ("simple", "advanced"):
            if self.strict_startup:
                raise ValueError(
                    f"Invalid SCHEMASENSE_MODE '{raw_mode}'; expected 'simple' or 'advanced'."
                )
            logger.warning(
                "Unrecognized SCHEMASENSE_MODE '%s'; defaulting to 'simple'",
                raw_mode,
            )
            raw_mode = "simple"

        self.mode: DeploymentMode = "advanced" if raw_mode == "advanced" else "simple"

        # CORS: Canonical SCHEMASENSE_CORS_ORIGINS with deprecated fallback alias
        env_origins = os.getenv("SCHEMASENSE_CORS_ORIGINS")
        if not env_origins:
            legacy_origins = os.getenv("CORS_ALLOWED_ORIGINS")
            if legacy_origins:
                logger.warning(
                    "CORS_ALLOWED_ORIGINS is deprecated; use SCHEMASENSE_CORS_ORIGINS instead."
                )
                env_origins = legacy_origins
        raw_env_origins = (
            env_origins
            or "http://localhost:8501,http://127.0.0.1:8501,http://localhost:3000"
        )
        raw_origins = (
            cors_allowed_origins
            if cors_allowed_origins is not None
            else raw_env_origins.split(",")
        )
        cleaned_origins = [origin.strip() for origin in raw_origins if origin.strip()]
        # Never allow wildcard when authenticated requests are served
        self.cors_allowed_origins: list[str] = [o for o in cleaned_origins if o != "*"]
        if not self.cors_allowed_origins:
            self.cors_allowed_origins = [
                "http://localhost:8501",
                "http://127.0.0.1:8501",
            ]

        # JWT / OIDC Configuration: Canonical SCHEMASENSE_JWT_SECRET with deprecated alias
        env_secret = os.getenv("SCHEMASENSE_JWT_SECRET")
        if not env_secret:
            legacy_secret = os.getenv("JWT_SECRET_KEY")
            if legacy_secret:
                logger.warning(
                    "JWT_SECRET_KEY is deprecated; use SCHEMASENSE_JWT_SECRET instead."
                )
                env_secret = legacy_secret

        resolved_secret = (
            jwt_secret_key
            or env_secret
            or "schemasense-insecure-dev-secret-change-in-prod"
        )
        self.jwt_secret_key: str = resolved_secret
        self.jwt_algorithm: str = jwt_algorithm

        # Advanced Mode Infrastructure (None in Simple Mode)
        resolved_db_url = platform_db_url or os.getenv("SCHEMASENSE_PLATFORM_DB_URL")
        if not resolved_db_url:
            db_host = os.getenv("SCHEMASENSE_PLATFORM_DB_HOST")
            db_user = os.getenv("SCHEMASENSE_PLATFORM_DB_USER")
            db_password = os.getenv("SCHEMASENSE_PLATFORM_DB_PASSWORD")
            db_name = os.getenv("SCHEMASENSE_PLATFORM_DB_NAME", "schemasense_platform")
            db_port = os.getenv("SCHEMASENSE_PLATFORM_DB_PORT", "5432")
            if db_host and db_user is not None and db_password is not None:
                resolved_db_url = URL.create(
                    "postgresql+psycopg2",
                    username=db_user,
                    password=db_password,
                    host=db_host,
                    port=int(db_port),
                    database=db_name,
                ).render_as_string(hide_password=False)
        self.platform_db_url: str | None = resolved_db_url

        resolved_redis_url = redis_url or os.getenv("REDIS_URL")
        if not resolved_redis_url:
            redis_host = os.getenv("REDIS_HOST")
            redis_port = os.getenv("REDIS_PORT", "6379")
            redis_db = os.getenv("REDIS_DB", "0")
            redis_password = os.getenv("REDIS_PASSWORD")
            if redis_host:
                auth_part = (
                    f":{quote(redis_password, safe='')}@" if redis_password else ""
                )
                resolved_redis_url = (
                    f"redis://{auth_part}{redis_host}:{redis_port}/{redis_db}"
                )
        self.redis_url: str | None = resolved_redis_url
        self.celery_broker_url: str | None = (
            os.getenv("CELERY_BROKER_URL") or self.redis_url
        )
        self.celery_result_backend: str | None = (
            os.getenv("CELERY_RESULT_BACKEND") or self.redis_url
        )

        # Observability & Rate Limiting
        raw_rl_enabled = (
            rate_limit_enabled
            if rate_limit_enabled is not None
            else os.getenv("SCHEMASENSE_RATE_LIMIT_ENABLED", "true").lower() == "true"
        )
        self.rate_limit_enabled: bool = raw_rl_enabled

        raw_rl_limit = rate_limit_per_minute or int(
            os.getenv("SCHEMASENSE_RATE_LIMIT_PER_MINUTE", "120")
        )
        self.rate_limit_per_minute: int = max(1, raw_rl_limit)

        raw_tel_enabled = (
            telemetry_enabled
            if telemetry_enabled is not None
            else os.getenv("SCHEMASENSE_TELEMETRY_ENABLED", "true").lower() == "true"
        )
        self.telemetry_enabled: bool = raw_tel_enabled
        self.otel_exporter_endpoint: str | None = otel_exporter_endpoint or os.getenv(
            "OTEL_EXPORTER_OTLP_ENDPOINT"
        )

    @property
    def is_advanced_mode(self) -> bool:
        return self.mode == "advanced"

    @property
    def is_simple_mode(self) -> bool:
        return self.mode == "simple"

    def validate_advanced_settings(self) -> list[str]:
        """Validates mandatory enterprise settings when running in Advanced Mode."""
        if self.is_simple_mode:
            return []

        errors: list[str] = []
        clean_secret = (self.jwt_secret_key or "").strip()
        if (
            not clean_secret
            or len(clean_secret) < 16
            or clean_secret.lower() in _INSECURE_DEFAULT_SECRETS
        ):
            errors.append(
                "Invalid or insecure SCHEMASENSE_JWT_SECRET configured for Advanced Mode."
            )
        if not self.platform_db_url:
            errors.append(
                "SCHEMASENSE_PLATFORM_DB_URL must be configured in Advanced Mode."
            )
        if not (self.redis_url or self.celery_broker_url):
            errors.append(
                "REDIS_URL or CELERY_BROKER_URL must be configured in Advanced Mode."
            )
        return errors

    def enforce_startup_invariants(self) -> None:
        """Raises RuntimeError if required Advanced Mode startup configuration is invalid."""
        errors = self.validate_advanced_settings()
        if errors:
            raise RuntimeError(
                "Advanced Mode startup validation failed: " + "; ".join(errors)
            )


# Global Default Config
_CURRENT_CONFIG: PlatformConfig | None = None


def get_platform_config() -> PlatformConfig:
    """Retrieves or initializes the active platform configuration."""
    global _CURRENT_CONFIG
    if _CURRENT_CONFIG is None:
        _CURRENT_CONFIG = PlatformConfig()
    return _CURRENT_CONFIG


def set_platform_config(config: PlatformConfig | None) -> None:
    """Overrides the active platform configuration (primarily for testing)."""
    global _CURRENT_CONFIG
    _CURRENT_CONFIG = config


# ─────────────────────────────────────────────────────────────
# SECURE CONNECTION REFERENCE REGISTRY
# Avoids persisting or passing raw credentials / database URIs
# ─────────────────────────────────────────────────────────────

_CONNECTION_REGISTRY: dict[str, dict[str, str]] = {}


def clear_connection_references() -> None:
    """Clears all registered connection references (used for test isolation)."""
    _CONNECTION_REGISTRY.clear()


def register_connection_reference(
    connection_id: str,
    database_uri: str,
    name: str = "",
    tenant_id: str = "default",
) -> str:
    """Registers a database URI under a secure, server-side connection reference ID.

    The client and state machines only ever see and pass `connection_id`.
    """
    clean_id = connection_id.strip()
    if not clean_id:
        raise ValueError("connection_id must not be empty.")

    _CONNECTION_REGISTRY[clean_id] = {
        "uri": database_uri,
        "name": name or clean_id,
        "tenant_id": tenant_id,
    }
    return clean_id


def resolve_connection_reference(
    connection_id: str,
    requesting_tenant_id: str = "default",
) -> str:
    """Resolves a connection_id to its actual database URI, enforcing tenant isolation.

    Raises:
        KeyError: If connection_id does not exist.
        PermissionError: If tenant does not own the connection.
    """
    clean_id = connection_id.strip()
    if clean_id not in _CONNECTION_REGISTRY:
        raise KeyError(f"Connection reference '{clean_id}' not found.")

    entry = _CONNECTION_REGISTRY[clean_id]
    if entry["tenant_id"] != requesting_tenant_id and entry["tenant_id"] != "*":
        logger.warning(
            "Tenant '%s' attempted to access connection '%s' owned by '%s'",
            requesting_tenant_id,
            clean_id,
            entry["tenant_id"],
        )
        raise PermissionError(
            f"Tenant '{requesting_tenant_id}' is not authorized to access connection '{clean_id}'."
        )

    return entry["uri"]


def sanitize_uri_for_display(database_uri: str) -> str:
    """Redacts credentials from a database URI for safe display/logging."""
    try:
        parsed = urlparse(database_uri)
        if parsed.password:
            netloc = f"{parsed.username or ''}:***@{parsed.hostname or ''}"
            if parsed.port:
                netloc += f":{parsed.port}"
            return parsed._replace(netloc=netloc).geturl()
        return database_uri
    except (ValueError, TypeError, AttributeError):
        return "<sanitized_uri>"
