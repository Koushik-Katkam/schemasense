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


_DISALLOWED_JWT_ALGORITHMS: frozenset[str] = frozenset(
    {"none", "hs256", "hs384", "hs512"}
)
_DEFAULT_OIDC_ALGORITHMS: tuple[str, ...] = ("RS256", "ES256", "EdDSA")
_DEFAULT_IAP_JWKS_URL = "https://www.gstatic.com/iap/verify/public_key-jwk"


def _parse_csv_env(name: str, explicit: list[str] | None = None) -> list[str]:
    if explicit is not None:
        return [item.strip() for item in explicit if item and item.strip()]
    raw = os.getenv(name, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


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
        oidc_issuer: str | None = None,
        oidc_audience: str | None = None,
        oidc_jwks_url: str | None = None,
        oidc_jwks_json: str | None = None,
        oidc_algorithms: list[str] | None = None,
        iap_enabled: bool | None = None,
        iap_audience: str | None = None,
        iap_jwks_url: str | None = None,
        iap_jwks_json: str | None = None,
        connection_encryption_key: str | None = None,
        allowed_db_dialects: list[str] | None = None,
        allowed_db_hosts: list[str] | None = None,
        require_tls_for_remote_db: bool | None = None,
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

        # Trusted Identity (OIDC / JWKS & Signed IAP)
        self.oidc_issuer: str | None = (
            oidc_issuer or os.getenv("SCHEMASENSE_OIDC_ISSUER") or None
        )
        self.oidc_audience: str | None = (
            oidc_audience or os.getenv("SCHEMASENSE_OIDC_AUDIENCE") or None
        )
        self.oidc_jwks_url: str | None = (
            oidc_jwks_url or os.getenv("SCHEMASENSE_OIDC_JWKS_URL") or None
        )
        self.oidc_jwks_json: str | None = (
            oidc_jwks_json or os.getenv("SCHEMASENSE_OIDC_JWKS_JSON") or None
        )
        raw_algs = _parse_csv_env("SCHEMASENSE_OIDC_ALGORITHMS", oidc_algorithms)
        filtered_algs = [
            alg for alg in raw_algs if alg.lower() not in _DISALLOWED_JWT_ALGORITHMS
        ]
        self.oidc_algorithms: list[str] = filtered_algs or list(
            _DEFAULT_OIDC_ALGORITHMS
        )

        self.iap_enabled: bool = (
            iap_enabled
            if iap_enabled is not None
            else os.getenv("SCHEMASENSE_IAP_ENABLED", "false").lower() == "true"
        )
        self.iap_audience: str | None = (
            iap_audience or os.getenv("SCHEMASENSE_IAP_AUDIENCE") or None
        )
        self.iap_jwks_url: str = (
            iap_jwks_url
            or os.getenv("SCHEMASENSE_IAP_JWKS_URL")
            or _DEFAULT_IAP_JWKS_URL
        )
        self.iap_jwks_json: str | None = (
            iap_jwks_json or os.getenv("SCHEMASENSE_IAP_JWKS_JSON") or None
        )

        # Connector Encryption & Egress Governance
        self.connection_encryption_key: str | None = (
            connection_encryption_key
            or os.getenv("SCHEMASENSE_CONNECTION_ENCRYPTION_KEY")
            or os.getenv("SCHEMASENSE_CONNECTION_ENCRYPTION_KEYS")
            or None
        )
        raw_dialects = _parse_csv_env(
            "SCHEMASENSE_ALLOWED_DB_DIALECTS", allowed_db_dialects
        )
        self.allowed_db_dialects: list[str] = [d.lower() for d in raw_dialects] or [
            "postgresql",
            "mysql",
            "sqlite",
        ]
        self.allowed_db_hosts: list[str] = _parse_csv_env(
            "SCHEMASENSE_ALLOWED_DB_HOSTS", allowed_db_hosts
        )
        self.require_tls_for_remote_db: bool = (
            require_tls_for_remote_db
            if require_tls_for_remote_db is not None
            else os.getenv(
                "SCHEMASENSE_REQUIRE_TLS_FOR_REMOTE_DB",
                "true" if self.mode == "advanced" else "false",
            ).lower()
            == "true"
        )

    @property
    def is_oidc_configured(self) -> bool:
        return bool(self.oidc_issuer or self.oidc_jwks_url or self.oidc_jwks_json)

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

        from schemasense.auth import is_production_environment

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
        if self.iap_enabled and not self.iap_audience:
            errors.append(
                "SCHEMASENSE_IAP_AUDIENCE must be configured when SCHEMASENSE_IAP_ENABLED=true."
            )
        if is_production_environment():
            if not (self.is_oidc_configured or self.iap_enabled):
                errors.append(
                    "Production Advanced Mode requires OIDC (SCHEMASENSE_OIDC_ISSUER/JWKS) "
                    "or signed IAP (SCHEMASENSE_IAP_ENABLED=true)."
                )
            if self.oidc_issuer and not (self.oidc_jwks_url or self.oidc_jwks_json):
                errors.append(
                    "SCHEMASENSE_OIDC_JWKS_URL (or OIDC JWKS JSON) must be configured in production."
                )
            clean_enc = (self.connection_encryption_key or "").strip()
            if not clean_enc or len(clean_enc) < 16:
                errors.append(
                    "SCHEMASENSE_CONNECTION_ENCRYPTION_KEY must be configured in production."
                )

            from schemasense import is_native_core_available
            from schemasense.sql_guard import SQLGuard

            if (
                self.strict_startup or SQLGuard.is_strict_double_lock_active()
            ) and not is_native_core_available():
                errors.append(
                    "Native Rust core (schemasense_core) is unavailable in strict double-lock production mode."
                )
        elif os.getenv("SCHEMASENSE_REQUIRE_NATIVE_CORE") == "1":
            from schemasense import is_native_core_available

            if not is_native_core_available():
                errors.append(
                    "Native Rust core (schemasense_core) is required by SCHEMASENSE_REQUIRE_NATIVE_CORE=1."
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
    cfg = get_platform_config()
    if cfg.is_advanced_mode and cfg.platform_db_url:
        from schemasense.connectors import resolve_database_connection_uri

        return resolve_database_connection_uri(
            clean_id, requesting_tenant_id=requesting_tenant_id
        )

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
