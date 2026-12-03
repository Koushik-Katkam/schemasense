"""Envelope Encryption & Secret Pointer Resolution for SchemaSense Connectors.

Never stores plaintext database credentials or secret tokens in Platform DB.
Uses Fernet / MultiFernet authenticated encryption (AES-128-CBC + HMAC-SHA256)
for encrypted connection payloads and pluggable resolution for external secret
pointers (``env://``, ``vault://``, or registered secret resolvers).
"""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Callable

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from schemasense.auth import is_production_environment
from schemasense.config import get_platform_config

_SECRET_RESOLVERS: dict[str, Callable[[str], str]] = {}
_ENC_PREFIX = "enc:v1:"


class SecretResolutionError(RuntimeError):
    """Raised when an encrypted payload or external secret pointer cannot be resolved."""


def register_secret_resolver(scheme: str, resolver: Callable[[str], str]) -> None:
    """Registers a custom external secret provider handler for a URI scheme."""
    _SECRET_RESOLVERS[scheme.strip().lower()] = resolver


def clear_secret_resolvers() -> None:
    """Clears custom external secret resolvers (primarily for test isolation)."""
    _SECRET_RESOLVERS.clear()


def _normalize_fernet_key(raw_key: str) -> bytes:
    """Normalizes either a standard 44-char Fernet key or an arbitrary passphrase."""
    candidate = raw_key.strip()
    try:
        Fernet(candidate.encode("utf-8"))
        return candidate.encode("utf-8")
    except (ValueError, TypeError):
        digest = hashlib.sha256(
            f"schemasense:conn-encryption:v1:{candidate}".encode("utf-8")
        ).digest()
        return base64.urlsafe_b64encode(digest)


def _get_cipher() -> MultiFernet:
    cfg = get_platform_config()
    raw_keys = (cfg.connection_encryption_key or "").strip()
    if raw_keys:
        key_parts = [k.strip() for k in raw_keys.split(",") if k.strip()]
        return MultiFernet([Fernet(_normalize_fernet_key(k)) for k in key_parts])

    if is_production_environment() and cfg.is_advanced_mode:
        raise SecretResolutionError(
            "SCHEMASENSE_CONNECTION_ENCRYPTION_KEY must be configured in production."
        )

    dev_seed = f"schemasense:dev-only-conn-key:{cfg.jwt_secret_key}"
    return MultiFernet([Fernet(_normalize_fernet_key(dev_seed))])


def encrypt_connection_uri(plaintext_uri: str) -> str:
    """Encrypts a database URI using authenticated Fernet encryption."""
    if not plaintext_uri or not plaintext_uri.strip():
        raise ValueError("Cannot encrypt an empty database URI.")
    token = _get_cipher().encrypt(plaintext_uri.encode("utf-8")).decode("utf-8")
    return f"{_ENC_PREFIX}{token}"


def decrypt_connection_uri(stored_payload: str) -> str:
    """Decrypts an encrypted_uri stored in PostgreSQL ConnectionReference."""
    if not stored_payload.startswith(_ENC_PREFIX):
        raise SecretResolutionError(
            "Unsupported encrypted connection URI format; plaintext URIs are rejected."
        )
    ciphertext = stored_payload[len(_ENC_PREFIX) :].encode("utf-8")
    try:
        return _get_cipher().decrypt(ciphertext).decode("utf-8")
    except InvalidToken as exc:
        raise SecretResolutionError(
            "Failed to decrypt stored connection URI with active encryption keys."
        ) from exc


def resolve_vault_pointer(vault_pointer: str) -> str:
    """Resolves a versioned external secret pointer without reading plaintext DB fields."""
    pointer = vault_pointer.strip()
    if "://" not in pointer:
        raise SecretResolutionError(f"Invalid vault pointer format: '{pointer}'.")

    scheme, target = pointer.split("://", 1)
    clean_scheme = scheme.strip().lower()

    if clean_scheme in _SECRET_RESOLVERS:
        return _SECRET_RESOLVERS[clean_scheme](target)

    if clean_scheme == "env":
        env_name = target.strip().split("#", 1)[0]
        value = os.getenv(env_name)
        if not value:
            raise SecretResolutionError(
                f"Environment secret '{env_name}' referenced by vault pointer is unset."
            )
        return value

    raise SecretResolutionError(
        f"No secret resolver registered for vault pointer scheme '{clean_scheme}'."
    )
