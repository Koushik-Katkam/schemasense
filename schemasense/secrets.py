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
_ENC_V1_PREFIX = "enc:v1:"
_ENC_V2_PREFIX = "enc:v2:"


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


def _parse_keyring_entries() -> list[tuple[str, bytes, bool]]:
    cfg = get_platform_config()
    raw_keys = (cfg.connection_encryption_key or "").strip()
    if raw_keys:
        entries: list[tuple[str, bytes, bool]] = []
        for idx, raw_part in enumerate(raw_keys.split(",")):
            part = raw_part.strip()
            if not part:
                continue
            if ":" in part:
                kid, secret_val = part.split(":", 1)
                clean_kid = kid.strip() or f"k{idx + 1}"
                entries.append((clean_kid, _normalize_fernet_key(secret_val), True))
            else:
                norm_key = _normalize_fernet_key(part)
                kid = hashlib.sha256(norm_key).hexdigest()[:8]
                entries.append((kid, norm_key, False))
        if entries:
            return entries

    if is_production_environment() and cfg.is_advanced_mode:
        raise SecretResolutionError(
            "SCHEMASENSE_CONNECTION_ENCRYPTION_KEY must be configured in production."
        )

    dev_seed = f"schemasense:dev-only-conn-key:{cfg.jwt_secret_key}"
    return [("dev", _normalize_fernet_key(dev_seed), False)]


def get_active_key_id() -> str:
    """Returns the identifier of the active primary envelope encryption key."""
    return _parse_keyring_entries()[0][0]


def _get_cipher() -> MultiFernet:
    return MultiFernet(
        [Fernet(key_bytes) for _, key_bytes, _ in _parse_keyring_entries()]
    )


def encrypt_connection_uri(plaintext_uri: str) -> str:
    """Encrypts a database URI using key-versioned MultiFernet envelope encryption."""
    if not plaintext_uri or not plaintext_uri.strip():
        raise ValueError("Cannot encrypt an empty database URI.")
    entries = _parse_keyring_entries()
    key_id, _, is_explicit_kid = entries[0]
    token = _get_cipher().encrypt(plaintext_uri.encode("utf-8")).decode("utf-8")
    if is_explicit_kid:
        return f"{_ENC_V2_PREFIX}{key_id}:{token}"
    return f"{_ENC_V1_PREFIX}{token}"


def decrypt_connection_uri(stored_payload: str) -> str:
    """Decrypts an encrypted_uri (``enc:v1:`` or ``enc:v2:``) stored in ConnectionReference."""
    if stored_payload.startswith(_ENC_V2_PREFIX):
        remainder = stored_payload[len(_ENC_V2_PREFIX) :]
        if ":" not in remainder:
            raise SecretResolutionError("Malformed v2 encrypted connection envelope.")
        _, raw_token = remainder.split(":", 1)
        ciphertext = raw_token.encode("utf-8")
    elif stored_payload.startswith(_ENC_V1_PREFIX):
        ciphertext = stored_payload[len(_ENC_V1_PREFIX) :].encode("utf-8")
    else:
        raise SecretResolutionError(
            "Unsupported encrypted connection URI format; plaintext URIs are rejected."
        )

    try:
        return _get_cipher().decrypt(ciphertext).decode("utf-8")
    except InvalidToken as exc:
        raise SecretResolutionError(
            "Failed to decrypt stored connection URI with active encryption keys."
        ) from exc


def reencrypt_connection_uri(stored_payload: str) -> str:
    """Rotates ciphertext from an older key in MultiFernet to the active primary key."""
    if stored_payload.startswith(_ENC_V2_PREFIX):
        remainder = stored_payload[len(_ENC_V2_PREFIX) :]
        if ":" not in remainder:
            raise SecretResolutionError("Malformed v2 encrypted connection envelope.")
        _, raw_token = remainder.split(":", 1)
        ciphertext = raw_token.encode("utf-8")
    elif stored_payload.startswith(_ENC_V1_PREFIX):
        ciphertext = stored_payload[len(_ENC_V1_PREFIX) :].encode("utf-8")
    else:
        raise SecretResolutionError(
            "Cannot rotate unsupported or vault-reference connection URI payload."
        )

    try:
        rotated_token = _get_cipher().rotate(ciphertext).decode("utf-8")
    except InvalidToken as exc:
        raise SecretResolutionError(
            "Failed to rotate stored connection URI: active keyring cannot decrypt existing payload."
        ) from exc
    return f"{_ENC_V2_PREFIX}{get_active_key_id()}:{rotated_token}"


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
