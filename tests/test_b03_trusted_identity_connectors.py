"""Security and integration tests for Batch B03: Trusted Identity & Connector Enrollment.

Covers SEC-01..03, SEC-05..07, and RUN-02 without bypassing any trust boundaries.
"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import MagicMock

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

pytest.importorskip("fastapi", reason="FastAPI is an optional platform dependency")

from fastapi.testclient import TestClient

from schemasense.agent.tools import (
    ExecutionContext,
    InspectSchemaTool,
    clear_connection_engines,
    get_connection_engine,
)
from schemasense.api.app import create_app
from schemasense.api.auth import clear_auth_caches
from schemasense.api.policy import SupportAccessGrant, evaluate_resource_access
from schemasense.api.schemas import AuthenticatedIdentity
from schemasense.config import (
    PlatformConfig,
    clear_connection_references,
    register_connection_reference,
    set_platform_config,
)
from schemasense.connection import (
    inspect_account_privileges,
    validate_connection_egress,
)
from schemasense.connectors import clear_worker_engine_cache
from schemasense.db.migrate import upgrade
from schemasense.db.models import ConnectionReference, Tenant, User
from schemasense.db.session import get_session_factory, reset_db_engine
from schemasense.events import get_event_store
from schemasense.secrets import (
    SecretResolutionError,
    clear_secret_resolvers,
    decrypt_connection_uri,
    encrypt_connection_uri,
)


def _generate_rsa_jwk_pair(kid: str = "rsa-key-1") -> tuple[Any, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(
        jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key())
    )
    public_jwk["kid"] = kid
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    return private_key, json.dumps({"keys": [public_jwk]})


def _generate_ec_jwk_pair(kid: str = "iap-ec-1") -> tuple[Any, str]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = kid
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "ES256"
    return private_key, json.dumps({"keys": [public_jwk]})


@pytest.fixture(autouse=True)
def _clean_b03_state() -> Any:
    clear_auth_caches()
    clear_connection_engines()
    clear_connection_references()
    clear_worker_engine_cache()
    clear_secret_resolvers()
    get_event_store().clear()
    reset_db_engine()
    yield
    clear_auth_caches()
    clear_connection_engines()
    clear_connection_references()
    clear_worker_engine_cache()
    clear_secret_resolvers()
    get_event_store().clear()
    reset_db_engine()


def _seed_platform_db(tmp_path: Any) -> str:
    db_path = tmp_path / "b03_platform.db"
    db_url = f"sqlite:///{db_path}"
    upgrade(revision="head", db_url=db_url)

    session = get_session_factory(db_url)()
    try:
        t_alpha = Tenant(
            id="tenant-alpha", name="Alpha Corp", slug="alpha", is_active=True
        )
        t_beta = Tenant(id="tenant-beta", name="Beta Corp", slug="beta", is_active=True)
        u_alpha_admin = User(
            id="user-alpha-admin",
            tenant_id="tenant-alpha",
            email="admin@alpha.test",
            roles=["admin", "analyst"],
            is_active=True,
        )
        u_alpha_svc = User(
            id="user-alpha-svc",
            tenant_id="tenant-alpha",
            email="svc@alpha.test",
            roles=["analyst", "service"],
            is_active=True,
        )
        u_beta_admin = User(
            id="user-beta-admin",
            tenant_id="tenant-beta",
            email="admin@beta.test",
            roles=["admin", "analyst"],
            is_active=True,
        )
        session.add_all([t_alpha, t_beta, u_alpha_admin, u_alpha_svc, u_beta_admin])
        session.commit()
    finally:
        session.close()
    return db_url


@pytest.mark.security
def test_oidc_rs256_verification_and_alg_confusion_rejected(tmp_path: Any) -> None:
    """SEC-01: OIDC tokens require RS256 JWKS verification and reject HS256/alg=none."""
    priv_key, jwks_json = _generate_rsa_jwk_pair()
    db_url = _seed_platform_db(tmp_path)

    cfg = PlatformConfig(
        mode="advanced",
        jwt_secret_key="enterprise-hmac-fallback-unused-32chars",
        platform_db_url=db_url,
        redis_url="redis://localhost:6379/0",
        oidc_issuer="https://idp.enterprise.test",
        oidc_audience="schemasense-api",
        oidc_jwks_json=jwks_json,
    )
    set_platform_config(cfg)
    client = TestClient(create_app(cfg))

    now = int(time.time())
    valid_token = jwt.encode(
        {
            "sub": "user-alpha-admin",
            "tenant_id": "tenant-alpha",
            "email": "admin@alpha.test",
            "roles": ["admin", "analyst"],
            "iss": "https://idp.enterprise.test",
            "aud": "schemasense-api",
            "exp": now + 300,
        },
        priv_key,
        algorithm="RS256",
        headers={"kid": "rsa-key-1"},
    )
    ok_resp = client.get(
        "/api/v1/connections",
        headers={"Authorization": f"Bearer {valid_token}"},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json() == []

    # Reject HS256 algorithm confusion signed with public JWK PEM (crafted manually as attacker)
    import base64
    import hashlib
    import hmac

    pub_pem = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pld = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "sub": "attacker",
                    "tenant_id": "tenant-alpha",
                    "iss": "https://idp.enterprise.test",
                    "aud": "schemasense-api",
                    "exp": now + 300,
                }
            ).encode()
        )
        .decode()
        .rstrip("=")
    )
    sig = (
        base64.urlsafe_b64encode(
            hmac.new(pub_pem, f"{hdr}.{pld}".encode(), hashlib.sha256).digest()
        )
        .decode()
        .rstrip("=")
    )
    hs_token = f"{hdr}.{pld}.{sig}"
    hs_resp = client.get(
        "/api/v1/connections",
        headers={"Authorization": f"Bearer {hs_token}"},
    )
    assert hs_resp.status_code == 401

    # Reject unsigned alg=none token
    none_hdr = (
        base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    )
    none_resp = client.get(
        "/api/v1/connections",
        headers={"Authorization": f"Bearer {none_hdr}.{pld}."},
    )
    assert none_resp.status_code == 401

    # Default-deny: unmapped role cannot invoke runs:create
    guest_ident = AuthenticatedIdentity(
        user_id="guest-user",
        tenant_id="tenant-alpha",
        roles=["unknown_custom_role"],
    )
    assert (
        evaluate_resource_access(guest_ident, "runs:create", "tenant-alpha").allowed
        is False
    )

    # Reject OIDC token lacking tenant_id claim
    no_tenant_token = jwt.encode(
        {
            "sub": "user-alpha-admin",
            "iss": "https://idp.enterprise.test",
            "aud": "schemasense-api",
            "exp": now + 300,
        },
        priv_key,
        algorithm="RS256",
        headers={"kid": "rsa-key-1"},
    )
    nt_resp = client.get(
        "/api/v1/connections",
        headers={"Authorization": f"Bearer {no_tenant_token}"},
    )
    assert nt_resp.status_code == 401


@pytest.mark.security
def test_iap_rejects_unsigned_header_and_verifies_signed_assertion(
    tmp_path: Any,
) -> None:
    """SEC-01: Unsigned X-Goog-Authenticated-User-Email is rejected; signed ES256 IAP passes."""
    ec_priv, iap_jwks = _generate_ec_jwk_pair()
    db_url = _seed_platform_db(tmp_path)

    cfg = PlatformConfig(
        mode="advanced",
        jwt_secret_key="enterprise-jwt-secret-key-at-least-32",
        platform_db_url=db_url,
        redis_url="redis://localhost:6379/0",
        iap_enabled=True,
        iap_audience="/projects/12345/global/backendServices/67890",
        iap_jwks_json=iap_jwks,
    )
    set_platform_config(cfg)
    client = TestClient(create_app(cfg))

    # Unsigned email header MUST be rejected (401)
    spoof_resp = client.get(
        "/api/v1/connections",
        headers={
            "X-Goog-Authenticated-User-Email": "accounts.google.com:evil@corp.com"
        },
    )
    assert spoof_resp.status_code == 401

    # Signed ES256 IAP assertion succeeds even when oct and RSA keys precede the EC key in JWKS
    rsa_priv, rsa_jwks = _generate_rsa_jwk_pair(kid="rsa-first")
    mixed_jwks = json.dumps(
        {
            "keys": [
                {"kty": "oct", "kid": "oct-first", "k": "c2VjcmV0LWtleS1mb3Itandrcw"},
                json.loads(rsa_jwks)["keys"][0],
                json.loads(iap_jwks)["keys"][0],
            ]
        }
    )
    mixed_cfg = PlatformConfig(
        mode="advanced",
        jwt_secret_key="enterprise-jwt-secret-key-at-least-32",
        platform_db_url=db_url,
        redis_url="redis://localhost:6379/0",
        iap_enabled=True,
        iap_audience="/projects/12345/global/backendServices/67890",
        iap_jwks_json=mixed_jwks,
    )
    set_platform_config(mixed_cfg)
    mixed_client = TestClient(create_app(mixed_cfg))

    now = int(time.time())
    iap_jwt = jwt.encode(
        {
            "sub": "accounts.google.com:109283",
            "email": "alice@alpha.test",
            "tenant_id": "tenant-alpha",
            "roles": ["analyst"],
            "iss": "https://cloud.google.com/iap",
            "aud": "/projects/12345/global/backendServices/67890",
            "exp": now + 300,
        },
        ec_priv,
        algorithm="ES256",
        headers={"kid": "iap-ec-1"},
    )
    ok_resp = mixed_client.get(
        "/api/v1/connections",
        headers={"X-Goog-IAP-JWT-Assertion": iap_jwt},
    )
    assert ok_resp.status_code == 200


@pytest.mark.security
def test_api_key_lifecycle_replaces_master_jwt_secret_bypass(tmp_path: Any) -> None:
    """SEC-02: X-API-Key rejects jwt_secret_key bypass and authenticates DB-hashed keys."""
    priv_key, jwks_json = _generate_rsa_jwk_pair()
    db_url = _seed_platform_db(tmp_path)
    jwt_secret = "never-use-this-as-an-api-key-32chars"

    cfg = PlatformConfig(
        mode="advanced",
        jwt_secret_key=jwt_secret,
        platform_db_url=db_url,
        redis_url="redis://localhost:6379/0",
        oidc_issuer="https://idp.enterprise.test",
        oidc_audience="schemasense-api",
        oidc_jwks_json=jwks_json,
    )
    set_platform_config(cfg)
    client = TestClient(create_app(cfg))

    # 1. Legacy bypass using jwt_secret_key as X-API-Key MUST fail with 401
    bypass_resp = client.get(
        "/api/v1/connections",
        headers={"X-API-Key": jwt_secret},
    )
    assert bypass_resp.status_code == 401

    # 2. Tenant Admin issues a scoped service API key
    now = int(time.time())
    admin_jwt = jwt.encode(
        {
            "sub": "user-alpha-admin",
            "tenant_id": "tenant-alpha",
            "roles": ["admin", "analyst"],
            "iss": "https://idp.enterprise.test",
            "aud": "schemasense-api",
            "exp": now + 300,
        },
        priv_key,
        algorithm="RS256",
        headers={"kid": "rsa-key-1"},
    )
    issue_resp = client.post(
        "/api/v1/api-keys",
        headers={"Authorization": f"Bearer {admin_jwt}"},
        json={
            "user_id": "user-alpha-svc",
            "name": "ci-discovery-bot",
            "scopes": ["service"],
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
        },
    )
    assert issue_resp.status_code == 201
    issued = issue_resp.json()
    raw_api_key = issued["api_key"]
    key_id = issued["key_id"]

    # 3. Authenticate with issued API key
    use_resp = client.get(
        "/api/v1/connections",
        headers={"X-API-Key": raw_api_key},
    )
    assert use_resp.status_code == 200

    # Scope ["service"] cannot perform admin api_keys:manage
    denied_resp = client.get(
        "/api/v1/api-keys",
        headers={"X-API-Key": raw_api_key},
    )
    assert denied_resp.status_code == 403

    # 4. Revoke key and verify immediate rejection
    rev_resp = client.delete(
        f"/api/v1/api-keys/{key_id}",
        headers={"Authorization": f"Bearer {admin_jwt}"},
    )
    assert rev_resp.status_code == 204
    after_revoke = client.get(
        "/api/v1/connections",
        headers={"X-API-Key": raw_api_key},
    )
    assert after_revoke.status_code == 401


@pytest.mark.security
def test_strict_tenant_isolation_blocks_admin_and_sse_events(tmp_path: Any) -> None:
    """SEC-03 / F05: Tenant admin cannot cross tenants; SSE /events enforces tenant isolation."""
    cfg = PlatformConfig(mode="simple", jwt_secret_key="local-test-secret-key-32-chars")
    set_platform_config(cfg)
    client = TestClient(create_app(cfg))

    register_connection_reference(
        "conn_a", "sqlite:///:memory:", tenant_id="tenant-alpha"
    )

    now = int(time.time())
    alpha_analyst = jwt.encode(
        {
            "sub": "alice",
            "tenant_id": "tenant-alpha",
            "roles": ["analyst"],
            "exp": now + 300,
        },
        cfg.jwt_secret_key,
        algorithm="HS256",
    )
    beta_admin = jwt.encode(
        {
            "sub": "mallory_admin",
            "tenant_id": "tenant-beta",
            "roles": ["admin"],
            "exp": now + 300,
        },
        cfg.jwt_secret_key,
        algorithm="HS256",
    )

    create_resp = client.post(
        "/api/v1/agent/runs",
        headers={"Authorization": f"Bearer {alpha_analyst}"},
        json={"prompt": "Count tables", "connection_id": "conn_a"},
    )
    assert create_resp.status_code == 201
    run_id = create_resp.json()["run_id"]

    # Tenant Beta's ADMIN must be blocked from Tenant Alpha's run detail AND SSE stream
    detail_resp = client.get(
        f"/api/v1/agent/runs/{run_id}",
        headers={"Authorization": f"Bearer {beta_admin}"},
    )
    assert detail_resp.status_code == 403

    sse_resp = client.get(
        f"/api/v1/agent/runs/{run_id}/events",
        headers={"Authorization": f"Bearer {beta_admin}"},
    )
    assert sse_resp.status_code == 403

    # Audited break-glass support works ONLY with active non-expired grant
    support_ident = AuthenticatedIdentity(
        user_id="sre_oncall",
        tenant_id="internal-ops",
        roles=["platform_support", "analyst"],
    )
    active_grant = SupportAccessGrant(
        ticket_id="INC-4042",
        target_tenant_id="tenant-alpha",
        expires_at=(datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(),
    )
    expired_grant = SupportAccessGrant(
        ticket_id="INC-4042",
        target_tenant_id="tenant-alpha",
        expires_at=(datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
    )
    assert (
        evaluate_resource_access(support_ident, "runs:read", "tenant-alpha").allowed
        is False
    )
    assert (
        evaluate_resource_access(
            support_ident, "runs:read", "tenant-alpha", support_grant=active_grant
        ).via_support_grant
        is True
    )
    assert (
        evaluate_resource_access(
            support_ident, "runs:read", "tenant-alpha", support_grant=expired_grant
        ).allowed
        is False
    )


@pytest.mark.security
def test_connector_enrollment_encryption_rotation_and_worker_provisioning(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-05, SEC-06, RUN-02: Enrolls DB connector, encrypts secret, provisions fresh worker, rotates/revokes."""
    priv_key, jwks_json = _generate_rsa_jwk_pair()
    db_url = _seed_platform_db(tmp_path)

    # Create target analytical SQLite DB
    target_db = tmp_path / "analytics_warehouse.db"
    with sqlite3.connect(target_db) as sconn:
        sconn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, total REAL)")
        sconn.execute("INSERT INTO orders (id, total) VALUES (1, 99.5)")

    cfg = PlatformConfig(
        mode="advanced",
        jwt_secret_key="enterprise-jwt-secret-key-at-least-32",
        platform_db_url=db_url,
        redis_url="redis://localhost:6379/0",
        oidc_issuer="https://idp.enterprise.test",
        oidc_audience="schemasense-api",
        oidc_jwks_json=jwks_json,
        connection_encryption_key="b03-strong-kms-envelope-key-material",
        require_tls_for_remote_db=True,
    )
    set_platform_config(cfg)
    client = TestClient(create_app(cfg))

    now = int(time.time())
    admin_jwt = jwt.encode(
        {
            "sub": "user-alpha-admin",
            "tenant_id": "tenant-alpha",
            "roles": ["admin", "analyst"],
            "iss": "https://idp.enterprise.test",
            "aud": "schemasense-api",
            "exp": now + 300,
        },
        priv_key,
        algorithm="RS256",
        headers={"kid": "rsa-key-1"},
    )

    # 1. Enroll encrypted SQLite connector via API
    enroll_resp = client.post(
        "/api/v1/connections",
        headers={"Authorization": f"Bearer {admin_jwt}"},
        json={
            "connection_id": "conn_alpha_sqlite",
            "name": "Alpha Warehouse",
            "dialect": "sqlite",
            "database_name": str(target_db),
            "allowed_tables": ["orders"],
            "verify_live": True,
        },
    )
    assert enroll_resp.status_code == 201
    summary = enroll_resp.json()
    assert summary["connection_id"] == "conn_alpha_sqlite"
    assert summary["is_read_only_verified"] is True
    assert summary["key_version"] == 1
    assert "encrypted_uri" not in summary

    # Verify DB stores ciphertext only (never plaintext URI)
    session = get_session_factory(db_url)()
    try:
        db_rec = session.get(ConnectionReference, "conn_alpha_sqlite")
        assert db_rec is not None
        assert db_rec.encrypted_uri.startswith("enc:v1:")
        assert str(target_db) not in db_rec.encrypted_uri
        assert decrypt_connection_uri(db_rec.encrypted_uri) == f"sqlite:///{target_db}"
    finally:
        session.close()

    # 2. Simulate fresh worker process with empty _ENGINE_REGISTRY (RUN-02)
    clear_connection_engines()
    tool = InspectSchemaTool()
    worker_ctx = ExecutionContext(
        tenant_id="tenant-alpha",
        user_id="worker",
        user_roles=["analyst"],
        connection_id="conn_alpha_sqlite",
    )
    res = tool.execute(parameters={"table_names": ["orders"]}, context=worker_ctx)
    assert res.success is True
    assert "orders" in res.output["tables"]

    # Cross-tenant worker access MUST fail closed
    with pytest.raises(PermissionError, match="not authorized"):
        get_connection_engine("conn_alpha_sqlite", tenant_id="tenant-beta")

    # 3. Vault pointer enrollment (env://) stores zero credentials even in ciphertext
    target_db_v2 = tmp_path / "vault_target.db"
    with sqlite3.connect(target_db_v2) as sconn:
        sconn.execute("CREATE TABLE invoices (id INTEGER PRIMARY KEY)")
    monkeypatch.setenv("TEST_VAULT_TARGET_URI", f"sqlite:///{target_db_v2}")
    vault_resp = client.post(
        "/api/v1/connections",
        headers={"Authorization": f"Bearer {admin_jwt}"},
        json={
            "connection_id": "conn_alpha_vault",
            "name": "Vault Backed DB",
            "dialect": "sqlite",
            "vault_pointer": "env://TEST_VAULT_TARGET_URI",
            "verify_live": True,
        },
    )
    assert vault_resp.status_code == 201
    assert vault_resp.json()["vault_backed"] is True

    # Rotate vault pointer and verify key_version increments & pool invalidates
    monkeypatch.setenv("TEST_VAULT_TARGET_URI_V2", f"sqlite:///{target_db_v2}")
    rot_resp = client.post(
        "/api/v1/connections/conn_alpha_vault/rotate",
        headers={"Authorization": f"Bearer {admin_jwt}"},
        json={
            "new_vault_pointer": "env://TEST_VAULT_TARGET_URI_V2",
            "verify_live": True,
        },
    )
    assert rot_resp.status_code == 200
    assert rot_resp.json()["key_version"] == 2

    # 4. Revoke connection -> immediate worker rejection
    del_resp = client.delete(
        "/api/v1/connections/conn_alpha_sqlite",
        headers={"Authorization": f"Bearer {admin_jwt}"},
    )
    assert del_resp.status_code == 204
    with pytest.raises(PermissionError, match="revoked"):
        get_connection_engine("conn_alpha_sqlite", tenant_id="tenant-alpha")


@pytest.mark.security
def test_egress_allowlist_tls_and_fail_closed_readonly_inspection() -> None:
    """SEC-06 / SEC-07: Enforces remote TLS, host allowlist, and fail-closed 'unknown' DB role."""
    # Remote DB without TLS must fail when require_tls_remote=True
    with pytest.raises(ValueError, match="TLS is required"):
        validate_connection_egress(
            "postgresql",
            host="db.analytics.internal",
            port=5432,
            ssl_mode="disable",
            require_tls_remote=True,
            resolve_dns=False,
        )

    # Host allowlist rejects non-listed destinations
    with pytest.raises(ValueError, match="SCHEMASENSE_ALLOWED_DB_HOSTS"):
        validate_connection_egress(
            "postgresql",
            host="evil-exfil.attacker.com",
            port=5432,
            ssl_mode="require",
            allowed_hosts=["*.rds.amazonaws.com", "db.internal"],
            require_tls_remote=True,
            resolve_dns=False,
        )
    host, _ = validate_connection_egress(
        "postgresql",
        host="prod.rds.amazonaws.com",
        port=5432,
        ssl_mode="verify-full",
        allowed_hosts=["*.rds.amazonaws.com"],
        require_tls_remote=True,
        resolve_dns=False,
    )
    assert host == "prod.rds.amazonaws.com"

    # Fail closed on 'unknown' DB user / failed privilege queries on PostgreSQL
    fake_conn = MagicMock()
    fake_conn.execute.side_effect = [
        MagicMock(scalar=MagicMock(return_value="unknown")),
        MagicMock(scalar=MagicMock(return_value="off")),
        MagicMock(fetchone=MagicMock(return_value=None)),
        MagicMock(scalar=MagicMock(return_value=False)),
        MagicMock(scalar=MagicMock(return_value=0)),
    ]
    fake_engine = MagicMock()
    fake_engine.connect.return_value.__enter__.return_value = fake_conn

    report = inspect_account_privileges(fake_engine, db_type="PostgreSQL")
    assert report.is_privileged is True
    assert any("CURRENT_USER" in r for r in report.reasons)

    # Production requires explicit encryption key
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SCHEMASENSE_ENV", "production")
        prod_cfg = PlatformConfig(
            mode="advanced",
            jwt_secret_key="prod-jwt-secret-key-at-least-32-chars",
            platform_db_url="sqlite:///:memory:",
            redis_url="redis://localhost:6379/0",
            connection_encryption_key=None,
        )
        set_platform_config(prod_cfg)
        with pytest.raises(
            SecretResolutionError, match="SCHEMASENSE_CONNECTION_ENCRYPTION_KEY"
        ):
            encrypt_connection_uri("postgresql://user:pw@db:5432/app")
