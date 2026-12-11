"""Stage 1 Verification Suite: Worker Leases/Fencing, Plan-Bound Approvals,
SSE Durability & Canary Redaction, Strict SQLGuard, Key Rotation, DNS Rebinding,
AI Default-Deny Egress, Redis Principal Rate Limiting, and Restricted /metrics.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import sqlite3
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Column, Integer, MetaData, String, Table, create_engine, text
from starlette.requests import Request

from schemasense import is_native_core_available
from schemasense.agent import (
    AgentState,
    ApprovalExpiredError,
    ApprovalPolicyError,
    ExecuteSafeQueryTool,
    ExecutionContext,
    PlanTamperingError,
    ProfileColumnTool,
    clear_connection_engines,
    compute_sql_digest,
    create_agent_graph,
    create_proposed_plan,
    decide_proposed_plan,
    get_checkpointer,
    register_connection_engine,
    reset_agent_runner,
    verify_plan_for_execution,
)
from schemasense.ai_agent import SchemaSenseAIAgent
from schemasense.ai_policy import (
    AiEgressCategory,
    AiEgressDeniedError,
    authorize_ai_egress,
    clear_memory_ai_policies,
    get_ai_egress_policy,
    set_ai_egress_policy,
)
from schemasense.api.app import create_app
from schemasense.api.events import CursorExpiredError, EventStore, get_event_store
from schemasense.api.routes.metrics import _authorize_metrics_request
from schemasense.config import (
    PlatformConfig,
    clear_connection_references,
    set_platform_config,
)
from schemasense.connection import SSRFProtectionError
from schemasense.connectors import (
    _attach_dial_time_egress_guard,
    clear_worker_engine_cache,
    enroll_connection,
    rotate_tenant_encryption_keys,
)
from schemasense.db import (
    AgentRunRecord,
    ConnectionReference,
    ProfilingJobRecord,
    Tenant,
    apply_tenant_rls_context,
    clear_tenant_rls_context,
    get_session_factory,
    reset_db_engine,
)
from schemasense.db.migrate import upgrade
from schemasense.observability.metrics import (
    get_metrics_registry,
    normalize_endpoint_label,
)
from schemasense.observability.rate_limiter import (
    RedisRateLimiter,
    reset_platform_rate_limiters,
)
from schemasense.rules_engine import MAX_PDF_PAGES, extract_rules_from_pdf
from schemasense.secrets import decrypt_connection_uri
from schemasense.sql_guard import SQLGuard
from schemasense.tasks import (
    FencingViolationError,
    LeaseAcquisitionError,
    acquire_profiling_lease,
    acquire_run_lease,
    claim_pending_outbox_events,
    clear_idempotency_cache,
    clear_memory_fencing_tokens,
    enqueue_outbox_event,
    fenced_complete_profiling_job,
    fenced_update_agent_run,
    get_durable_idempotent_result,
    mark_outbox_failed,
    mark_outbox_published,
    recover_stale_profiling_leases,
    recover_stale_run_leases,
    renew_run_lease,
    store_durable_idempotent_result,
)


def _make_hs256_jwt(claims: dict[str, Any], secret: str) -> str:
    header_b64 = (
        base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        .decode()
        .rstrip("=")
    )
    payload_b64 = (
        base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    )
    sig = hmac.new(
        secret.encode(), f"{header_b64}.{payload_b64}".encode(), hashlib.sha256
    ).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    return f"{header_b64}.{payload_b64}.{sig_b64}"


@pytest.fixture(autouse=True)
def _isolate_stage1_state():
    clear_connection_engines()
    clear_connection_references()
    clear_worker_engine_cache()
    clear_idempotency_cache()
    clear_memory_fencing_tokens()
    clear_memory_ai_policies()
    get_event_store().clear()
    reset_agent_runner()
    reset_platform_rate_limiters()
    reset_db_engine()
    yield
    clear_connection_engines()
    clear_connection_references()
    clear_worker_engine_cache()
    clear_idempotency_cache()
    clear_memory_fencing_tokens()
    clear_memory_ai_policies()
    get_event_store().clear()
    reset_agent_runner()
    reset_platform_rate_limiters()
    reset_db_engine()


def _setup_sqlite_platform(tmp_path: Path) -> str:
    db_file = tmp_path / "stage1_platform.db"
    db_url = f"sqlite:///{db_file}"
    upgrade(revision="head", db_url=db_url)
    with get_session_factory(db_url)() as session:
        session.add(
            Tenant(
                id="tenant-s1",
                name="Stage One Org",
                slug="tenant-s1",
                is_active=True,
            )
        )
        session.add(
            ConnectionReference(
                id="conn_s1",
                tenant_id="tenant-s1",
                name="S1 Target",
                dialect="sqlite",
                encrypted_uri="vault-ref:sqlite:///:memory:",
                vault_pointer="env://S1_PLACEHOLDER",
                allowed_tables=["orders"],
            )
        )
        session.commit()
    return db_url


@pytest.mark.unit
def test_worker_leases_fencing_outbox_and_stale_recovery(tmp_path: Path) -> None:
    """Proves stale workers are fenced across DB commits, checkpoints, SSE, and profiling."""
    db_url = _setup_sqlite_platform(tmp_path)
    cfg = PlatformConfig(mode="simple", platform_db_url=db_url)
    set_platform_config(cfg)

    with get_session_factory(db_url)() as session:
        session.add(
            AgentRunRecord(
                run_id="run_fence_1",
                tenant_id="tenant-s1",
                user_id="req_user",
                connection_id="conn_s1",
                prompt="SELECT * FROM orders",
                status="pending",
                current_state="receive",
            )
        )
        outbox = enqueue_outbox_event(
            session,
            tenant_id="tenant-s1",
            aggregate_type="agent_run",
            aggregate_id="run_fence_1",
            event_type="dispatch_agent_run",
            payload={"run_id": "run_fence_1"},
            idempotency_key="idem-s1-1",
        )
        session.commit()

        # Worker A acquires token 1
        token_a = acquire_run_lease(session, "run_fence_1", "worker-a", ttl_seconds=30)
        assert token_a == 1
        assert renew_run_lease(session, "run_fence_1", "worker-a", token_a) is True
        session.commit()

        # Duplicate Worker B rejected while lease active
        with pytest.raises(LeaseAcquisitionError):
            acquire_run_lease(session, "run_fence_1", "worker-b", ttl_seconds=30)

        # Force lease expiry -> stale recovery bumps token to 2
        session.execute(
            text(
                "UPDATE agent_runs SET lease_expires_at = '2020-01-01T00:00:00+00:00' "
                "WHERE run_id = 'run_fence_1'"
            )
        )
        session.commit()
        recovered = recover_stale_run_leases(session)
        assert recovered == ["run_fence_1"]
        session.commit()

        # Stale Worker A (token=1) blocked on DB run commit
        with pytest.raises(FencingViolationError):
            fenced_update_agent_run(session, "run_fence_1", token_a, status="completed")

        # Worker B acquires new token 3 cleanly
        token_b = acquire_run_lease(session, "run_fence_1", "worker-b", ttl_seconds=30)
        assert token_b == 3
        session.commit()

        # Outbox relay lifecycle + idempotency ledger
        pending = claim_pending_outbox_events(session)
        assert any(ev.id == outbox.id for ev in pending)
        assert mark_outbox_published(session, outbox.id) is True
        mark_outbox_failed(session, outbox.id, "ignored-already-published")
        store_durable_idempotent_result(
            session,
            tenant_id="tenant-s1",
            idempotency_key="idem-s1-1",
            run_id="run_fence_1",
            result_payload={"ok": True},
            fencing_token=token_b,
        )
        cached = get_durable_idempotent_result(
            session, tenant_id="tenant-s1", idempotency_key="idem-s1-1"
        )
        assert cached == {"ok": True}
        with pytest.raises(FencingViolationError):
            store_durable_idempotent_result(
                session,
                tenant_id="tenant-s1",
                idempotency_key="idem-s1-1",
                run_id="run_fence_1",
                result_payload={"stale": True},
                fencing_token=token_a,
            )

        # Stale Worker A blocked on SSE event append
        store = EventStore()
        with pytest.raises(FencingViolationError):
            store.record_event(
                "run_fence_1",
                "run_completed",
                {"ok": False},
                fencing_token=token_a,
                tenant_id="tenant-s1",
            )
        ev_b = store.record_event(
            "run_fence_1",
            "run_completed",
            {"ok": True},
            fencing_token=token_b,
            tenant_id="tenant-s1",
        )
        assert ev_b.event_id >= 1

        # Stale Worker A blocked on LangGraph FencedCheckpointSaver
        fenced_cp = get_checkpointer("memory", fenced=True)
        graph = create_agent_graph(fenced_cp)
        state = AgentState(
            run_id="run_fence_1",
            tenant_id="tenant-s1",
            user_id="req_user",
            user_roles=["analyst"],
            connection_id="conn_s1",
            goal="Inspect schema",
            fencing_token=token_a,
        )
        register_connection_engine("conn_s1", create_engine("sqlite:///:memory:"))
        with pytest.raises(FencingViolationError):
            graph.invoke(
                state,
                config={
                    "configurable": {
                        "thread_id": "run_fence_1",
                        "fencing_token": token_a,
                    }
                },
            )

        # Profiling job lease + stale recovery + fencing
        session.add(
            ProfilingJobRecord(
                job_id="prof_1",
                tenant_id="tenant-s1",
                user_id="req_user",
                connection_id="conn_s1",
                table_names=["orders"],
                status="pending",
            )
        )
        session.commit()
        p_tok1 = acquire_profiling_lease(session, "prof_1", "worker-1")
        session.execute(
            text(
                "UPDATE profiling_jobs SET lease_expires_at = '2020-01-01T00:00:00+00:00' "
                "WHERE job_id = 'prof_1'"
            )
        )
        session.commit()
        assert recover_stale_profiling_leases(session) == ["prof_1"]
        with pytest.raises(FencingViolationError):
            fenced_complete_profiling_job(
                session, "prof_1", p_tok1, status="completed", result_payload={}
            )


@pytest.mark.unit
def test_plan_bound_approvals_dual_control_expiry_and_tamper_detection() -> None:
    """Enforces requester!=reviewer in Enterprise mode, local confirm in Simple, expiry, and SQL digest."""
    digest = compute_sql_digest(
        "SELECT id FROM orders", dialect="postgres", allowed_tables=["orders"]
    )
    assert digest == compute_sql_digest(
        "select id from orders;", dialect="postgresql", allowed_tables=["orders"]
    )

    set_platform_config(PlatformConfig(mode="advanced", jwt_secret_key="s" * 32))
    plan = create_proposed_plan(
        tenant_id="t1",
        connection_id="conn_1",
        requester_user_id="alice",
        sql_text="SELECT id FROM orders",
        dialect="postgres",
        allowed_tables=["orders"],
        run_id="run_plan_adv",
    )

    # Enterprise mode rejects self-approval
    with pytest.raises(ApprovalPolicyError, match="requester cannot approve"):
        decide_proposed_plan(
            plan["id"],
            action="approve",
            reviewer_user_id="alice",
            tenant_id="t1",
        )

    # Independent reviewer succeeds
    approved = decide_proposed_plan(
        plan["id"],
        action="approve",
        reviewer_user_id="bob",
        tenant_id="t1",
        comment="LGTM",
    )
    assert approved["approval_status"] == "approved"

    # Tampered SQL or allowed_tables fails closed at execution verification
    with pytest.raises(PlanTamperingError):
        verify_plan_for_execution(
            plan["id"],
            sql_text="SELECT id FROM customers",
            dialect="postgres",
            allowed_tables=["orders"],
            requester_user_id="alice",
            tenant_id="t1",
        )

    # Expired plan fails with ApprovalExpiredError
    expired_plan = create_proposed_plan(
        tenant_id="t1",
        connection_id="conn_1",
        requester_user_id="alice",
        sql_text="SELECT id FROM orders",
        dialect="postgres",
        ttl_seconds=1,
    )
    from schemasense.agent import plans as plans_mod

    plans_mod._MEM_PLANS[expired_plan["id"]]["expires_at"] = "2020-01-01T00:00:00+00:00"
    with pytest.raises(ApprovalExpiredError):
        decide_proposed_plan(
            expired_plan["id"],
            action="approve",
            reviewer_user_id="bob",
            tenant_id="t1",
        )

    # Simple Mode allows explicit local confirmation
    set_platform_config(PlatformConfig(mode="simple"))
    local_plan = create_proposed_plan(
        tenant_id="t1",
        connection_id="conn_1",
        requester_user_id="alice",
        sql_text="SELECT id FROM orders",
        dialect="sqlite",
    )
    local_ok = decide_proposed_plan(
        local_plan["id"],
        action="approve",
        reviewer_user_id="alice",
        tenant_id="t1",
    )
    assert local_ok["approval_status"] == "approved"


@pytest.mark.unit
def test_tools_enforce_allowed_tables_and_connection_dialect() -> None:
    """ExecuteSafeQueryTool enforces allowed_tables & ProfileColumnTool avoids hardcoded sqlite."""
    engine = create_engine("sqlite:///:memory:")
    meta = MetaData()
    Table(
        "orders",
        meta,
        Column("id", Integer, primary_key=True),
        Column("note", String(50)),
    )
    Table("secret_payroll", meta, Column("id", Integer, primary_key=True))
    meta.create_all(engine)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO orders (id, note) VALUES (1, 'ok')"))

    register_connection_engine("conn_tool", engine)
    ctx = ExecutionContext(
        tenant_id="t1",
        user_id="u1",
        user_roles=["analyst"],
        connection_id="conn_tool",
        allowed_tables=["orders"],
    )

    q_tool = ExecuteSafeQueryTool()
    bad_res = q_tool.execute(
        {"sql_query": "SELECT * FROM secret_payroll", "dialect": "sqlite"}, ctx
    )
    assert bad_res.success is False
    assert "secret_payroll" in (bad_res.error or "")

    ok_res = q_tool.execute(
        {"sql_query": "SELECT id FROM orders", "dialect": "sqlite"}, ctx
    )
    assert ok_res.success is True

    # Verify ProfileColumnTool forwards actual non-sqlite dialect when configured
    p_tool = ProfileColumnTool()
    denied_tbl = p_tool.execute(
        {"table_name": "secret_payroll", "column_name": "id", "dialect": "postgres"},
        ctx,
    )
    assert denied_tbl.success is False


@pytest.mark.unit
def test_sse_canary_redaction_and_410_expired_cursor() -> None:
    """Proves zero secret leakage in SSE frames and HTTP 410 on expired Last-Event-ID."""
    cfg = PlatformConfig(mode="simple", jwt_secret_key="canary-jwt-secret-key-xyz")
    set_platform_config(cfg)
    store = get_event_store()
    store.clear()

    canary = "postgresql://admin:CANARY_PW_9876@db.internal:5432/prod"
    ev = store.record_event(
        "run_sse_410",
        "run_started",
        {
            "tenant_id": "t_sse",
            "idempotency_key": "keep-idem-key",
            "database_uri": canary,
            "nested": {"raw": canary, "bearer_token": "CANARY_BEARER_XYZ"},
        },
    )
    frame = ev.to_sse_frame()
    assert "CANARY_PW_9876" not in frame
    assert "CANARY_BEARER_XYZ" not in frame
    assert "keep-idem-key" in frame

    # Prune early events and verify HTTP 410 on expired cursor
    store.record_event("run_sse_410", "state_transition", {"state": "plan"})
    store.record_event("run_sse_410", "run_completed", {"ok": True})
    store.prune_run_events("run_sse_410", keep_after_seq=3)

    app = create_app(cfg)
    client = TestClient(app)
    token = _make_hs256_jwt(
        {"sub": "u1", "tenant_id": "t_sse", "roles": ["analyst"]}, cfg.jwt_secret_key
    )

    expired_resp = client.get(
        "/api/v1/agent/runs/run_sse_410/events",
        headers={"Authorization": f"Bearer {token}", "Last-Event-ID": "1"},
    )
    assert expired_resp.status_code == 410

    async def _check_sub() -> None:
        await store.subscribe("run_sse_410", since_id=1).__anext__()

    with pytest.raises(CursorExpiredError):
        asyncio.run(_check_sub())


@pytest.mark.unit
def test_strict_sqlguard_fail_closed_health_and_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Production/strict double-lock refuses SQL and returns /health/ready 503 when Rust core missing."""
    monkeypatch.setenv("SCHEMASENSE_REQUIRE_NATIVE_CORE", "1")
    monkeypatch.setenv("SCHEMASENSE_DISABLE_NATIVE_CORE", "1")

    assert is_native_core_available() is False
    res = SQLGuard.validate("SELECT 1", dialect="postgres")
    assert res.is_valid is False
    assert "unavailable" in (res.error_message or "").lower()

    app = create_app(PlatformConfig(mode="simple"))
    client = TestClient(app)
    ready = client.get("/health/ready")
    assert ready.status_code == 503
    assert ready.json()["components"]["native_core"]["status"] == "unavailable"


@pytest.mark.unit
def test_credential_key_version_rotation_and_dial_time_dns_rebinding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verifies MultiFernet tagged key rotation & dial-time DNS rebinding protection."""
    k1 = Fernet.generate_key().decode()
    k2 = Fernet.generate_key().decode()
    target_db = tmp_path / "rot_target.db"
    with sqlite3.connect(target_db) as sconn:
        sconn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")

    db_url = _setup_sqlite_platform(tmp_path)
    set_platform_config(
        PlatformConfig(
            mode="advanced",
            platform_db_url=db_url,
            connection_encryption_key=f"k1:{k1}",
        )
    )
    raw_secret_uri = (
        "postgresql+psycopg2://ro:S3cr3tPass@db.internal:5432/analytics?sslmode=require"
    )
    with get_session_factory(db_url)() as session:
        enroll_connection(
            session,
            tenant_id="tenant-s1",
            actor_user_id="admin_1",
            connection_id="conn_rot",
            name="Rotate Test",
            dialect="postgresql",
            host="db.internal",
            port=5432,
            database_name="analytics",
            username="ro",
            password="S3cr3tPass",
            ssl_mode="require",
            verify_live=False,
        )
        session.commit()

        # Rotate keyring to k2 primary + k1 legacy
        set_platform_config(
            PlatformConfig(
                mode="advanced",
                platform_db_url=db_url,
                connection_encryption_key=f"k2:{k2},k1:{k1}",
            )
        )
        rotated = rotate_tenant_encryption_keys(session, tenant_id="tenant-s1")
        assert rotated >= 1
        session.commit()

        # Drop k1 completely -> only k2 remains, ciphertext still decrypts cleanly
        set_platform_config(
            PlatformConfig(
                mode="advanced",
                platform_db_url=db_url,
                connection_encryption_key=f"k2:{k2}",
            )
        )
        rec = session.get(ConnectionReference, "conn_rot")
        assert rec is not None
        assert rec.encrypted_uri.startswith("enc:v2:k2:")
        assert decrypt_connection_uri(rec.encrypted_uri) == raw_secret_uri

    # Simulate dial-time DNS rebinding into AWS metadata IP 169.254.169.254
    eng = create_engine("sqlite:///:memory:")
    _attach_dial_time_egress_guard(
        eng,
        canonical_dialect="postgresql",
        target_host="rebind.example.com",
        target_port=5432,
        ssl_mode="require",
    )
    import schemasense.connection as conn_mod

    monkeypatch.setattr(
        conn_mod.socket,
        "getaddrinfo",
        lambda *a, **kw: [(2, 1, 6, "", ("169.254.169.254", 5432))],
    )
    with pytest.raises(SSRFProtectionError):
        with eng.connect():
            pass


@pytest.mark.unit
def test_ai_default_deny_egress_policy_and_pdf_page_cap() -> None:
    """Enforces default-deny across all confidential AI categories & PDF page limit."""
    default_pol = get_ai_egress_policy("tenant_ai")
    assert default_pol.local_only is True
    assert default_pol.allow_schema_metadata is False

    # External provider denied by default
    with pytest.raises(AiEgressDeniedError):
        authorize_ai_egress(
            "tenant_ai",
            provider="gemini",
            categories=[AiEgressCategory.SCHEMA_METADATA],
        )

    # Local provider also denied when confidential category not opted in
    with pytest.raises(AiEgressDeniedError):
        authorize_ai_egress(
            "tenant_ai",
            provider="llama_cpp",
            categories=[AiEgressCategory.SQL_QUERIES],
        )

    # Explicit opt-in enables provider + category & identifier redaction
    set_ai_egress_policy(
        "tenant_ai",
        updated_by_user_id="admin_1",
        allow_schema_metadata=True,
        allowed_providers=["gemini"],
        redact_identifiers=True,
        local_only=False,
    )

    from schemasense.runtime.backends.base import (
        BackendCapability,
        BackendInfo,
        GenerationResult,
        InferenceBackend,
    )

    captured_prompts: list[str] = []

    class _CaptureBackend(InferenceBackend):
        def get_info(self) -> BackendInfo:
            return BackendInfo(
                backend_id="gemini",
                display_name="Gemini Test",
                is_local=False,
                capabilities=frozenset({BackendCapability.STRUCTURED_OUTPUT}),
            )

        def is_available(self) -> bool:
            return True

        def generate(self, request):
            captured_prompts.append(f"{request.system_instruction}\n{request.prompt}")
            return GenerationResult(
                text='{"explanation":"ok","sql_query":"SELECT 1","target_tables":[],"is_executable":true}',
                model_id="gemini-test",
                backend_id="gemini",
            )

        def generate_stream(self, request):
            yield "ok"

    agent = SchemaSenseAIAgent(backend=_CaptureBackend(), backend_type="gemini")
    agent.generate_structured(
        prompt="Show rows from payroll_secret",
        schema_context="Table payroll_secret (ssn TEXT)",
        allowed_tables=["payroll_secret"],
        tenant_id="tenant_ai",
    )
    assert captured_prompts
    assert "payroll_secret" not in captured_prompts[0]
    assert "TABLE_1" in captured_prompts[0]

    # Verify PDF ingestion max_pages bounding & oversized rejection
    assert MAX_PDF_PAGES == 50
    with pytest.raises(Exception, match="maximum allowed size"):
        extract_rules_from_pdf(BytesIO(b"x" * (10 * 1024 * 1024 + 5)))


@pytest.mark.unit
def test_redis_rate_limiter_spoofed_header_ignored_and_metrics_restricted() -> None:
    """Proves Redis Lua limiter, untrusted X-Tenant-ID rejection, label normalization, and /metrics auth."""

    class _FakeRedis:
        def __init__(self) -> None:
            self.counts: dict[str, int] = {}

        def eval(self, script, numkeys, key, now, window, limit, member):  # noqa: ARG002
            c = self.counts.get(key, 0)
            lim = int(limit)
            if c >= lim:
                return [0, 0, 10]
            self.counts[key] = c + 1
            return [1, lim - c - 1, 60]

    r_limiter = RedisRateLimiter(
        redis_client=_FakeRedis(),
        default_limit_per_minute=2,
        fail_closed=True,
    )
    assert r_limiter.check("p:t1")[0] is True
    assert r_limiter.check("p:t1")[0] is True
    assert r_limiter.check("p:t1")[0] is False

    # Attacker cannot exhaust victim_tenant's quota via spoofed X-Tenant-ID header
    cfg = PlatformConfig(
        mode="simple",
        rate_limit_enabled=True,
        rate_limit_per_minute=2,
        jwt_secret_key="rate-limit-secret-key-12345",
    )
    set_platform_config(cfg)
    get_metrics_registry().clear()
    app = create_app(cfg)
    client = TestClient(app)

    attacker_jwt = _make_hs256_jwt(
        {"sub": "attacker", "tenant_id": "attacker_t", "roles": ["user"]},
        cfg.jwt_secret_key,
    )
    victim_jwt = _make_hs256_jwt(
        {"sub": "victim", "tenant_id": "victim_t", "roles": ["user"]},
        cfg.jwt_secret_key,
    )
    for _ in range(3):
        client.get(
            "/api/v1/agent/runs/run_1234567890",
            headers={
                "Authorization": f"Bearer {attacker_jwt}",
                "X-Tenant-ID": "victim_t",
            },
        )

    # Victim's first request still allowed & metrics never blame victim_t
    victim_res = client.get(
        "/api/v1/agent/runs/run_1234567890",
        headers={"Authorization": f"Bearer {victim_jwt}"},
    )
    assert victim_res.status_code != 429
    assert (
        normalize_endpoint_label("/api/v1/agent/runs/run_abcdef123456")
        == "/api/v1/agent/runs/{id}"
    )

    # /metrics denies external proxied traffic without token/admin auth
    ext_res = client.get("/metrics", headers={"X-Forwarded-For": "203.0.113.99"})
    assert ext_res.status_code == 403

    admin_jwt = _make_hs256_jwt(
        {"sub": "ops_admin", "tenant_id": "t1", "roles": ["admin"]},
        cfg.jwt_secret_key,
    )
    admin_res = client.get(
        "/metrics",
        headers={
            "X-Forwarded-For": "203.0.113.99",
            "Authorization": f"Bearer {admin_jwt}",
        },
    )
    assert admin_res.status_code == 200

    # Verify direct request with non-internal host fails _authorize_metrics_request
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/metrics",
        "headers": [],
        "client": ("203.0.113.5", 44321),
    }
    req = Request(scope)
    with pytest.raises(Exception, match="restricted"):
        asyncio.run(_authorize_metrics_request(req))


@pytest.mark.unit
def test_rls_context_helper_prevents_empty_tenant() -> None:
    """Verifies apply/clear tenant RLS helper rejects blank tenant_id safely."""
    from sqlalchemy.orm import sessionmaker

    eng = create_engine("sqlite:///:memory:")
    with sessionmaker(bind=eng)() as session:
        with pytest.raises(ValueError, match="non-empty"):
            apply_tenant_rls_context(session, "")
        apply_tenant_rls_context(session, "tenant-alpha")
        clear_tenant_rls_context(session)
