"""Typed tool registry and execution implementations for SchemaSense 2.0 Agent lifecycle."""

from __future__ import annotations

import logging
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Engine

from schemasense.agent.state import ToolInvocationResult
from schemasense.profiler import detect_column_pii
from schemasense.schema_inspector import inspect_database_schema
from schemasense.sql_guard import SQLGuard, execute_safe_query

logger = logging.getLogger("schemasense.agent.tools")


def _sanitize_sql_identifier(raw: str, label: str) -> str:
    clean = (raw or "").strip()
    if not clean or any(
        tok in clean for tok in (";", "--", "/*", "*/", "\n", "\r", "\x00")
    ):
        raise ValueError(f"Unsafe SQL identifier for {label}.")
    return clean


def _resolve_allowed_tables(
    parameters: dict[str, Any],
    context: "ExecutionContext",
) -> list[str] | None:
    """Resolves allowed_tables from tool parameters, execution context, or enrolled ConnectionReference."""
    raw = parameters.get("allowed_tables")
    if raw is None and context.allowed_tables:
        raw = context.allowed_tables
    if raw is None:
        from schemasense.config import get_platform_config

        cfg = get_platform_config()
        if cfg.is_advanced_mode and cfg.platform_db_url:
            try:
                from schemasense.db.models import ConnectionReference
                from schemasense.db.session import (
                    apply_tenant_rls_context,
                    get_session_factory,
                )

                with get_session_factory(pool_role="worker")() as session:
                    apply_tenant_rls_context(session, context.tenant_id)
                    rec = session.get(ConnectionReference, context.connection_id)
                    if rec is not None and rec.allowed_tables:
                        raw = list(rec.allowed_tables)
            except Exception:  # noqa: BLE001
                pass
    if not raw:
        return None
    cleaned = [str(t).strip() for t in raw if str(t).strip()]
    return cleaned or None


# ─────────────────────────────────────────────────────────────
# SERVER-SIDE CONNECTION ENGINE REGISTRY (Zero Secret Leakage)
# ─────────────────────────────────────────────────────────────
_ENGINE_REGISTRY: dict[str, Engine] = {}
_REGISTRY_LOCK = threading.RLock()


def register_connection_engine(connection_id: str, engine: Engine) -> None:
    """Binds an active SQLAlchemy Engine to a connection reference ID on the server.

    This ensures agent state and LangGraph checkpoints only ever store the opaque
    `connection_id`, completely avoiding leakage of database credentials.
    """
    with _REGISTRY_LOCK:
        _ENGINE_REGISTRY[connection_id] = engine


def unregister_connection_engine(connection_id: str) -> None:
    """Removes a connection engine binding."""
    with _REGISTRY_LOCK:
        _ENGINE_REGISTRY.pop(connection_id, None)


def get_connection_engine(
    connection_id: str, tenant_id: str | None = None
) -> Engine | None:
    """Retrieves an active SQLAlchemy Engine for a given connection reference ID."""
    with _REGISTRY_LOCK:
        engine = _ENGINE_REGISTRY.get(connection_id)
    if engine is not None:
        return engine

    from schemasense.config import get_platform_config

    cfg = get_platform_config()
    if cfg.is_advanced_mode and cfg.platform_db_url:
        from schemasense.connectors import get_or_create_worker_engine

        return get_or_create_worker_engine(connection_id, tenant_id=tenant_id)
    return None


def clear_connection_engines() -> None:
    """Clears all registered engines (used primarily in test tear-down)."""
    with _REGISTRY_LOCK:
        _ENGINE_REGISTRY.clear()
    try:
        from schemasense.connectors import clear_worker_engine_cache

        clear_worker_engine_cache()
    except ImportError:
        pass


# ─────────────────────────────────────────────────────────────
# EXECUTION CONTEXT & BASE TOOL
# ─────────────────────────────────────────────────────────────
@dataclass
class ExecutionContext:
    """Security and authorization context under which an agent tool executes."""

    tenant_id: str
    user_id: str
    user_roles: list[str]
    connection_id: str
    dry_run: bool = False
    allowed_tables: list[str] = field(default_factory=list)


class BaseAgentTool(ABC):
    """Abstract base class for typed agent tools."""

    name: str
    description: str
    is_high_risk: bool = False

    @abstractmethod
    def execute(
        self,
        parameters: dict[str, Any],
        context: ExecutionContext,
        idempotency_key: str = "",
    ) -> ToolInvocationResult:
        """Executes the tool logic within the authorized security context."""
        raise NotImplementedError


# ─────────────────────────────────────────────────────────────
# TOOL IMPLEMENTATIONS
# ─────────────────────────────────────────────────────────────
class InspectSchemaTool(BaseAgentTool):
    """Inspects database tables, columns, indexes, and relationships without dumping data."""

    name = "inspect_schema"
    description = (
        "Inspects database schema structure, tables, columns, and foreign keys."
    )
    is_high_risk = False

    def execute(
        self,
        parameters: dict[str, Any],
        context: ExecutionContext,
        idempotency_key: str = "",
    ) -> ToolInvocationResult:
        start_time = time.perf_counter()
        engine = get_connection_engine(
            context.connection_id, tenant_id=context.tenant_id
        )
        if engine is None:
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error=f"No active engine registered for connection_id '{context.connection_id}'.",
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )

        try:
            target_tables = parameters.get("table_names")
            schema_data = inspect_database_schema(engine)

            discovered_tables: list[str] = list(schema_data.tables.keys())
            if target_tables:
                filtered_tables = [
                    t for t in discovered_tables if t in set(target_tables)
                ]
            else:
                filtered_tables = discovered_tables

            table_summaries = {}
            for t_name in filtered_tables:
                table_info = schema_data.tables[t_name]
                table_summaries[t_name] = {
                    "columns": [
                        {
                            "name": c.name,
                            "type": str(c.data_type),
                            "nullable": c.nullable,
                            "is_pk": c.is_primary_key,
                        }
                        for c in table_info.columns
                    ],
                    "primary_key": table_info.primary_key,
                    "column_count": len(table_info.columns),
                    "foreign_keys": [
                        {
                            "constrained_columns": fk.constrained_columns,
                            "referred_table": fk.referred_table,
                            "referred_columns": fk.referred_columns,
                        }
                        for fk in table_info.foreign_keys
                    ],
                }

            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=True,
                output={
                    "database_name": schema_data.database_name,
                    "dialect": schema_data.dialect,
                    "table_count": len(filtered_tables),
                    "tables": table_summaries,
                },
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )
        except Exception as e:
            logger.exception("Error executing inspect_schema: %s", e)
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error=str(e),
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )


class ProfileColumnTool(BaseAgentTool):
    """Profiles statistical properties and distribution of a specified column."""

    name = "profile_column"
    description = (
        "Profiles column statistical distribution, null ratios, and cardinality."
    )
    is_high_risk = False

    def execute(
        self,
        parameters: dict[str, Any],
        context: ExecutionContext,
        idempotency_key: str = "",
    ) -> ToolInvocationResult:
        start_time = time.perf_counter()
        table_name = parameters.get("table_name")
        column_name = parameters.get("column_name")
        max_rows = min(int(parameters.get("max_sample_rows", 1000)), 5000)

        if not table_name or not column_name:
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error="Both 'table_name' and 'column_name' must be provided.",
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )

        engine = get_connection_engine(
            context.connection_id, tenant_id=context.tenant_id
        )
        if engine is None:
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error=f"No active engine registered for connection_id '{context.connection_id}'.",
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )

        try:
            clean_col = _sanitize_sql_identifier(str(column_name), "column_name")
            clean_tbl = _sanitize_sql_identifier(str(table_name), "table_name")
            raw_dialect = parameters.get("dialect") or getattr(
                getattr(engine, "dialect", None), "name", "postgres"
            )
            dialect = SQLGuard.normalize_dialect(str(raw_dialect))
            effective_allowed = _resolve_allowed_tables(parameters, context)
            preparer = engine.dialect.identifier_preparer
            quoted_col = preparer.quote(clean_col)
            quoted_tbl = ".".join(preparer.quote(part) for part in clean_tbl.split("."))
            # Query sample values securely using SQLGuard bounded query in actual engine dialect
            query = f"SELECT {quoted_col} FROM {quoted_tbl} LIMIT {max_rows}"  # noqa: S608
            df, _ = execute_safe_query(
                engine,
                query,
                dialect=dialect,
                max_rows=max_rows,
                allowed_tables=effective_allowed,
            )
            series = df[clean_col] if clean_col in df.columns else None

            if series is None:
                return ToolInvocationResult(
                    tool_name=self.name,
                    idempotency_key=idempotency_key,
                    success=False,
                    error=f"Column '{column_name}' not found in query results.",
                    duration_ms=(time.perf_counter() - start_time) * 1000,
                )

            total_count = len(series)
            null_count = int(series.isna().sum())
            distinct_count = int(series.nunique())
            null_percentage = (
                round((null_count / total_count) * 100, 2) if total_count > 0 else 0.0
            )

            # Detect PII sample if text
            pii_type, pii_conf = detect_column_pii(series.dropna().tolist())

            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=True,
                output={
                    "table_name": table_name,
                    "column_name": column_name,
                    "sample_size": total_count,
                    "null_count": null_count,
                    "null_percentage": null_percentage,
                    "distinct_count": distinct_count,
                    "pii_detected": pii_type,
                    "pii_confidence": pii_conf,
                },
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )
        except Exception as e:  # noqa: BLE001
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error=str(e),
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )


class ScanPIITool(BaseAgentTool):
    """Scans sample string values for PII patterns using regex and native SIMD acceleration."""

    name = "scan_pii"
    description = (
        "Scans string values for sensitive PII entities (email, phone, cards, SSN, IP)."
    )
    is_high_risk = False

    def execute(
        self,
        parameters: dict[str, Any],
        context: ExecutionContext,
        idempotency_key: str = "",
    ) -> ToolInvocationResult:
        start_time = time.perf_counter()
        samples = parameters.get("samples", [])
        if not isinstance(samples, list):
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error="'samples' parameter must be a list of values.",
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )

        try:
            pii_type, confidence = detect_column_pii(samples)
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=True,
                output={
                    "samples_checked": len(samples),
                    "pii_detected": pii_type,
                    "confidence": confidence,
                    "is_sensitive": pii_type is not None,
                },
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )
        except Exception as e:  # noqa: BLE001
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error=str(e),
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )


class ValidateSQLTool(BaseAgentTool):
    """Performs AST parsing, forbidden function detection, and double-lock verification."""

    name = "validate_sql"
    description = (
        "Validates SQL queries against AST security rules and schema fidelity."
    )
    is_high_risk = False

    def execute(
        self,
        parameters: dict[str, Any],
        context: ExecutionContext,
        idempotency_key: str = "",
    ) -> ToolInvocationResult:
        start_time = time.perf_counter()
        sql_query = parameters.get("sql_query", "")
        dialect = parameters.get("dialect", "postgres")
        allowed_tables = parameters.get("allowed_tables")

        try:
            val_result = SQLGuard.validate(
                sql_query,
                dialect=dialect,
                allowed_tables=allowed_tables,
            )
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=val_result.is_valid,
                output={
                    "is_valid": val_result.is_valid,
                    "error_message": val_result.error_message,
                    "extracted_tables": val_result.extracted_tables,
                    "normalized_sql": val_result.normalized_sql,
                },
                error=val_result.error_message if not val_result.is_valid else None,
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )
        except Exception as e:  # noqa: BLE001
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error=str(e),
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )


class ExecuteSafeQueryTool(BaseAgentTool):
    """Executes a bounded, read-only SELECT query against the registered target database."""

    name = "execute_query"
    description = "Executes read-only queries with strict timeout and row limits."
    is_high_risk = True  # Always gated by pre-execution human approval!

    def execute(
        self,
        parameters: dict[str, Any],
        context: ExecutionContext,
        idempotency_key: str = "",
    ) -> ToolInvocationResult:
        start_time = time.perf_counter()
        sql_query = parameters.get("sql_query", "")
        dialect = parameters.get("dialect", "postgres")
        max_rows = min(int(parameters.get("max_rows", 100)), 1000)

        engine = get_connection_engine(
            context.connection_id, tenant_id=context.tenant_id
        )
        if engine is None:
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error=f"No active engine registered for connection_id '{context.connection_id}'.",
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )

        try:
            effective_allowed = _resolve_allowed_tables(parameters, context)
            df, _ = execute_safe_query(
                engine=engine,
                query=sql_query,
                dialect=dialect,
                max_rows=max_rows,
                allowed_tables=effective_allowed,
            )
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=True,
                output={
                    "row_count": len(df),
                    "columns": list(df.columns),
                    "rows": df.to_dict(orient="records"),
                },
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )
        except Exception as e:  # noqa: BLE001
            return ToolInvocationResult(
                tool_name=self.name,
                idempotency_key=idempotency_key,
                success=False,
                error=str(e),
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )


# ─────────────────────────────────────────────────────────────
# TOOL REGISTRY
# ─────────────────────────────────────────────────────────────
class ToolRegistry:
    """Thread-safe registry for agent tools."""

    def __init__(self) -> None:
        self._tools: dict[str, BaseAgentTool] = {}
        self._lock = threading.RLock()

    def register(self, tool: BaseAgentTool) -> None:
        with self._lock:
            self._tools[tool.name] = tool

    def get(self, name: str) -> BaseAgentTool | None:
        with self._lock:
            return self._tools.get(name)

    def list_tools(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "name": t.name,
                    "description": t.description,
                    "is_high_risk": t.is_high_risk,
                }
                for t in self._tools.values()
            ]


# Create default pre-populated registry
default_tool_registry = ToolRegistry()
default_tool_registry.register(InspectSchemaTool())
default_tool_registry.register(ProfileColumnTool())
default_tool_registry.register(ScanPIITool())
default_tool_registry.register(ValidateSQLTool())
default_tool_registry.register(ExecuteSafeQueryTool())
