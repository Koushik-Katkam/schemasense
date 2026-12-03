"""Unit and contract tests for SchemaSense 2.0 Platform Deployment & Docker Orchestration."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

pytest.importorskip("fastapi", reason="FastAPI is an optional platform dependency")

from schemasense.api.app import app
from schemasense.config import PlatformConfig


@pytest.fixture
def repo_root() -> Path:
    """Returns the repository root directory."""
    return Path(__file__).resolve().parent.parent


@pytest.mark.unit
def test_dockerfile_structure_and_hardening(repo_root: Path) -> None:
    """Verifies Dockerfile exists, uses multi-stage builds, and enforces unprivileged user execution."""
    dockerfile_path = repo_root / "Dockerfile"
    assert dockerfile_path.exists(), "Dockerfile must exist at repository root"

    content = dockerfile_path.read_text(encoding="utf-8")

    # Multi-stage build verification
    assert "AS rust-builder" in content, "Must include native Rust builder stage"
    assert "AS python-builder" in content, "Must include Python wheel builder stage"
    assert "AS runtime" in content, "Must include production runtime stage"
    assert "-e " not in content, (
        "Production runtime must install built wheels rather than editable pre-copy sources"
    )
    assert (repo_root / ".dockerignore").exists(), ".dockerignore must exist"

    # Security hardening verification
    assert "useradd -u 10001" in content, "Must create unprivileged user"
    assert "USER schemasense" in content, (
        "Must execute container under unprivileged user"
    )
    assert "HEALTHCHECK" in content, "Must declare container HEALTHCHECK probe"


@pytest.mark.unit
def test_docker_compose_specification(repo_root: Path) -> None:
    """Verifies docker-compose.yml defines all 6 SchemaSense 2.0 platform services with healthchecks."""
    compose_path = repo_root / "docker-compose.yml"
    assert compose_path.exists(), "docker-compose.yml must exist at repository root"

    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    assert "services" in compose_data, "docker-compose.yml must define services"
    services = compose_data["services"]

    # Verify all 6 mandatory platform services are declared
    expected_services = [
        "schemasense-db",
        "schemasense-redis",
        "schemasense-migration",
        "schemasense-api",
        "schemasense-worker",
        "schemasense-ui",
    ]
    for s_name in expected_services:
        assert s_name in services, (
            f"Service '{s_name}' must be declared in docker-compose.yml"
        )

    # Mandatory Correction 1: Migration must run explicitly, not during API boot
    migration_svc = services["schemasense-migration"]
    assert "schemasense.db.migrate" in " ".join(migration_svc["command"])

    # Healthcheck verification
    assert "healthcheck" in services["schemasense-db"]
    assert "healthcheck" in services["schemasense-redis"]
    assert "healthcheck" in services["schemasense-api"]
    assert "healthcheck" in services["schemasense-ui"]

    # Port mappings verification (dev sandbox must bind localhost only)
    api_ports = services["schemasense-api"]["ports"]
    ui_ports = services["schemasense-ui"]["ports"]
    assert any("127.0.0.1:8000" in p for p in api_ports)
    assert any("127.0.0.1:8501" in p for p in ui_ports)

    # Enterprise reference compose verification
    ent_compose_path = repo_root / "docker-compose.enterprise.yml"
    assert ent_compose_path.exists(), (
        "docker-compose.enterprise.yml must exist for hardened enterprise deployment"
    )
    with open(ent_compose_path, "r", encoding="utf-8") as f:
        ent_data = yaml.safe_load(f)
    assert ent_data["networks"]["schemasense_backend"]["internal"] is True
    assert (
        ent_data["services"]["schemasense-api"]["environment"][
            "SCHEMASENSE_STRICT_STARTUP"
        ]
        == "true"
    )


@pytest.mark.unit
def test_fastapi_app_instance_and_routes() -> None:
    """Verifies top-level ASGI app object exists and includes health and agent routers."""
    assert app is not None
    assert app.title == "SchemaSense 2.0 Platform API"

    openapi_paths = list(app.openapi()["paths"].keys())

    # Health probes
    assert "/health/live" in openapi_paths
    assert "/health/startup" in openapi_paths
    assert "/health/ready" in openapi_paths

    # Agent orchestration endpoints
    assert "/api/v1/agent/runs" in openapi_paths
    assert "/api/v1/agent/runs/{run_id}" in openapi_paths
    assert "/api/v1/agent/runs/{run_id}/approval" in openapi_paths
    assert "/api/v1/agent/runs/{run_id}/events" in openapi_paths
    assert "/api/v1/agent/profiling" in openapi_paths


@pytest.mark.unit
def test_platform_config_mode_switching() -> None:
    """Verifies PlatformConfig correctly distinguishes Simple and Advanced modes."""
    simple_cfg = PlatformConfig(mode="simple")
    assert simple_cfg.is_simple_mode is True
    assert simple_cfg.is_advanced_mode is False

    adv_cfg = PlatformConfig(mode="advanced")
    assert adv_cfg.is_simple_mode is False
    assert adv_cfg.is_advanced_mode is True


@pytest.mark.unit
def test_root_wheel_build_and_packaged_migrations(
    repo_root: Path, tmp_path: Path
) -> None:
    """Verifies PKG-01 & PKG-02: clean wheel build succeeds and packages Alembic migrations."""
    import shutil
    import subprocess
    import sys
    import zipfile

    pytest.importorskip(
        "setuptools",
        reason="setuptools build backend is required for isolated wheel test",
    )

    src_copy = tmp_path / "src"
    src_copy.mkdir()
    shutil.copy2(repo_root / "pyproject.toml", src_copy / "pyproject.toml")
    shutil.copy2(repo_root / "README.md", src_copy / "README.md")
    shutil.copytree(
        repo_root / "schemasense",
        src_copy / "schemasense",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    # Add unrelated top-level dirs to ensure explicit discovery ignores flat-layout siblings
    (src_copy / "wiki").mkdir()
    (src_copy / "docker").mkdir()

    wheel_dir = tmp_path / "dist"
    wheel_dir.mkdir()

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-build-isolation",
            "--no-index",
            str(src_copy),
            "-w",
            str(wheel_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Wheel build failed: {proc.stdout}\n{proc.stderr}"

    wheels = list(wheel_dir.glob("schemasense-*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0], "r") as zf:
        names = set(zf.namelist())
    assert "schemasense/db/alembic.ini" in names
    assert "schemasense/db/migrations/env.py" in names
    assert "schemasense/db/migrations/versions/001_initial_platform_schema.py" in names


@pytest.mark.unit
def test_celery_app_fresh_import_no_cycle() -> None:
    """Verifies RUN-01/F02: importing schemasense.tasks.celery_app succeeds in a fresh process."""
    import subprocess
    import sys

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import schemasense.tasks.celery_app as ca; assert ca.app is not None",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Celery fresh import failed: {proc.stderr}"
